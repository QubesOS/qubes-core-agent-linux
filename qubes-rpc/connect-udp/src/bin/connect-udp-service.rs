#![forbid(unsafe_code)]
//! qubes.ConnectUDP+PORT: forwards the datagrams of one qvm-connect-udp
//! listener to 127.0.0.1:PORT in this qube and returns the replies. Frames on
//! the qrexec stream carry the id of the local sender's association; each
//! association gets its own loopback UDP socket here, so the destination sees
//! one source port per sender, and its replies go back with that id.
use std::env;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::{Acquire, Relaxed, Release}};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};
use connect_udp::egress::{close_frame, frame, invalid, pause, progress_frame, run_len, Budget, Egress, Frame, HEAD, MAX, PEERS};
use connect_udp::outbox::Queue;
use connect_udp::room::{runtime_file, Gate, Room};
use connect_udp::sys::{self, errno, Epoll, Event, RecvBatch};

/// How long a receiver that reads nothing holds the stream back. After that
/// datagrams are sent regardless and the kernel drops them, as with plain UDP.
const PATIENCE: Duration = Duration::from_millis(250);
/// Replies waiting for qrexec, across all associations and for one: the
/// same bounds as the source applies in the other direction.
const REPLIES: usize = 40 * 1024 * 1024;
const REPLY_SHARE: usize = 24 * 1024 * 1024;
/// Replies read with one call.
const REPLY_BATCH: usize = 16;
/// Reply batches taken from one socket before the others get their turn.
const TURN: usize = 8;
/// A closed association's source port is passed over this long, as TCP
/// keeps a closed port in TIME-WAIT, so that a late reply to it cannot reach
/// a later association.
const HOLD_SECS: u32 = 60;
/// Ports the kernel offers that are passed over before a recent one is
/// taken anyway.
const TRIES: usize = 16;
/// Tries for the send turn before sending without it.
const TURN_TRIES: u32 = 8;
/// Confirmations of one association the source may leave unread. An honest
/// source has at most one outstanding; beyond that its input waits.
const CLOSES: u64 = 64;
/// The epoll token of the wake event; association ids are 0 to 255.
const WAKE: u64 = u64::MAX;
/// How often the source hears how much of the stream has been handled, while
/// that changes.
const REPORT: Duration = Duration::from_millis(100);
/// The output's own queue for progress reports, after those of the
/// associations, so that no association's replies hold them back.
const REPORTS: usize = PEERS;
/// The table of recent ports: a 4-byte entry per port.
const TABLE: u64 = 4 << 16;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }

/// The source is gone: a normal end of the call.
fn gone(e: &io::Error) -> bool { matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) }

/// Waits while "busy" holds. Fails once nothing is written to the source any
/// more, as nothing could then end the wait.
fn wait_while(out: &Queue, busy: impl Fn() -> bool) -> io::Result<()> {
    let mut misses = 0u32;
    while busy() {
        if out.is_closed() { return Err(ErrorKind::BrokenPipe.into()); }
        misses = misses.saturating_add(1);
        if misses <= 16 { pause(misses) } else { thread::sleep(Duration::from_millis(5)) }
    }
    Ok(())
}

/// Source ports that the associations of this user's services closed in the
/// last HOLD_SECS. The kernel may offer such a port again at once; the
/// services pass over it. A closed port stays neither bound nor open, so it
/// costs no descriptor and holds no datagrams.
struct Recent {
    /// Shared by the services of this user, in its runtime directory.
    file: Option<File>,
    /// This service's own ports, also when there is no shared table.
    own: Vec<AtomicU32>,
    failed: AtomicBool,
}

impl Recent {
    fn open() -> Self {
        let file = runtime_file("qubes-connect-udp.ports").and_then(|f| {
            if f.metadata()?.len() < TABLE { f.set_len(TABLE)?; }
            Ok(f)
        });
        let file = match file {
            Ok(f) => Some(f),
            Err(e) => {
                if e.kind() != ErrorKind::NotFound { eprintln!("qubes.ConnectUDP: table of recent ports: {e}"); }
                None
            }
        };
        Self { file, own: (0..1 << 16).map(|_| AtomicU32::new(0)).collect(), failed: AtomicBool::new(false) }
    }

    /// Seconds since boot plus one, so that 0 means never.
    fn now() -> u32 { sys::boot_seconds() as u32 + 1 }

    fn report(&self, e: &io::Error) {
        if !self.failed.swap(true, Relaxed) { eprintln!("qubes.ConnectUDP: table of recent ports: {e}"); }
    }

    /// When "port" was last closed, 0 if never.
    fn closed(&self, port: u16) -> u32 {
        let mut closed = self.own[usize::from(port)].load(Relaxed);
        if let Some(f) = &self.file {
            let mut entry = [0u8; 4];
            match f.read_exact_at(&mut entry, u64::from(port) * 4) {
                Ok(()) => closed = closed.max(u32::from_ne_bytes(entry)),
                Err(e) => self.report(&e),
            }
        }
        closed
    }

    /// Records "port" as closed now. Called while the port is still bound,
    /// so no other service can be offered it before the entry is there.
    fn release(&self, port: u16) {
        let now = Self::now();
        self.own[usize::from(port)].store(now, Relaxed);
        if let Some(f) = &self.file {
            if let Err(e) = f.write_all_at(&now.to_ne_bytes(), u64::from(port) * 4) { self.report(&e); }
        }
    }
}

/// Whether a port closed at second "closed" (0: never) is still passed over
/// at second "now". Both are whole seconds: the hold lasts a second longer,
/// so that it is never shorter than HOLD_SECS. A time before "closed" is
/// from before a restart of the clock, so the port is not recent.
fn within_hold(closed: u32, now: u32) -> bool { closed != 0 && now >= closed && now - closed <= HOLD_SECS }

/// What the input and the reply thread share about one association id.
#[derive(Default)]
struct Lane {
    /// The open association's socket and its source port, until the reply
    /// thread retires it.
    udp: Mutex<Option<(Arc<UdpSocket>, u16)>>,
    /// Close frames received for this id, and confirmations queued for them.
    /// Every close is confirmed once, after the replies of the association
    /// it ends, and the id is opened again only once all are.
    closes: AtomicU64,
    confirmed: AtomicU64,
    /// A close the source sent, not one at the end of its input.
    from_source: AtomicBool,
}

struct Shared {
    lanes: Vec<Lane>,
    /// Every open association's socket, and the wake event.
    epoll: Epoll,
    wake: Event,
    /// Per id: a close the reply thread has not seen yet. One entry stands
    /// for every close of that id counted so far.
    closing: Mutex<Vec<bool>>,
    recent: Recent,
    /// Set as the service ends: no association is opened any more.
    ending: AtomicBool,
}

impl Shared {
    fn socket(&self, id: usize) -> Option<Arc<UdpSocket>> { lock(&self.lanes[id].udp).as_ref().map(|(u, _)| Arc::clone(u)) }

    /// Records the source ports of the associations still open, which are
    /// still bound, as the service is about to end.
    fn release_open(&self) {
        self.ending.store(true, Release);
        for lane in &self.lanes {
            if let Some((_, port)) = lock(&lane.udp).as_ref() { self.recent.release(*port); }
        }
    }

    /// Wakes the reply thread.
    fn poke(&self) {
        if let Err(e) = self.wake.notify() { eprintln!("qubes.ConnectUDP: wake: {e}"); }
    }

    /// Asks the reply thread to confirm one more close of "id".
    fn close(&self, out: &Queue, id: usize) -> io::Result<()> {
        let lane = &self.lanes[id];
        lane.closes.fetch_add(1, Release);
        lock(&self.closing)[id] = true;
        self.poke();
        wait_while(out, || {
            lane.closes.load(Relaxed) - lane.confirmed.load(Acquire) + out.controls(id) as u64 > CLOSES
        })
    }

    /// Waits until every close of "id" is confirmed.
    fn confirmed(&self, out: &Queue, id: usize) -> io::Result<()> {
        let lane = &self.lanes[id];
        wait_while(out, || lane.confirmed.load(Acquire) != lane.closes.load(Relaxed))
    }
}

/// Reads a batch of queued datagrams from "udp" into "batch"; returns how
/// many, 0 if none.
fn read_batch(udp: &UdpSocket, batch: &mut RecvBatch) -> io::Result<usize> {
    loop {
        return match batch.recv(udp.as_raw_fd(), libc::MSG_DONTWAIT) {
            Ok(n) => Ok(n),
            // A closed port in the target app: nothing to forward.
            Err(e) if matches!(errno(&e), libc::EINTR | libc::ECONNREFUSED) => continue,
            Err(e) if errno(&e) == libc::EAGAIN => Ok(0),
            Err(e) => Err(e),
        };
    }
}

/// Room for one more batch of the largest replies of association "id".
fn fits(out: &Queue, id: usize) -> bool { out.room(id) >= REPLY_BATCH * (HEAD + MAX) }

struct Reader { batch: RecvBatch, frames: Vec<u8>, dest: SocketAddrV4 }

impl Reader {
    /// Queues up to "limit" replies of association "id". True when it
    /// stopped because that association's share of the queue is full.
    fn read(&mut self, udp: &UdpSocket, id: usize, limit: usize, out: &Queue) -> io::Result<bool> {
        let dest = self.dest;
        let mut left = limit;
        while left > 0 {
            if !fits(out, id) { return Ok(true); }
            let got = read_batch(udp, &mut self.batch)?;
            if got == 0 { break; }
            self.frames.clear();
            for i in 0..got {
                let (data, from) = self.batch.get(i);
                // Queued before the socket was connected, from another port.
                if from != Some(dest) { continue; }
                self.frames.push(id as u8);
                self.frames.extend_from_slice(&u16::try_from(data.len()).map_err(|_| invalid("reply length"))?.to_be_bytes());
                self.frames.extend_from_slice(data);
            }
            // Beyond the queue's limits the replies are dropped, as a full
            // socket would drop them.
            out.push(id, &self.frames, false);
            left = left.saturating_sub(got);
            if got < REPLY_BATCH { break; }
        }
        Ok(false)
    }
}

/// Confirms the outstanding closes of "id". The association's socket is
/// closed first, so nothing of it can follow the confirmations. Its replies
/// still queued or in the socket are dropped, as the source delivers no
/// replies of a closing association.
fn confirm(shared: &Shared, id: usize, out: &Queue, blocked: &mut Vec<usize>) -> io::Result<()> {
    let lane = &shared.lanes[id];
    let closes = lane.closes.load(Acquire);
    let done = lane.confirmed.load(Relaxed);
    if closes == done { return Ok(()); }
    let open = {
        let mut slot = lock(&lane.udp);
        // Recorded while the port is still bound and still in its lane, so
        // that no exit path can miss it.
        if let Some((_, port)) = slot.as_ref() { shared.recent.release(*port); }
        slot.take()
    };
    if let Some((udp, _)) = open {
        blocked.retain(|&b| b != id);
        // The socket closes as its last reference goes, after this.
        shared.epoll.delete(udp.as_raw_fd())?;
    }
    // After a close from the source, which drops what is still queued for
    // a closing association, that is dropped here, so that it does not hold
    // the confirmation back. At the end of the input the source still reads:
    // its replies come first.
    if lane.from_source.swap(false, Relaxed) { out.drop_data(id); }
    for _ in done..closes { out.push(id, &close_frame(id), true); }
    lane.confirmed.store(closes, Release);
    Ok(())
}

/// Reads the replies of every association, frames them and queues them for
/// qrexec, and confirms closes. While an association's share of the queue is
/// full its socket is not read: its replies wait in the kernel's buffer
/// rather than being dropped.
fn replies(shared: &Shared, out: &Queue, dest: SocketAddrV4) -> io::Result<()> {
    let mut reader = Reader { batch: RecvBatch::new(REPLY_BATCH, MAX), frames: Vec::with_capacity(REPLY_BATCH * (HEAD + MAX)),
                              dest };
    let mut ready = Vec::with_capacity(64);
    let mut blocked: Vec<usize> = Vec::new();
    loop {
        // Room frees up as qrexec takes data: look again soon.
        let timeout = if blocked.is_empty() { 100 } else { 1 };
        shared.epoll.wait(timeout, &mut ready)?;
        for &(token, events) in &ready {
            if token == WAKE {
                shared.wake.clear()?;
                continue;
            }
            let id = token as usize;
            let udp = match shared.socket(id) { Some(u) => u, None => continue };
            if events & libc::EPOLLERR as u32 != 0 {
                // "Port unreachable" from the destination. Unless taken, the
                // error is reported again at once.
                sys::get_int_opt(udp.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR)?;
            }
            if events & libc::EPOLLIN as u32 != 0 && reader.read(&udp, id, TURN * REPLY_BATCH, out)? {
                shared.epoll.modify(udp.as_raw_fd(), token, 0)?;
                blocked.push(id);
            }
        }
        let closing: Vec<usize> = {
            let mut pending = lock(&shared.closing);
            (0..PEERS).filter(|&id| std::mem::take(&mut pending[id])).collect()
        };
        for id in closing { confirm(shared, id, out, &mut blocked)?; }
        let mut i = 0;
        while i < blocked.len() {
            let id = blocked[i];
            if !fits(out, id) { i += 1; continue; }
            if let Some(udp) = shared.socket(id) { shared.epoll.modify(udp.as_raw_fd(), id as u64, libc::EPOLLIN as u32)?; }
            blocked.swap_remove(i);
        }
    }
}

struct Association { udp: Arc<UdpSocket>, local: SocketAddrV4 }

/// Takes the port closed longest ago out of "passed".
fn oldest(passed: &mut Vec<(UdpSocket, SocketAddrV4, u32)>) -> Option<(UdpSocket, SocketAddrV4)> {
    let i = (0..passed.len()).min_by_key(|&i| passed[i].2)?;
    let (udp, local, _) = passed.swap_remove(i);
    Some((udp, local))
}

fn open_association(target: u16, recent: &Recent) -> io::Result<Association> {
    // Ports passed over stay bound until one is found, so the kernel offers
    // another each time. When none is found, the one closed longest ago is
    // taken. The target port itself is never taken: a socket connected to
    // its own port would return the source's datagrams to it.
    let mut passed: Vec<(UdpSocket, SocketAddrV4, u32)> = Vec::new();
    // A drawn target port also stays bound, so it is not drawn again.
    let mut target_port: Option<UdpSocket> = None;
    let (udp, local) = loop {
        let udp = match UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            Ok(udp) => udp,
            // No port (EADDRINUSE for port 0) or descriptor left: the oldest
            // of those passed over.
            Err(e) if matches!(errno(&e), libc::EADDRINUSE | libc::EMFILE | libc::ENFILE) => {
                match oldest(&mut passed) { Some(b) => break b, None => return Err(e) }
            }
            Err(e) => return Err(e),
        };
        let local = match udp.local_addr()? { SocketAddr::V4(local) => local, _ => return Err(invalid("socket address")) };
        if local.port() == target {
            target_port = Some(udp);
        } else {
            let closed = recent.closed(local.port());
            if !within_hold(closed, Recent::now()) { break (udp, local); }
            passed.push((udp, local, closed));
        }
        if passed.len() + usize::from(target_port.is_some()) >= TRIES {
            match oldest(&mut passed) { Some(b) => break b, None => return Err(invalid("no free source port")) }
        }
    };
    drop((passed, target_port));
    udp.connect((Ipv4Addr::LOCALHOST, target))?;
    // Replies wait here while qrexec is busy. Linux caps the request at
    // net.core.rmem_max and charges only what is queued.
    sys::set_int_opt(udp.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, 4 * 1024 * 1024)?;
    Ok(Association { udp: Arc::new(udp), local })
}

fn frames(target: u16, shared: &Shared, out: &Queue) -> io::Result<()> {
    let mut egress = Egress::new();
    let dest = SocketAddrV4::new(Ipv4Addr::LOCALHOST, target);
    let mut gate: Option<Gate> = None;
    let mut probed = false;
    let mut slots: Vec<Option<Association>> = (0..PEERS).map(|_| None).collect();
    // Keep draining the qrexec stream during brief local UDP backpressure:
    // at most 32 blocks of 64 KiB queued per call, plus the block in use.
    let (send, recv) = mpsc::sync_channel::<io::Result<Vec<u8>>>(32);
    let (give_back, free) = mpsc::channel::<Vec<u8>>();
    thread::Builder::new().name("qrexec-input".into()).spawn(move || {
        let mut stdin = io::stdin().lock();
        loop {
            let mut block = free.try_recv().unwrap_or_default();
            block.resize(65536, 0);
            let len = match stdin.read(&mut block) {
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    // The receiving end is gone only when the service is exiting.
                    if send.send(Err(e)).is_err() {}
                    break;
                }
            };
            if len == 0 { break; }
            block.truncate(len);
            if send.send(Ok(block)).is_err() { break; }
        }
    })?;
    let mut input = vec![0u8; 512 * 1024];
    let (mut end, mut eof) = (0, false);
    // Bytes of the stream handled before "input". The source learns from the
    // reports that this service runs and works through its input, however
    // slowly, and when it has handled a close.
    let mut handled = 0u64;
    let mut reports = Reports { sent: 0, at: Instant::now(), due: false };
    out.push(REPORTS, &progress_frame(0), true);
    // Frames looked at since the clock was last read for a report.
    let mut ticks = 0u32;
    // True while a receiver that stopped reading gets datagrams regardless.
    let mut flooding = false;
    let mut checked = Instant::now();
    let mut lock_failures = 0u32;
    loop {
        let mut wait = true;
        while !eof && input.len() - end >= 65536 {
            let block = match recv.try_recv() {
                Ok(b) => Some(b),
                Err(mpsc::TryRecvError::Disconnected) => None,
                Err(mpsc::TryRecvError::Empty) if !wait => break,
                Err(mpsc::TryRecvError::Empty) => {
                    // Everything so far is handled: the source hears so
                    // within REPORT while the service waits for more. If a
                    // report waits its turn or is still queued, it goes
                    // soon; if input came in since, the count is repeated
                    // in time.
                    reports.offer(out, handled);
                    let patience = if handled == reports.sent { reports.patience() } else { Some(REPORT) };
                    match patience {
                        None => recv.recv().ok(),
                        Some(t) => match recv.recv_timeout(t) {
                            Ok(b) => Some(b),
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                if handled == reports.sent { reports.repeat(out); }
                                break;
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => None,
                        },
                    }
                }
            };
            match block {
                Some(value) => {
                    let b = value?;
                    input[end..end + b.len()].copy_from_slice(&b);
                    end += b.len();
                    // The reader may already be at end of file.
                    if give_back.send(b).is_err() {}
                    if handled == reports.sent { reports.input(out); }
                }
                None => eof = true,
            }
            wait = false;
        }
        let mut start = 0;
        let mut stalled: Option<Instant> = None;
        let mut misses = 0u32;
        let mut collisions = 0u32;
        loop {
            ticks += 1;
            if ticks >= 16 {
                ticks = 0;
                reports.offer(out, handled + start as u64);
            }
            let f = match frame(&input[start..end])? { Some(f) => f, None => break };
            let (id, n) = match f {
                Frame::Close(id) => {
                    start += HEAD;
                    slots[id] = None;
                    shared.lanes[id].from_source.store(true, Relaxed);
                    shared.close(out, id)?;
                    continue;
                }
                Frame::Data(id, n) => (id, n),
                Frame::Progress(_) => return Err(invalid("progress report from the source")),
            };
            if slots[id].is_none() {
                // Confirmations for the associations before come first.
                shared.confirmed(out, id)?;
                match open_association(target, &shared.recent) {
                    Ok(a) => {
                        if !probed {
                            gate = Gate::open(a.local, dest).map(Gate::with_turns);
                            probed = true;
                        }
                        {
                            let mut slot = lock(&shared.lanes[id].udp);
                            // The service is ending: its ports are being recorded.
                            if shared.ending.load(Acquire) {
                                shared.recent.release(a.local.port());
                                return Err(io::Error::new(ErrorKind::Other, "the service is ending"));
                            }
                            *slot = Some((Arc::clone(&a.udp), a.local.port()));
                        }
                        shared.epoll.add(a.udp.as_raw_fd(), id as u64, libc::EPOLLIN as u32)?;
                        slots[id] = Some(a);
                    }
                    Err(e) => {
                        // Lost, as a datagram without a socket would be.
                        eprintln!("qubes.ConnectUDP: no UDP socket for a sender: {e}");
                        start += HEAD + n;
                        continue;
                    }
                }
            }
            let a = match slots[id].as_ref() { Some(a) => a, None => continue };
            let mut sent = 0;
            let mut broken = false;
            let mut retry = false;
            let mut no_turns = false;
            match (gate.as_ref(), flooding) {
                (Some(g), false) => {
                    let permit = match g.turn(target) {
                        Ok(Some(p)) => { lock_failures = 0; Some(p) }
                        // Another service holds the turn for one look and
                        // send; one that holds it longer is not waited for.
                        Ok(None) => {
                            collisions += 1;
                            retry = collisions <= TURN_TRIES;
                            None
                        }
                        Err(e) => {
                            eprintln!("qubes.ConnectUDP: send turn: {e}");
                            lock_failures += 1;
                            None
                        }
                    };
                    no_turns = lock_failures >= 3;
                    if !retry {
                        collisions = 0;
                        match g.room(a.local, dest) {
                            Ok(Room::Used { used, size, .. }) => {
                                sent = egress.send(&a.udp, None, id, &input[start..end], Some(Budget::new(used, size)))?;
                            }
                            // Nobody listens on the port: these datagrams are
                            // lost, exactly as with plain UDP.
                            Ok(Room::NoReceiver) => sent = run_len(&input[start..end], id),
                            Err(_) => broken = true,
                        }
                    }
                    drop(permit);
                }
                _ => {
                    sent = egress.send(&a.udp, None, id, &input[start..end], None)?;
                    if flooding && checked.elapsed() >= Duration::from_millis(1) {
                        checked = Instant::now();
                        match gate.as_ref().map(|g| g.room(a.local, dest)) {
                            Some(Ok(Room::Used { used, size, .. })) => flooding = used > size / 2,
                            Some(Ok(Room::NoReceiver)) => flooding = false,
                            Some(Err(_)) => broken = true,
                            None => {}
                        }
                    }
                }
            }
            if no_turns {
                if let Some(g) = gate.as_mut() { g.without_turns(); }
                lock_failures = 0;
            }
            // What was sent stays sent, whatever happens to the probe.
            start += sent;
            if broken {
                // The probe stopped answering: plain UDP sending from now on.
                gate = None;
                flooding = false;
                continue;
            }
            if sent > 0 {
                stalled = None;
                misses = 0;
                continue;
            }
            misses = (misses + 1).min(16);
            if !retry && !flooding && gate.is_some() && stalled.get_or_insert_with(Instant::now).elapsed() >= PATIENCE {
                flooding = true;
                continue;
            }
            pause(misses);
        }
        input.copy_within(start..end, 0);
        end -= start;
        handled += start as u64;
        if eof {
            if end != 0 { return Err(invalid("incomplete frame")); }
            // The source learns how far the service got before it ends, once
            // a report still queued is on its way.
            if handled != reports.sent {
                wait_while(out, || out.unsent_controls(REPORTS) > 0)?;
                out.push(REPORTS, &progress_frame(handled), true);
            }
            // Every association still open is closed and confirmed, after
            // its queued replies, before the stream ends.
            for (id, slot) in slots.iter_mut().enumerate() {
                if slot.take().is_some() { shared.close(out, id)?; }
            }
            for id in 0..PEERS { shared.confirmed(out, id)?; }
            return Ok(());
        }
    }
}

/// The service's progress reports to the source; at most one waits in the
/// output at a time. "due": input came in since the last report.
struct Reports { sent: u64, at: Instant, due: bool }

impl Reports {
    /// Reports that "done" bytes of the stream are handled, unless that was
    /// reported already or the last report is still queued; at most once
    /// per REPORT, as every report is a write back through qrexec and a
    /// service under load runs out of input many times a second.
    fn offer(&mut self, out: &Queue, done: u64) {
        if done == self.sent || self.at.elapsed() < REPORT || out.unsent_controls(REPORTS) > 0 { return; }
        if out.push(REPORTS, &progress_frame(done), true) { *self = Self { sent: done, at: Instant::now(), due: false }; }
    }

    /// Input came in. While the frame it belongs to is incomplete, the same
    /// count goes again, at most once a second and at most a second later:
    /// the source hears that the service is there and taking it in.
    fn input(&mut self, out: &Queue) {
        self.due = true;
        self.repeat(out);
    }

    fn repeat(&mut self, out: &Queue) {
        if !self.due || self.at.elapsed() < Duration::from_secs(1) || out.unsent_controls(REPORTS) > 0 { return; }
        if out.push(REPORTS, &progress_frame(self.sent), true) { self.at = Instant::now(); self.due = false; }
    }

    /// How long input may be waited for before a report is due, if one is.
    fn patience(&self) -> Option<Duration> {
        self.due.then(|| Duration::from_secs(1).saturating_sub(self.at.elapsed()).max(REPORT))
    }
}

/// How a worker thread ended.
enum End { Input(io::Result<()>), Output(io::Result<()>) }

fn run() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let text = args.next().ok_or_else(|| invalid("expected one port"))?;
    let target = text.parse::<u16>().map_err(|_| invalid("invalid port"))?;
    if target == 0 || target.to_string() != text || args.next().is_some() { return Err(invalid("invalid port")); }
    let wake = Event::new()?;
    let epoll = Epoll::new()?;
    epoll.add(wake.as_raw_fd(), WAKE, libc::EPOLLIN as u32)?;
    let shared = Arc::new(Shared { lanes: (0..PEERS).map(|_| Lane::default()).collect(), epoll, wake,
                                   closing: Mutex::new(vec![false; PEERS]), recent: Recent::open(),
                                   ending: AtomicBool::new(false) });
    let out = Arc::new(Queue::new(PEERS + 1, REPLIES, REPLY_SHARE));
    let (s, o) = (Arc::clone(&shared), Arc::clone(&out));
    thread::Builder::new().name("udp-replies".into()).spawn(move || {
        if let Err(e) = replies(&s, &o, SocketAddrV4::new(Ipv4Addr::LOCALHOST, target)) {
            eprintln!("qubes.ConnectUDP: reply path: {e}");
            s.release_open();
            std::process::exit(1);
        }
    })?;
    let (done, ended) = mpsc::channel();
    let (o, d) = (Arc::clone(&out), done.clone());
    let stdout = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    thread::Builder::new().name("qrexec-output".into()).spawn(move || {
        let mut stdout = stdout;
        // The receiver is gone only once the service has decided to exit.
        if d.send(End::Output(o.drain_to(&mut stdout))).is_err() {}
    })?;
    let (s, o) = (Arc::clone(&shared), Arc::clone(&out));
    thread::Builder::new().name("udp-requests".into()).spawn(move || {
        if done.send(End::Input(frames(target, &s, &o))).is_err() {}
    })?;
    let quiet = |r: io::Result<()>| match r { Err(e) if gone(&e) => Ok(()), r => r };
    let result = (|| {
        let result = match ended.recv() {
            Ok(End::Input(result)) => result,
            // Nothing reaches the source any more: the call is over.
            Ok(End::Output(written)) => return quiet(written),
            Err(_) => return Err(invalid("worker ended")),
        };
        // A source that sent invalid frames is owed nothing more.
        quiet(result)?;
        // Whatever was queued for the source, confirmations included, is
        // written before the service exits.
        out.finish();
        match ended.recv() {
            Ok(End::Output(written)) => quiet(written),
            _ => Err(invalid("writer ended")),
        }
    })();
    shared.release_open();
    result
}

fn main() {
    if let Err(e) = run() {
        eprintln!("qubes.ConnectUDP: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closed_port_is_passed_over_for_at_least_a_minute() {
        // Seconds are counted from 1 and rounded down: closed at 100.9 s is
        // second 101, and at 160.0 s, second 161, only 59.1 s have passed.
        assert!(within_hold(101, 161));
        assert!(!within_hold(101, 162));
        assert!(!within_hold(0, 5));
    }
}
