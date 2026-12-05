#![forbid(unsafe_code)]
//! qvm-connect-udp [LOCALPORT]:QUBE:PORT: listens on 127.0.0.1:LOCALPORT and
//! forwards each local sender's datagrams to 127.0.0.1:PORT in QUBE through
//! qubes.ConnectUDP+PORT. Every sender is an association with its own id on
//! one shared qrexec call, so a single qrexec process and stream carry all of
//! them, and each sender's socket gets back only that sender's replies.
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind, IoSlice, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::{Acquire, Relaxed, Release}};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use connect_udp::egress::{close_frame, frame, pause, run_len, Budget, Egress, Frame, HEAD, MAX, PEERS, PROGRESS_LEN};
use connect_udp::outbox::Queue;
use connect_udp::room::{Gate, Room};
use connect_udp::sys::{self, errno, RecvBatch};

const BLOCK: usize = 65536;
/// Limits of the queue toward qrexec, across all senders and for one sender.
const BACKLOG: usize = 40 * 1024 * 1024;
const SHARE: usize = 24 * 1024 * 1024;
const BATCH: usize = 64;
/// Replies held for local senders whose socket is full, for one sender and
/// for all: a slow sender does not hold up replies to the others on the
/// shared call.
const REPLY_QUEUE: usize = 2 * 1024 * 1024;
const REPLY_QUEUES: usize = 32 * 1024 * 1024;
const IDLE_SECS: u64 = 60;
/// How long a local sender that reads nothing holds its replies back. After
/// that they are sent regardless and the kernel drops what does not fit, as
/// with plain UDP, until the sender has emptied half of its buffer.
const PATIENCE: Duration = Duration::from_millis(250);
/// Replies still delivered after the qrexec stream ended.
const LINGER: Duration = Duration::from_secs(1);
/// A call ends when its target sends nothing for this long while it owes
/// something.
const STALL: Duration = Duration::from_secs(10);
/// How often the reply thread looks whether the target has been silent too
/// long; also the longest it waits in one read.
const LOOK: Duration = Duration::from_millis(100);
/// How often a quiet sender is checked for a closed socket.
const CHECK: Duration = Duration::from_secs(1);
/// A sender's datagram that comes this many milliseconds after its previous
/// one is checked for coming from a new socket that took a closed sender's
/// port, as DNS clients' sockets do. A sender that streams pays nothing.
const PAUSE: u64 = 10;
/// A new sender waits this long at most for an association, while all are
/// taken or the previous call is ending; meanwhile this much of its traffic,
/// and of all waiting senders', is held.
const WAIT: Duration = Duration::from_secs(1);
const WAIT_BYTES: usize = 1024 * 1024;
const WAITING_BYTES: usize = 8 * 1024 * 1024;
const WAITING: usize = 1024;
/// While senders wait, closed ones are looked for at most this often.
const SCAN: Duration = Duration::from_millis(100);

fn invalid(msg: &'static str) -> io::Error { io::Error::new(ErrorKind::InvalidInput, msg) }
/// Milliseconds since "start".
fn stamp(start: Instant) -> u64 { start.elapsed().as_millis() as u64 }

/// A running clock: milliseconds of its reader's running time, a gap between
/// two readings counting as at most a second. When the qube is paused or
/// suspended, the time does not count against the target or a sender. The
/// reply thread keeps one for the silence rule; the listener thread keeps
/// another for its senders' traffic, which the reply thread reads.
struct Running { last: u64, total: u64 }

impl Running {
    fn now(&mut self, start: Instant) -> u64 {
        let ms = stamp(start);
        self.total += ms.saturating_sub(self.last).min(1000);
        self.last = ms;
        self.total
    }
}

/// What the target reported last: the bytes of the stream it has handled, 0
/// before its first report; None before its first byte, when it does not run
/// yet. Set by the reply thread.
#[derive(Default)]
struct Reported { handled: AtomicU64, started: AtomicBool }

impl Reported {
    fn get(&self) -> Option<u64> { self.started.load(Acquire).then(|| self.handled.load(Acquire)) }
}

/// The owner of an association whose sender's socket was already gone when
/// it got the association. 0 stands for an owner that could not be looked up.
const NO_SOCKET: u64 = u64::MAX;

/// Association states. The reader moves FREE to ACTIVE and ACTIVE to CLOSING;
/// only the call's reply thread moves CLOSING to FREE, once the target has
/// confirmed that nothing more of that association follows.
const FREE: u64 = 0;
const ACTIVE: u64 = 1;
const CLOSING: u64 = 2;

fn pack(state: u64, a: SocketAddrV4) -> u64 {
    state << 48 | u64::from(a.port()) << 32 | u64::from(u32::from(*a.ip()))
}

fn unpack(v: u64) -> (u64, SocketAddrV4) {
    (v >> 48, SocketAddrV4::new(Ipv4Addr::from(v as u32), (v >> 32) as u16))
}

/// The associations of one call, shared with its writer and reply threads.
struct Table {
    slots: Vec<AtomicU64>,
    /// Per id: the cookie of the sender's socket, the only socket that gets
    /// its replies; stored before the id becomes ACTIVE.
    owner: Vec<AtomicU64>,
    /// Per id: when the sender last had traffic, its datagrams or its
    /// replies, on the listener's running clock.
    activity: Vec<AtomicU64>,
    /// The local sender's socket is gone, or another one is in its place:
    /// close the association.
    gone: Vec<AtomicBool>,
    /// The id, plus one, of what may be a reply coming in at the front of
    /// the stream; 0 if nothing is.
    incoming: AtomicU64,
    /// The writer waits for the stream to take more: until it does, the
    /// target owes taking it.
    stuck: AtomicBool,
    /// The listener's running clock, as its main loop last read it.
    clock: Arc<AtomicU64>,
}

impl Table {
    fn new(clock: Arc<AtomicU64>) -> Self {
        let words = || (0..PEERS).map(|_| AtomicU64::new(0)).collect();
        Self { slots: words(), owner: words(), activity: words(),
               gone: (0..PEERS).map(|_| AtomicBool::new(false)).collect(), incoming: AtomicU64::new(0),
               stuck: AtomicBool::new(false), clock }
    }
    fn state(&self, id: usize) -> u64 { unpack(self.slots[id].load(Acquire)).0 }
    /// Only the reply thread frees an id, after everything it did for the
    /// association before, so nothing of that one reaches the next sender.
    fn free(&self, id: usize) {
        self.gone[id].store(false, Relaxed);
        self.slots[id].store(pack(FREE, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)), Release);
    }
}

/// Whether a local sender that stopped reading gets its replies regardless.
#[derive(Default)]
struct Latch { flooding: bool, checked: Option<Instant> }

/// Delivers replies to local senders: what fits in a sender's socket now is
/// sent at once; the rest waits in that sender's queue until it has read.
struct Delivery<'a> {
    udp: &'a UdpSocket,
    listener: SocketAddrV4,
    gate: Option<Gate>,
    egress: Egress,
}

impl Delivery<'_> {
    /// Sends from the run of frames of "id" at the front of "buf" to "to",
    /// the sender whose socket has cookie "owner": what fits in its socket,
    /// or everything while "latch" is set. Returns the bytes consumed, and
    /// whether the sender's socket is gone.
    fn send(&mut self, latch: &mut Latch, id: usize, to: SocketAddrV4, owner: u64, buf: &[u8])
            -> io::Result<(usize, bool)> {
        if owner == NO_SOCKET { return Ok((run_len(buf, id), true)); }
        let look = !latch.flooding || latch.checked.map_or(true, |t| t.elapsed() >= Duration::from_millis(1));
        let room = match self.gate.as_ref() {
            Some(gate) if look => {
                latch.checked = Some(Instant::now());
                match gate.room(self.listener, to) {
                    // Another socket took the port after the sender closed its
                    // own: nothing of the sender's goes to it.
                    Ok(Room::Used { cookie, .. }) if owner != 0 && cookie != owner => return Ok((run_len(buf, id), true)),
                    Ok(Room::Used { used, size, .. }) => Some((used, size)),
                    // The exact lookup the kernel does for this datagram found
                    // no socket: it would be dropped. The sender has closed
                    // its socket.
                    Ok(Room::NoReceiver) => return Ok((run_len(buf, id), true)),
                    Err(_) => {
                        // The probe stopped answering: plain UDP sending from now on.
                        self.gate = None;
                        None
                    }
                }
            }
            _ => None,
        };
        if let Some((used, size)) = room {
            if latch.flooding { latch.flooding = used > size / 2; }
        }
        let budget = match room { Some((used, size)) if !latch.flooding => Some(Budget::new(used, size)), _ => None };
        Ok((self.egress.send(self.udp, Some(to), id, buf, budget)?, false))
    }
}

/// Replies held for one local sender.
#[derive(Default)]
struct Held { bytes: VecDeque<u8>, since: Option<Instant>, latch: Latch }

fn replies(stream: UnixStream, udp: UdpSocket, table: &Table, queue: &Queue, reported: &Reported,
           quit: &AtomicBool, start: Instant) -> io::Result<()> {
    let listener = match udp.local_addr()? { SocketAddr::V4(a) => a, _ => return Err(invalid("listener address")) };
    let gate = Gate::open(listener, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1));
    let mut out = Delivery { udp: &udp, listener, gate, egress: Egress::new() };
    let mut input = vec![0u8; 1024 * 1024];
    let (mut begin, mut end) = (0usize, 0usize);
    let mut held: Vec<Held> = (0..PEERS).map(|_| Held::default()).collect();
    // Ids with held replies, and the bytes held for all of them.
    let mut waiting: Vec<usize> = Vec::new();
    let mut total = 0usize;
    let mut misses = 0u32;
    // Set when the stream ended: held replies are still delivered until then.
    let mut ended: Option<(Instant, io::Result<()>)> = None;
    // The silence rule is decided here, where the target's bytes are read.
    // From the target's first byte on, while it owes something (bytes of the
    // stream it has not reported handling, bytes the stream does not take,
    // or the confirmation of a close), it has STALL on the running clock to
    // send anything at all. A read that returns bytes is dated after it, one
    // that finds none before it, and the call ends only on a read that finds
    // none. "owed_end" is where the stream ended when the silence began.
    let mut clock = Running { last: stamp(start), total: 0 };
    let (mut done, mut heard, mut owed_since, mut owed_end) = (None::<u64>, 0u64, None::<u64>, 0u64);
    let owes = |report: Option<u64>| report.map_or(false, |h| queue.stream_end() > h || table.stuck.load(Acquire))
        || (0..PEERS).any(|i| table.state(i) == CLOSING);
    let mut looked = Instant::now();
    loop {
        // The listener ended the call itself: nothing is delivered any more.
        if quit.load(Acquire) { return Ok(()); }
        if let Some((at, _)) = &ended {
            if waiting.is_empty() || at.elapsed() >= LINGER {
                // Replies still held when LINGER runs out are dropped.
                let (_, result) = ended.take().ok_or_else(|| invalid("reply state"))?;
                return result;
            }
        }
        let mut moved = false;
        if ended.is_none() {
            let look = done.is_some() && looked.elapsed() >= LOOK;
            let flags = if waiting.is_empty() && !look { 0 } else { libc::MSG_DONTWAIT };
            let before = if look { clock.now(start) } else { 0 };
            match sys::recv(stream.as_raw_fd(), &mut input[end..], flags) {
                Ok(0) => {
                    let result = if begin == end { Ok(()) } else { Err(invalid("incomplete reply frame")) };
                    ended = Some((Instant::now(), result));
                }
                Ok(n) => {
                    end += n;
                    moved = true;
                    heard = clock.now(start);
                    // The target runs from its first byte on, report or not.
                    if done.is_none() {
                        done = Some(0);
                        reported.started.store(true, Release);
                    }
                    // Complete replies are their senders' traffic from the
                    // moment they are read, before those ahead of them are
                    // delivered.
                    let (now, mut pos, mut last) = (table.clock.load(Relaxed), begin, usize::MAX);
                    while let Ok(Some(f)) = frame(&input[pos..end]) {
                        pos += match f {
                            Frame::Data(id, n) => {
                                if id != last { table.activity[id].store(now, Relaxed); }
                                last = id;
                                HEAD + n
                            }
                            Frame::Close(_) => HEAD,
                            Frame::Progress(_) => PROGRESS_LEN,
                        };
                    }
                }
                Err(e) if errno(&e) == libc::EAGAIN && look => {
                    looked = Instant::now();
                    if !owes(done) {
                        owed_since = None;
                    } else if owed_since.is_none() {
                        owed_since = Some(before);
                        owed_end = queue.stream_end();
                    }
                    if owed_since.map_or(false, |t| before.saturating_sub(t.max(heard)) >= STALL.as_millis() as u64) {
                        eprintln!("qvm-connect-udp: the target sends nothing; ending the call");
                        return Ok(());
                    }
                }
                Err(e) if matches!(errno(&e), libc::EAGAIN | libc::EINTR) => {}
                Err(e) => ended = Some((Instant::now(), Err(e))),
            }
        }
        // A report or a confirmation may pay off all that was owed: debt
        // after it then counts from when it is seen.
        let mut settled = false;
        loop {
            let f = match frame(&input[begin..end]) {
                Ok(Some(f)) => f,
                Ok(None) => {
                    // What may be the start of a reply keeps its sender from
                    // being taken for idle, however slowly the rest arrives.
                    let next = match &input[begin..end] {
                        [] => 0,
                        [id] | [id, _] => u64::from(*id) + 1,
                        [id, hi, lo, ..] if usize::from(u16::from_be_bytes([*hi, *lo])) <= MAX => u64::from(*id) + 1,
                        _ => 0,
                    };
                    table.incoming.store(next, Release);
                    break;
                }
                Err(_) => {
                    // Frames before the bad one are still delivered.
                    if ended.is_none() { ended = Some((Instant::now(), Err(invalid("invalid reply frame")))); }
                    end = begin;
                    break;
                }
            };
            let id = match f {
                Frame::Close(id) => {
                    begin += HEAD;
                    // A confirmation for an association that is not closing is ignored.
                    if table.state(id) == CLOSING {
                        // The target cannot have seen a close still queued
                        // here; freeing its id would let closes pile up.
                        if queue.unsent_controls(id) > 0 { return Err(invalid("confirmation of an unsent close")); }
                        total -= held[id].bytes.len();
                        held[id] = Held::default();
                        waiting.retain(|&w| w != id);
                        table.free(id);
                    }
                    settled = true;
                    continue;
                }
                Frame::Progress(handled) => {
                    begin += PROGRESS_LEN;
                    // Reports only grow, and cannot exceed what the target
                    // can have received: a target that reports more would
                    // keep a call it does not serve.
                    if handled < reported.get().unwrap_or(0) { return Err(invalid("progress report going back")); }
                    if handled > queue.offered() { return Err(invalid("progress report beyond the stream")); }
                    reported.handled.store(handled, Release);
                    reported.started.store(true, Release);
                    done = Some(handled);
                    // All that was owed when the silence began is handled:
                    // later debt counts from when it is seen.
                    if handled >= owed_end { owed_since = None; }
                    settled = true;
                    continue;
                }
                Frame::Data(id, _) => id,
            };
            let run = run_len(&input[begin..end], id);
            let (state, addr) = unpack(table.slots[id].load(Acquire));
            // Replies the target sent before it saw the close, and those of a
            // sender whose socket was found gone or with another in its
            // place: they go nowhere.
            if state != ACTIVE || table.gone[id].load(Acquire) {
                begin += run;
                continue;
            }
            let owner = table.owner[id].load(Relaxed);
            let h = &mut held[id];
            let was_waiting = !h.bytes.is_empty();
            let (sent, gone) = if was_waiting { (0, false) } else { out.send(&mut h.latch, id, addr, owner, &input[begin..begin + run])? };
            if gone {
                table.gone[id].store(true, Release);
                begin += run;
                continue;
            }
            let mut rest = &input[begin + sent..begin + run];
            // Whole frames while there is room; the rest is lost.
            while let Ok(Some(Frame::Data(_, n))) = frame(rest) {
                if h.bytes.len() + HEAD + n <= REPLY_QUEUE && total + HEAD + n <= REPLY_QUEUES {
                    h.bytes.extend(&rest[..HEAD + n]);
                    total += HEAD + n;
                }
                rest = &rest[HEAD + n..];
            }
            if !was_waiting && !h.bytes.is_empty() {
                h.since = Some(Instant::now());
                waiting.push(id);
            }
            begin += run;
        }
        if settled && owed_since.is_some() && !owes(done) { owed_since = None; }
        input.copy_within(begin..end, 0);
        end -= begin;
        begin = 0;
        let mut i = 0;
        while i < waiting.len() {
            let id = waiting[i];
            let (state, addr) = unpack(table.slots[id].load(Acquire));
            let h = &mut held[id];
            if state != ACTIVE || table.gone[id].load(Acquire) {
                total -= h.bytes.len();
                *h = Held::default();
                waiting.swap_remove(i);
                continue;
            }
            // A sender that has read nothing for a while gets its replies as
            // plain UDP would send them.
            if !h.latch.flooding && h.since.map_or(false, |t| t.elapsed() >= PATIENCE) {
                h.latch.flooding = true;
            }
            let (sent, gone) = out.send(&mut h.latch, id, addr, table.owner[id].load(Relaxed), h.bytes.make_contiguous())?;
            if gone {
                table.gone[id].store(true, Release);
                total -= h.bytes.len();
                *h = Held::default();
                waiting.swap_remove(i);
                continue;
            }
            h.bytes.drain(..sent);
            total -= sent;
            if sent > 0 {
                moved = true;
                table.activity[id].store(table.clock.load(Relaxed), Relaxed);
                h.since = Some(Instant::now());
            }
            if h.bytes.is_empty() {
                // Its memory goes too, or every sender would keep the most
                // it ever held.
                h.bytes = VecDeque::new();
                h.since = None;
                waiting.swap_remove(i);
            } else {
                i += 1;
            }
        }
        if moved { misses = 0; } else if !waiting.is_empty() { misses = (misses + 1).min(16); pause(misses); }
    }
}

/// One qrexec call carrying every association.
struct Call {
    child: Option<Child>,
    stream: UnixStream,
    queue: Arc<Queue>,
    table: Arc<Table>,
    alive: Arc<AtomicBool>,
    reported: Arc<Reported>,
    quit: Arc<AtomicBool>,
    workers: Vec<thread::JoinHandle<()>>,
    ending: Option<Instant>,
    /// When the listener first saw the target run, on its running clock.
    running_since: Option<u64>,
    /// Per id: where in the stream what its sender sent ends, up to where
    /// the listener has seen the target handle it.
    acked: Vec<u64>,
    /// Per id: when the listener saw the target handle all its sender had
    /// sent, on its running clock. Kept apart from the sender's own traffic,
    /// as it tells nothing about the sender's socket.
    acked_at: Vec<u64>,
}

/// The qrexec stream as the writer uses it: a write takes what fits and
/// returns, rather than waiting in the kernel for all of it, so that every
/// byte the target takes counts as progress at once. "stuck" is set while
/// the stream takes nothing, from a write that found it full until one that
/// succeeds.
struct Stream { socket: UnixStream, table: Arc<Table> }

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> { self.write_vectored(&[IoSlice::new(buf)]) }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let fd = self.socket.as_raw_fd();
        loop {
            match sys::send_vectored(fd, bufs, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) {
                Err(e) if errno(&e) == libc::EAGAIN => {
                    self.table.stuck.store(true, Release);
                    sys::wait_writable(fd, 100)?;
                }
                Ok(n) if n > 0 => {
                    self.table.stuck.store(false, Release);
                    return Ok(n);
                }
                r => return r,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

impl Call {
    fn start(udp: &UdpSocket, domain: &str, service: &str, start: Instant, clock: &Arc<AtomicU64>)
             -> io::Result<Self> {
        let (stream, child_end) = UnixStream::pair()?;
        let rd = stream.try_clone()?;
        // The reply thread applies the silence rule between reads.
        rd.set_read_timeout(Some(LOOK))?;
        let wr = stream.try_clone()?;
        let udp = udp.try_clone()?;
        let child = Command::new("qrexec-client-vm")
            .args(["--buffer-size=1048576", "--use-stdin-socket", "--", domain, service])
            .stdin(Stdio::from(OwnedFd::from(child_end))).stdout(Stdio::null()).spawn()?;
        let mut call = Self { child: Some(child), stream, queue: Arc::new(Queue::new(PEERS, BACKLOG, SHARE)),
                              table: Arc::new(Table::new(Arc::clone(clock))), alive: Arc::new(AtomicBool::new(true)),
                              reported: Arc::new(Reported::default()), quit: Arc::new(AtomicBool::new(false)),
                              workers: Vec::with_capacity(2), ending: None, running_since: None,
                              acked: vec![0; PEERS], acked_at: vec![0; PEERS] };
        let (alive, queue, table) = (Arc::clone(&call.alive), Arc::clone(&call.queue), Arc::clone(&call.table));
        call.workers.push(thread::Builder::new().name("udp-tx".into()).spawn(move || {
            let mut wr = Stream { socket: wr, table };
            match queue.drain_to(&mut wr) {
                Ok(()) => {}
                Err(e) if matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) => {}
                Err(e) => eprintln!("qvm-connect-udp: sending: {e}"),
            }
            alive.store(false, Relaxed);
        })?);
        let (alive, reported, quit, table, queue) = (Arc::clone(&call.alive), Arc::clone(&call.reported),
                                                  Arc::clone(&call.quit), Arc::clone(&call.table),
                                                  Arc::clone(&call.queue));
        call.workers.push(thread::Builder::new().name("udp-rx".into()).spawn(move || {
            if let Err(e) = replies(rd, udp, &table, &queue, &reported, &quit, start) {
                if !matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset) {
                    eprintln!("qvm-connect-udp: replies: {e}");
                }
            }
            // Nothing more can be sent on a call that no longer answers.
            queue.close();
            alive.store(false, Relaxed);
        })?);
        Ok(call)
    }

    /// qrexec sees end of file; the target service then exits. "abandon":
    /// the listener ends the call itself and drops the replies it still
    /// holds; otherwise they are delivered for up to LINGER.
    fn end(&mut self, abandon: bool) {
        if abandon { self.quit.store(true, Release); }
        if self.ending.is_some() { return; }
        self.queue.close();
        if let Err(e) = self.stream.shutdown(Shutdown::Both) {
            if e.kind() != ErrorKind::NotConnected { eprintln!("qvm-connect-udp: ending the call: {e}"); }
        }
        self.ending = Some(Instant::now());
    }

    /// Its threads are done: nothing of it is delivered any more.
    fn finished(&self) -> bool { self.workers.iter().all(|t| t.is_finished()) }

    /// Ends the call and waits for its threads, so that nothing of it is
    /// delivered any more. Returns the qrexec process, still to be reaped.
    fn retire(mut self) -> Option<Child> {
        self.end(false);
        for t in self.workers.drain(..) {
            if t.join().is_err() { eprintln!("qvm-connect-udp: worker panicked"); }
        }
        self.child.take()
    }
}

fn reap(child: &mut Child) {
    if !matches!(child.try_wait(), Ok(Some(_))) {
        if let Err(e) = child.kill() { eprintln!("qvm-connect-udp: stopping qrexec-client-vm: {e}"); }
        if let Err(e) = child.wait() { eprintln!("qvm-connect-udp: waiting for qrexec-client-vm: {e}"); }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        self.end(true);
        if let Some(child) = self.child.as_mut() { reap(child); }
        for t in self.workers.drain(..) {
            if t.join().is_err() { eprintln!("qvm-connect-udp: worker panicked"); }
        }
    }
}

/// A new sender waiting for an association: its datagrams as frames whose
/// id is filled in once it has one, when its first came, when its last came
/// on the listener's running clock, and the cookie of the socket that held
/// its address when its first was read.
struct Waiting { addr: SocketAddrV4, frames: Vec<u8>, since: Instant, last: u64, owner: u64 }

enum Admit { Id(usize), Wait, Refuse }

struct Listener<'a> {
    udp: &'a UdpSocket,
    address: SocketAddrV4,
    domain: &'a str,
    service: &'a str,
    start: Instant,
    call: Option<Call>,
    /// A call that ended and may still deliver held replies, for up to
    /// LINGER. No new call starts until its threads are done.
    draining: Option<Call>,
    retiring: Vec<(Instant, Child)>,
    /// Per id: its sender, and when that sender's socket was last checked.
    senders: Vec<Option<SocketAddrV4>>,
    checked: Vec<Instant>,
    ids: HashMap<SocketAddrV4, usize>,
    waiting: VecDeque<Waiting>,
    /// Per waiting sender, the sequence number of its entry: entries leave
    /// only from the front, so its index is that number minus the front's.
    queued: HashMap<SocketAddrV4, u64>,
    pushed: u64,
    waiting_bytes: usize,
    /// Finds senders whose socket is closed, so that their association is
    /// freed without waiting for the idle timeout.
    liveness: Option<Gate>,
    scanned: Option<Instant>,
    retry: Instant,
    /// Frames read in this round, per id, and the ids that have some.
    batches: Vec<Vec<u8>>,
    dirty: Vec<usize>,
    /// The running clock of the senders' traffic, and its value for the
    /// reply threads.
    running: Running,
    clock: Arc<AtomicU64>,
    /// Per id: when the sender's last datagram was read, on the running clock.
    seen: Vec<u64>,
}

impl Listener<'_> {
    /// Reads the running clock and publishes it.
    fn tick(&mut self) -> u64 {
        let t = self.running.now(self.start);
        self.clock.store(t, Relaxed);
        t
    }

    /// The cookie of the socket that sent from "addr": NO_SOCKET if none is
    /// there any more, 0 if that cannot be told.
    fn owner(&mut self, addr: SocketAddrV4) -> u64 {
        match self.liveness.as_ref().map(|g| g.room(self.address, addr)) {
            Some(Ok(Room::Used { cookie, .. })) => cookie,
            Some(Ok(Room::NoReceiver)) => NO_SOCKET,
            Some(Err(_)) => { self.liveness = None; 0 }
            None => 0,
        }
    }

    /// Gives "addr", whose last datagram came at "seen" on the running clock,
    /// a free association, starting a call if there is none. "owner": the
    /// cookie of the socket that sent its first datagram, if it was looked up
    /// then.
    fn admit(&mut self, addr: SocketAddrV4, now: Instant, seen: u64, owner: Option<u64>) -> Admit {
        if self.draining.is_some() { return Admit::Wait; }
        // An ending call is moved to "draining" by the next maintenance.
        if self.call.as_ref().map_or(false, |c| c.ending.is_some() || !c.alive.load(Relaxed) || c.queue.is_closed()) {
            return Admit::Wait;
        }
        let call = &self.call;
        let free = (0..PEERS).find(|&i| self.senders[i].is_none()
            && call.as_ref().map_or(true, |c| c.table.state(i) == FREE));
        let i = match free { Some(i) => i, None => return Admit::Wait };
        if self.call.is_none() {
            if now < self.retry { return Admit::Refuse; }
            match Call::start(self.udp, self.domain, self.service, self.start, &self.clock) {
                Ok(c) => self.call = Some(c),
                Err(e) => {
                    eprintln!("qvm-connect-udp: cannot start qrexec-client-vm: {e}");
                    self.retry = now + Duration::from_secs(1);
                    return Admit::Refuse;
                }
            }
        }
        // Its replies go to the socket that sent its first datagram only.
        let owner = match owner { Some(o) => o, None => self.owner(addr) };
        let c = match self.call.as_ref() { Some(c) => c, None => return Admit::Refuse };
        c.table.owner[i].store(owner, Relaxed);
        // No socket held the address: the association gets no replies and
        // ends at the next maintenance, so that the sender's next datagram,
        // if any, starts one with a fresh lookup.
        if owner == NO_SOCKET { c.table.gone[i].store(true, Release); }
        // Its traffic counts from its datagram, however long it waited for
        // the association.
        c.table.activity[i].store(seen, Relaxed);
        c.table.slots[i].store(pack(ACTIVE, addr), Release);
        self.senders[i] = Some(addr);
        self.checked[i] = now;
        self.seen[i] = seen;
        self.ids.insert(addr, i);
        Admit::Id(i)
    }

    /// Holds a datagram of a sender that waits for an association; false
    /// when there is no room for it.
    fn wait(&mut self, addr: SocketAddrV4, data: &[u8], now: Instant, run: u64) -> io::Result<bool> {
        let need = HEAD + data.len();
        if self.waiting_bytes + need > WAITING_BYTES { return Ok(false); }
        let front = self.pushed - self.waiting.len() as u64;
        let k = match self.queued.get(&addr) {
            Some(&seq) => (seq - front) as usize,
            None if self.waiting.len() < WAITING => {
                // Looked up now: by the time the sender gets an association,
                // another socket may hold its port.
                let owner = self.owner(addr);
                self.waiting.push_back(Waiting { addr, frames: Vec::new(), since: now, last: run, owner });
                self.queued.insert(addr, self.pushed);
                self.pushed += 1;
                self.waiting.len() - 1
            }
            None => return Ok(false),
        };
        let w = &mut self.waiting[k];
        if w.frames.len() + need > WAIT_BYTES { return Ok(false); }
        w.last = run;
        w.frames.push(0);
        w.frames.extend_from_slice(&u16::try_from(data.len()).map_err(|_| invalid("length"))?.to_be_bytes());
        w.frames.extend_from_slice(data);
        self.waiting_bytes += need;
        Ok(true)
    }

    /// Queues a datagram of association "id" for the call.
    fn take(&mut self, id: usize, data: &[u8]) -> io::Result<()> {
        let c = match self.call.as_ref() { Some(c) => c, None => return Ok(()) };
        let b = &mut self.batches[id];
        if b.is_empty() {
            self.dirty.push(id);
        } else if b.len() + data.len() + HEAD > BLOCK {
            // Beyond the queue's limits datagrams are dropped, as a full
            // socket would drop them.
            c.queue.push(id, b, false);
            b.clear();
        }
        b.push(id as u8);
        b.extend_from_slice(&u16::try_from(data.len()).map_err(|_| invalid("length"))?.to_be_bytes());
        b.extend_from_slice(data);
        Ok(())
    }

    /// Hands this round's frames, read at "run" on the running clock, to the
    /// call.
    fn flush(&mut self, run: u64) {
        if let Some(c) = self.call.as_ref() {
            for &i in &self.dirty {
                c.table.activity[i].store(run, Relaxed);
                let b = &mut self.batches[i];
                c.queue.push(i, b, false);
                b.clear();
            }
        }
        self.dirty.clear();
    }

    /// Waiting senders get associations in arrival order as they free up.
    fn admit_waiting(&mut self, now: Instant) {
        while let Some(w) = self.waiting.front() {
            let (addr, last, owner, expired) = (w.addr, w.last, w.owner, now.duration_since(w.since) >= WAIT);
            let admitted = if expired { Admit::Refuse } else { self.admit(addr, now, last, Some(owner)) };
            let i = match admitted {
                Admit::Wait => { self.scan(now); return; }
                Admit::Id(i) => Some(i),
                Admit::Refuse => None,
            };
            let mut w = match self.waiting.pop_front() { Some(w) => w, None => return };
            self.queued.remove(&w.addr);
            self.waiting_bytes -= w.frames.len();
            // A sender that waited too long loses what it sent meanwhile.
            let (i, c) = match (i, self.call.as_ref()) {
                (Some(i), Some(c)) => (i, c),
                _ => continue,
            };
            // The frames, with their id, in blocks of the usual size.
            let (mut begin, mut pos) = (0, 0);
            while pos < w.frames.len() {
                let n = HEAD + usize::from(u16::from_be_bytes([w.frames[pos + 1], w.frames[pos + 2]]));
                if pos + n - begin > BLOCK {
                    c.queue.push(i, &w.frames[begin..pos], false);
                    begin = pos;
                }
                w.frames[pos] = i as u8;
                pos += n;
            }
            c.queue.push(i, &w.frames[begin..], false);
        }
    }

    /// Whether a datagram from "addr" came from another socket than that of
    /// the sender of id "i": a new socket took the port of the sender's,
    /// which has closed.
    fn replaced(&mut self, i: usize, addr: SocketAddrV4) -> bool {
        let owner = self.call.as_ref().map_or(0, |c| c.table.owner[i].load(Relaxed));
        if owner == 0 || owner == NO_SOCKET { return false; }
        // Only another socket replaces the sender's: with none there, the
        // datagram came from the sender's own socket just before it closed.
        match self.owner(addr) {
            0 | NO_SOCKET => false,
            found => found != owner,
        }
    }

    /// Whether the socket of the sender of id "i", at "addr", is gone: no
    /// socket is there, or another one.
    fn closed(&mut self, i: usize, addr: SocketAddrV4) -> bool {
        let owner = self.call.as_ref().map_or(0, |c| c.table.owner[i].load(Relaxed));
        match self.owner(addr) {
            0 => false,
            found => owner == NO_SOCKET || found == NO_SOCKET || (owner != 0 && found != owner),
        }
    }

    /// Asks the target to close the association of id "i"; the id is free
    /// again once the target confirmed. Frames already queued for it are
    /// still delivered: the close follows them.
    fn close(&mut self, i: usize, addr: SocketAddrV4) {
        let c = match self.call.as_ref() { Some(c) => c, None => return };
        // CLOSING and the queued close appear together: a confirmation that
        // finds the association closing also finds its close still queued
        // until the close leaves the queue. A queue that takes nothing more
        // belongs to a call that is ending: the sender stays until then.
        let table = &c.table;
        if !c.queue.push_control_after(i, &close_frame(i), || table.slots[i].store(pack(CLOSING, addr), Release)) {
            return;
        }
        self.senders[i] = None;
        self.ids.remove(&addr);
    }

    /// While senders wait, closes the associations of senders whose socket
    /// is gone, at most once per SCAN.
    fn scan(&mut self, now: Instant) {
        if self.scanned.map_or(false, |t| now.duration_since(t) < SCAN) { return; }
        self.scanned = Some(now);
        if self.call.as_ref().map_or(true, |c| c.ending.is_some()) { return; }
        for i in 0..PEERS {
            let addr = match self.senders[i] { Some(a) => a, None => continue };
            if self.closed(i, addr) { self.close(i, addr); }
        }
    }

    fn maintain(&mut self, now: Instant) {
        let ms = self.tick();
        if let Some(c) = self.call.as_mut() {
            if c.ending.is_none() && !c.alive.load(Relaxed) {
                // Refused, failed, or ended by the target. If the target
                // never ran, wait before the next call.
                if c.reported.get().is_none() { self.retry = now + Duration::from_secs(1); }
                c.end(false);
            }
            // Until the target's first byte the call is being set up: qrexec
            // may wait for an "ask" prompt or a disposable to start, and
            // datagrams wait meanwhile. After that the reply thread ends the
            // call if the target goes silent while it owes something.
            if let Some(handled) = c.reported.get() {
                if c.running_since.is_none() { c.running_since = Some(ms); }
                // A sender's minute without traffic starts again once the
                // target has handled all it sent, so that a datagram that
                // takes long to get there keeps its sender. The time is read
                // after the report it is credited for.
                let mut credit = None;
                for i in 0..PEERS {
                    let end = c.queue.data_end(i);
                    if end > c.acked[i] && end <= handled {
                        c.acked[i] = end;
                        let at = *credit.get_or_insert_with(|| self.running.now(self.start));
                        c.acked_at[i] = at;
                    }
                }
            }
        }
        if self.call.as_ref().map_or(false, |c| c.ending.is_none()) {
            for i in 0..PEERS {
                let addr = match self.senders[i] { Some(a) => a, None => continue };
                let (quiet, busy, gone, idle_quiet) = match self.call.as_ref() {
                    Some(c) => {
                        // Something of the sender is still on its way: a reply
                        // coming in, queued, or not yet handled by the target.
                        // Read before the time of the sender's traffic, which
                        // a reply completing meanwhile sets first; the queue
                        // is asked under its lock before data_end().
                        let busy = c.table.incoming.load(Acquire) == i as u64 + 1
                            || c.queue.queued(i) > 0 || c.queue.data_end(i) > c.acked[i];
                        // The sender's own traffic, its datagrams and its
                        // replies: only that delays the check for a closed
                        // socket.
                        let active = c.table.activity[i].load(Relaxed);
                        // While the call is set up its senders wait for it:
                        // a sender's minute without traffic counts from when
                        // the call runs.
                        let idle_quiet = c.running_since.map(|t| ms.saturating_sub(active.max(c.acked_at[i]).max(t)));
                        (ms.saturating_sub(active), busy, c.table.gone[i].load(Acquire), idle_quiet)
                    }
                    None => break,
                };
                let idle = idle_quiet.map_or(false, |q| q >= IDLE_SECS * 1000) && !busy;
                // A reply found no socket for the sender, or another one in
                // its place: the association ends.
                let mut closed = gone;
                // A sender quiet for a second may have closed its socket, as
                // DNS clients do after each query.
                if !closed && !idle && quiet >= 1000 && now.duration_since(self.checked[i]) >= CHECK {
                    self.checked[i] = now;
                    closed = self.closed(i, addr);
                }
                if idle || closed { self.close(i, addr); }
            }
            if let Some(c) = self.call.as_mut() {
                if self.senders.iter().all(Option::is_none) && (0..PEERS).all(|i| c.table.state(i) == FREE) {
                    c.end(true);
                }
            }
        }
        if self.call.as_ref().map_or(false, |c| c.ending.is_some()) {
            for s in &mut self.senders { *s = None; }
            self.ids.clear();
            for b in &mut self.batches { *b = Vec::new(); }
            self.draining = self.call.take();
        }
        // The old call's threads are done before any sender can be given to
        // a new call; qrexec gets a second to exit.
        if self.draining.as_ref().map_or(false, Call::finished) {
            if let Some(child) = self.draining.take().and_then(Call::retire) { self.retiring.push((now, child)); }
        }
        self.retiring.retain_mut(|(at, child)| {
            if matches!(child.try_wait(), Ok(Some(_))) { return false; }
            if at.elapsed() < Duration::from_secs(1) { return true; }
            reap(child);
            false
        });
    }
}

fn forward(udp: UdpSocket, domain: &str, service: &str, stop: &AtomicBool) -> io::Result<()> {
    // Not supported before Linux 6.12; the listener then works as well, with
    // more delay under load.
    if let Err(e) = sys::short_slice() {
        if e.raw_os_error() != Some(libc::EINVAL) && e.raw_os_error() != Some(libc::E2BIG) {
            eprintln!("qvm-connect-udp: scheduling hint: {e}");
        }
    }
    let start = Instant::now();
    let address = match udp.local_addr()? { SocketAddr::V4(a) => a, _ => return Err(invalid("listener address")) };
    let mut l = Listener {
        udp: &udp, address, domain, service, start, call: None, draining: None,
        retiring: Vec::new(), senders: vec![None; PEERS], checked: vec![start; PEERS], ids: HashMap::new(),
        waiting: VecDeque::new(), queued: HashMap::new(), pushed: 0, waiting_bytes: 0,
        liveness: Gate::open(address, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1)), scanned: None, retry: start,
        batches: (0..PEERS).map(|_| Vec::new()).collect(), dirty: Vec::new(),
        running: Running { last: 0, total: 0 }, clock: Arc::new(AtomicU64::new(0)), seen: vec![0; PEERS],
    };
    let mut inbox = RecvBatch::new(BATCH, BLOCK);
    let mut maintenance = start;
    // Shorter while senders wait, so they get an association promptly.
    let mut waiting_timeout = false;
    eprintln!("Listening on {address}");
    while !stop.load(Relaxed) {
        let result = inbox.recv(udp.as_raw_fd(), libc::MSG_WAITFORONE);
        let now = Instant::now();
        let run = l.tick();
        match result {
            Err(e) if matches!(errno(&e), libc::EINTR | libc::EAGAIN) => {}
            Err(e) => return Err(e),
            Ok(count) => for k in 0..count {
                let (data, from) = inbox.get(k);
                let addr = match from { Some(a) => a, None => continue };
                if !addr.ip().is_loopback() || data.len() > MAX || inbox.truncated(k) { continue; }
                let known = match l.ids.get(&addr).copied() {
                    // After a pause the address may belong to a new socket
                    // that took a closed sender's port: that sender's
                    // association closes, and the new socket gets its own.
                    Some(i) if run.saturating_sub(l.seen[i]) >= PAUSE && l.replaced(i, addr) => {
                        l.close(i, addr);
                        l.ids.get(&addr).copied()
                    }
                    k => k,
                };
                let id = match known {
                    Some(i) => i,
                    // Senders that came first get an association first.
                    None => match if l.waiting.is_empty() { l.admit(addr, now, run, None) } else { Admit::Wait } {
                        Admit::Id(i) => i,
                        // Without room to wait the datagram is dropped.
                        Admit::Wait => { l.wait(addr, data, now, run)?; continue; }
                        Admit::Refuse => continue,
                    },
                };
                l.seen[id] = run;
                l.take(id, data)?;
            },
        }
        l.flush(run);
        if !l.waiting.is_empty() { l.admit_waiting(now); }
        if waiting_timeout != !l.waiting.is_empty() {
            waiting_timeout = !l.waiting.is_empty();
            udp.set_read_timeout(Some(Duration::from_millis(if waiting_timeout { 1 } else { 100 })))?;
        }
        if now >= maintenance {
            l.maintain(now);
            maintenance = now + Duration::from_millis(100);
        }
    }
    if let Some(c) = l.call.as_mut() {
        // Queued datagrams are written; then qrexec sees end of file.
        c.queue.finish();
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline && c.queue.total() > 0 && c.alive.load(Relaxed) {
            thread::sleep(Duration::from_millis(5));
        }
    }
    for old in [l.call.take(), l.draining.take()] {
        if let Some(child) = old.and_then(Call::retire) { l.retiring.push((Instant::now(), child)); }
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline && l.retiring.iter_mut().any(|(_, p)| !matches!(p.try_wait(), Ok(Some(_)))) {
        thread::sleep(Duration::from_millis(5));
    }
    for (_, p) in &mut l.retiring { reap(p); }
    Ok(())
}

fn port(s: &str) -> io::Result<u16> {
    let n = s.parse::<u16>().map_err(|_| invalid("invalid port"))?;
    if n == 0 || s != n.to_string() { return Err(invalid("noncanonical port")) }
    Ok(n)
}

fn run() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = || invalid("usage: qvm-connect-udp [LOCALPORT]:QUBE:PORT");
    let arg = args.next().ok_or_else(usage)?;
    if args.next().is_some() { return Err(usage()); }
    let (l, rest) = arg.split_once(':').ok_or_else(usage)?;
    let (d, r) = rest.rsplit_once(':').ok_or_else(usage)?;
    if let Some((kind, name)) = d.split_once(':') {
        if !matches!(kind, "@dispvm" | "$dispvm") || name.is_empty() || name.contains(':') {
            return Err(invalid("invalid target"));
        }
    }
    let dest = port(r)?;
    let local = if l.is_empty() { dest } else { port(l)? };
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, local))?;
    udp.set_read_timeout(Some(Duration::from_millis(100)))?;
    udp.set_write_timeout(Some(Duration::from_millis(100)))?;
    sys::set_int_opt(udp.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, 4 * 1024 * 1024)?;
    sys::stop_on_signals()?;
    forward(udp, d, &format!("qubes.ConnectUDP+{dest}"), &sys::STOP)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("qvm-connect-udp: {e}");
        std::process::exit(1);
    }
}
