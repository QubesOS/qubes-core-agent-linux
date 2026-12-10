//! What qvm-connect-udp and qubes.ConnectUDP share: the frames on the qrexec
//! stream, and pacing of the datagrams they send to local receivers.
//!
//! Each frame carries one UDP datagram: an association id (u32), the payload
//! length (u16), both big-endian, and the payload. Each sender of the
//! listener is an association, with its own source port in the target qube.
//! The listener does not use an id again within a call, so it never gives a
//! reply to an association it has dropped to another sender. Id 0 is for
//! control: its payload is the id of an association the listener has
//! dropped.

use bytes::{Buf, BufMut, BytesMut};
use futures_util::{FutureExt, StreamExt};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, Interest};
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};

pub mod batch;

/// The largest UDP payload over IPv4.
pub const MAX_PAYLOAD: usize = 65507;
/// The id of control frames.
pub const CONTROL: u32 = 0;
/// Frames written to the qrexec stream at once.
pub const BATCH: usize = 256 * 1024;
/// Most associations of one call. Each takes a source port in the target.
pub const MAX_ASSOCIATIONS: usize = 4096;

fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .length_field_offset(4)
        .length_field_length(2)
        .length_adjustment(6)
        .num_skip(0)
        .max_frame_length(MAX_PAYLOAD)
        .new_codec()
}

pub fn put_frame(out: &mut BytesMut, id: u32, payload: &[u8]) {
    out.reserve(6 + payload.len());
    out.put_u32(id);
    out.put_u16(payload.len() as u16);
    out.put_slice(payload);
}

/// The id and payload of a frame from codec().
fn split_frame(mut frame: BytesMut) -> (u32, BytesMut) {
    let id = frame.get_u32();
    frame.advance(2);
    (id, frame)
}

/// A port given in decimal, from 1 to 65535.
pub fn parse_port(s: &str) -> io::Result<u16> {
    match s.parse::<u16>() {
        Ok(port) if port != 0 && port.to_string() == s => Ok(port),
        _ => Err(io::Error::new(ErrorKind::InvalidInput, format!("invalid port: {s}"))),
    }
}

/// Lets datagrams wait in the socket while the qrexec stream is busy. Linux
/// caps the size at net.core.rmem_max.
pub fn set_recv_buffer(udp: &UdpSocket) -> io::Result<()> {
    SockRef::from(udp).set_recv_buffer_size(4 * 1024 * 1024)
}

/// Room for bursts on the stream socket into qrexec: while qrexec stalls for
/// a moment, the listener goes on reading datagrams instead of leaving them
/// to overflow its UDP socket. The default, about 200 KB, lasts a couple of
/// milliseconds at a gigabit. The kernel caps the size at net.core.wmem_max.
pub fn set_send_buffer(stream: &std::os::unix::net::UnixStream) -> io::Result<()> {
    SockRef::from(stream).set_send_buffer_size(4 * 1024 * 1024)
}

/// How long a receiver that reads nothing is waited for.
const PATIENCE: Duration = Duration::from_millis(250);
/// How long an answer of the kernel holds: within it, datagrams that fit in
/// the room it reported, less what was sent since, go without asking again.
/// Short, because other programs may send to the same socket meanwhile.
const FRESH: Duration = Duration::from_micros(200);
/// The pauses while a receiver is full: the shortest and the longest, and
/// the first and the longest while its pace is not known.
const MIN_PAUSE: Duration = Duration::from_micros(50);
const MAX_PAUSE: Duration = Duration::from_millis(20);
const FIRST_PAUSE: Duration = Duration::from_micros(100);
const BLIND_PAUSE: Duration = Duration::from_millis(2);
/// The most a receiver must read for its pace to be measured.
const LEARN: u64 = 64 * 1024;
/// How long another sender seen filling a receiver's buffer is remembered.
/// Only an answer that shows the buffer fuller renews it, and while what
/// fits goes at each release, few do.
const SHARED: Duration = Duration::from_secs(2);
/// tokio's timer counts whole milliseconds: pauses under 2 ms sleep on a
/// thread of the blocking pool instead.
const TIMER: Duration = Duration::from_millis(2);
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_SKMEMINFO: u16 = 7;
const LOOPBACK_IFINDEX: u32 = 1;

/// What the kernel tells of a receiving socket: how full its buffer is, by
/// the count that decides whether a datagram fits, and how much of that the
/// receiver has still to read. A read shows in the latter at once, but the
/// kernel frees the memory only a quarter of the buffer at a time.
struct Receiver {
    used: u64,
    queued: u64,
    size: u64,
    cookie: u64,
}

/// What the pacer knows of a receiving socket.
struct Room {
    /// The room the kernel last reported, less what was sent to it since.
    free: u64,
    /// The receiver's "used" and "queued" then.
    used: u64,
    queued: u64,
    /// When the kernel last reported them.
    asked: Instant,
    /// While it is full: since when it has read nothing.
    stalled: Option<Instant>,
    /// When another sender was last seen filling its buffer.
    shared: Option<Instant>,
    /// How fast it reads, in bytes per second; 0 while unknown.
    pace: f64,
}

/// What a wait for room has seen of the receiver so far.
#[derive(Default)]
struct Wait {
    /// Since when, and from what queue, the receiver has been seen reading.
    span: Option<(Instant, u64)>,
    /// The last pause, zero before the first.
    pause: Duration,
}

impl Room {
    /// Learns that the receiver read "read" bytes in "time", counted from
    /// when it was first seen reading in a wait, so that a stop before then
    /// does not count. The pace is measured over spans of at least
    /// BLIND_PAUSE in which it read at least a sixteenth of its buffer of
    /// "size", as a few datagrams read at once are no pace, but no more than
    /// LEARN, so that a slow reader of a large buffer has a pace soon. As it
    /// cannot read more than its buffer holds, the longest pause while it
    /// reads nothing, the time it takes to read half its buffer, is then at
    /// least half of BLIND_PAUSE. The pace falls by only an eighth for each
    /// slower span, as a receiver that was not scheduled for part of a span
    /// must not seem slow. True when the span ended.
    fn learn(&mut self, read: u64, time: Duration, size: u64) -> bool {
        if read < (size / 16).min(LEARN) || time < BLIND_PAUSE {
            return false;
        }
        self.pace = rate(read, time).max(self.pace * 0.875);
        true
    }

    /// The next pause while the receiver, with a buffer of "size" bytes, has
    /// "missing" bytes to read before there is room, after a "last" pause
    /// (zero before the first). The first pause, and one that is to
    /// "restart", lasts as long as the receiver would take to read them at
    /// its pace (FIRST_PAUSE while that is unknown); after that the pauses
    /// double. But a pause never lasts longer than the receiver would take
    /// to read half its buffer at its pace (BLIND_PAUSE while that is
    /// unknown): as the kernel frees memory a quarter of the buffer at a
    /// time, one that is full holds about three quarters to read, so one
    /// that reads again soon gets more before it runs out, instead of
    /// staying idle while datagrams back up in qrexec.
    fn pause(&self, size: u64, missing: u64, last: Duration, restart: bool) -> Duration {
        let (next, longest) = if self.pace > 0.0 {
            (secs(missing as f64 / self.pace), secs(size as f64 / 2.0 / self.pace))
        } else {
            (FIRST_PAUSE, BLIND_PAUSE)
        };
        let pause = if last.is_zero() || restart { next } else { last * 2 };
        pause.clamp(MIN_PAUSE, longest.max(MIN_PAUSE))
    }

    /// Takes the kernel's answer "r", given at "now" during "wait", a wait
    /// for room for "need" bytes; "want" tells what the rest of the run
    /// takes. Returns how long to pause before asking again, or None when
    /// the wait is over: there is room, or the receiver has read nothing for
    /// PATIENCE. Once the buffer is full and the receiver's pace is known, it
    /// waits for room for the rest of the run, up to half the buffer, so that
    /// each wake-up sends a good part of it, unless another sender filled the
    /// buffer within SHARED: then half the buffer may never be free.
    fn answer(&mut self, r: &Receiver, now: Instant, need: u64, want: impl FnOnce() -> u64, wait: &mut Wait)
              -> Option<Duration> {
        // A pace learned long ago, or over a time in which the receiver ran
        // out of things to read, says little about now.
        if r.queued == 0 || now.duration_since(self.asked) >= PATIENCE {
            self.pace = 0.0;
            wait.span = None;
        }
        // During a pause nothing was sent here: a fuller buffer means another
        // sender.
        let read = r.queued < self.queued;
        let fuller = !wait.pause.is_zero() && (r.used > self.used || r.queued > self.queued);
        // Once the pace is known, the pauses start over whenever the receiver
        // read; until then, only when this wait first sees it read, as it may
        // then read its whole buffer in less than the pause reached, while a
        // slow reader must not start them over with every datagram.
        let restart = read && (self.pace > 0.0 || wait.span.is_none());
        if fuller {
            self.shared = Some(now);
            // What another sender added is not what this receiver did not
            // read: measure from here.
            wait.span = wait.span.map(|_| (now, r.queued));
        } else if !wait.pause.is_zero() && read && r.queued > 0 {
            match wait.span {
                None => wait.span = Some((now, r.queued)),
                Some((since, was)) => {
                    if self.learn(was.saturating_sub(r.queued), now.duration_since(since), r.size) {
                        wait.span = Some((now, r.queued));
                    }
                }
            }
        }
        (self.used, self.queued, self.asked) = (r.used, r.queued, now);
        let shared = self.shared.map_or(false, |since| now.duration_since(since) < SHARED);
        // An empty buffer takes a datagram of any size.
        let wanted = if wait.pause.is_zero() || shared || self.pace == 0.0 {
            need
        } else {
            want().min(r.size / 2).max(need)
        };
        if r.used == 0 || r.used + wanted <= r.size {
            self.free = r.size.saturating_sub(r.used + need);
            self.stalled = None;
            return None;
        }
        self.free = 0;
        if read || self.stalled.is_none() {
            self.stalled = Some(now);
        }
        if self.stalled.map_or(false, |since| now.duration_since(since) >= PATIENCE) {
            return None;
        }
        // Room comes when the kernel frees what was read, a quarter of the
        // buffer at a time, or all of it once the queue is read.
        let to_step = (r.size / 4).saturating_sub(r.used.saturating_sub(r.queued));
        let to_fit = (r.queued + wanted).saturating_sub(r.size);
        wait.pause = self.pause(r.size, to_step.max(to_fit).min(r.queued), wait.pause, restart);
        Some(wait.pause)
    }
}

/// Loopback UDP has no flow control: a datagram for a socket whose receive
/// buffer is full is dropped. Qrexec delivers datagrams in bursts, which
/// would overflow the buffer of a receiver that keeps up with the rate they
/// were sent at. So datagrams to a receiver on the loopback interface go
/// only while that socket's buffer has room for them: the pacer asks the
/// kernel (sock_diag, which needs no privilege) how full it is, and once the
/// room it reported is used up, waits and asks again. It waits asleep, for
/// as long as the receiver would take to make room at the pace it has read
/// (see Room::pause), rather than asking again and again. A receiver that
/// reads nothing for PATIENCE gets datagrams without waiting, as with plain
/// UDP, until it reads again.
pub struct Pacer {
    diag: Option<Socket>,
    seq: u32,
    /// The socket that receives from a source and destination, by cookie:
    /// many sources can send to one receiver.
    cookies: HashMap<(SocketAddr, SocketAddr), u64>,
    /// What is known of each receiving socket, by cookie.
    rooms: HashMap<u64, Room>,
    /// How often the kernel was asked.
    #[cfg(test)]
    asked: u64,
}

impl Pacer {
    pub fn new() -> Self {
        let mut pacer = Self { diag: None, seq: 0, cookies: HashMap::new(), rooms: HashMap::new(),
                               #[cfg(test)]
                               asked: 0 };
        pacer.diag = Socket::new(Domain::from(libc::AF_NETLINK), Type::DGRAM,
                                 Some(Protocol::from(libc::NETLINK_SOCK_DIAG)))
            .and_then(|s| s.set_read_timeout(Some(Duration::from_millis(100))).map(|_| s))
            .ok();
        // Without udp_diag the kernel finds no socket at all, after trying
        // to load the module every time: then the pacer is off.
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
        let own = probe.as_ref().ok().and_then(|s| s.local_addr().ok());
        if own.and_then(|own| pacer.receiver(own, own)).is_none() {
            pacer.diag = None;
        }
        pacer
    }

    /// Sends a run of datagrams from "udp", bound to "from", to "to", in as
    /// few calls as the receiver has room for.
    pub async fn send(&mut self, udp: &tokio::net::UdpSocket, from: SocketAddr, to: SocketAddr,
                      run: &[(u32, BytesMut)]) {
        let mut ready: Vec<&[u8]> = Vec::with_capacity(run.len());
        for (i, (_, datagram)) in run.iter().enumerate() {
            let need = batch::charge(to, datagram.len());
            if !self.reserve(from, to, need) {
                send_now(udp, to, &ready).await;
                ready.clear();
                self.wait(from, to, need, &run[i..]).await;
            }
            ready.push(datagram);
        }
        send_now(udp, to, &ready).await;
    }

    /// Takes room for "need" bytes from "from" to "to" from what the kernel's
    /// last answer, if recent, left. False if that is not enough or not
    /// known: then wait() asks.
    fn reserve(&mut self, from: SocketAddr, to: SocketAddr, need: u64) -> bool {
        if self.diag.is_none() || !unmap(to).ip().is_loopback() {
            return true;
        }
        let cookie = match self.cookies.get(&(from, to)) {
            Some(&cookie) => cookie,
            None => return false,
        };
        match self.rooms.get_mut(&cookie) {
            Some(room) if room.asked.elapsed() < FRESH && room.free >= need => {
                room.free -= need;
                true
            }
            _ => false,
        }
    }

    /// Waits until "need" bytes from "from" to "to" fit into the buffer of the
    /// socket that receives them, and takes that room; "rest" is the rest of
    /// the run, which it may wait to have room for too (see Room::answer).
    async fn wait(&mut self, from: SocketAddr, to: SocketAddr, need: u64, rest: &[(u32, BytesMut)]) {
        // What the rest of the run takes, once needed.
        let (mut wait, mut total) = (Wait::default(), None::<u64>);
        while let Some(r) = self.receiver(from, to) {
            let now = Instant::now();
            // Full maps start again before a new key goes in, never in a
            // wait on one that is there.
            if !self.cookies.contains_key(&(from, to)) && self.cookies.len() >= MAX_ASSOCIATIONS {
                self.cookies.clear();
            }
            self.cookies.insert((from, to), r.cookie);
            if !self.rooms.contains_key(&r.cookie) && self.rooms.len() >= MAX_ASSOCIATIONS {
                self.rooms.clear();
            }
            let room = self.rooms.entry(r.cookie)
                .or_insert(Room { free: 0, used: r.used, queued: r.queued, asked: now, stalled: None, shared: None,
                                  pace: 0.0 });
            let want = || *total.get_or_insert_with(|| rest.iter().map(|(_, d)| batch::charge(to, d.len())).sum());
            match room.answer(&r, now, need, want, &mut wait) {
                Some(pause) => sleep(pause).await,
                None => return,
            }
        }
    }

    /// The local socket that receives UDP datagrams from "from" to "to", if
    /// there is one and the kernel tells.
    fn receiver(&mut self, from: SocketAddr, to: SocketAddr) -> Option<Receiver> {
        let diag = self.diag.as_ref()?;
        #[cfg(test)]
        {
            self.asked += 1;
        }
        let (family, src, dst) = match (unmap(from), unmap(to)) {
            (SocketAddr::V4(f), SocketAddr::V4(t)) => (libc::AF_INET, f.ip().octets().to_vec(), t.ip().octets().to_vec()),
            (SocketAddr::V6(f), SocketAddr::V6(t)) => (libc::AF_INET6, f.ip().octets().to_vec(), t.ip().octets().to_vec()),
            _ => return None,
        };
        self.seq = self.seq.wrapping_add(1);
        // struct nlmsghdr, then struct inet_diag_req_v2 asking for the
        // socket's memory use (INET_DIAG_SKMEMINFO).
        let mut req = Vec::with_capacity(72);
        req.extend_from_slice(&72u32.to_ne_bytes());
        req.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        req.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        req.extend_from_slice(&self.seq.to_ne_bytes());
        req.extend_from_slice(&0u32.to_ne_bytes());
        req.extend_from_slice(&[family as u8, libc::IPPROTO_UDP as u8, 1 << (INET_DIAG_SKMEMINFO - 1), 0]);
        req.extend_from_slice(&u32::MAX.to_ne_bytes());
        // struct inet_diag_sockid: the kernel finds the socket a datagram
        // from src to dst reaches, as when it delivers one.
        req.extend_from_slice(&from.port().to_be_bytes());
        req.extend_from_slice(&to.port().to_be_bytes());
        for addr in [src, dst] {
            let mut field = [0u8; 16];
            field[..addr.len()].copy_from_slice(&addr);
            req.extend_from_slice(&field);
        }
        req.extend_from_slice(&LOOPBACK_IFINDEX.to_ne_bytes());
        req.extend_from_slice(&[0xff; 8]);
        diag.send(&req).ok()?;
        let mut buf = [0u8; 512];
        loop {
            let n = (&*diag).read(&mut buf).ok()?;
            let msg = &buf[..n];
            // An answer that came after an earlier question timed out.
            if n >= 16 && u32_at(msg, 8) != self.seq {
                continue;
            }
            // Anything else is an error, such as ENOENT for no socket.
            if n < 88 || u16_at(msg, 4) != SOCK_DIAG_BY_FAMILY {
                return None;
            }
            // struct inet_diag_msg holds the socket's cookie and the length
            // of its queue; its attributes follow it.
            let cookie = u64::from(u32_at(msg, 60)) | u64::from(u32_at(msg, 64)) << 32;
            let queued = u32_at(msg, 72).into();
            let mut at = 88;
            while at + 12 <= n {
                let len = usize::from(u16_at(msg, at));
                if len < 4 {
                    return None;
                }
                if u16_at(msg, at + 2) == INET_DIAG_SKMEMINFO && len >= 12 {
                    // SK_MEMINFO_RMEM_ALLOC and SK_MEMINFO_RCVBUF.
                    return Some(Receiver { used: u32_at(msg, at + 4).into(), queued, size: u32_at(msg, at + 8).into(), cookie });
                }
                at += (len + 3) & !3;
            }
            return None;
        }
    }
}

impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}

/// The frames of a qrexec stream, taken in batches.
pub struct Frames<S> {
    stream: FramedRead<S, LengthDelimitedCodec>,
    error: Option<io::Error>,
}

impl<S: AsyncRead + Unpin> Frames<S> {
    pub fn new(stream: S) -> Self {
        Self { stream: FramedRead::with_capacity(stream, codec(), BATCH), error: None }
    }

    /// Waits for a frame, then takes the frames that have come after it, up
    /// to 256 or BATCH bytes, into "taken". False at the end of the stream.
    /// An error after some frames comes with the next call, so that those
    /// frames still go out.
    pub async fn next_batch(&mut self, taken: &mut Vec<(u32, BytesMut)>) -> io::Result<bool> {
        taken.clear();
        if let Some(e) = self.error.take() {
            return Err(e);
        }
        let mut bytes = match self.stream.next().await {
            Some(frame) => {
                let frame = frame?;
                let len = frame.len();
                taken.push(split_frame(frame));
                len
            }
            None => return Ok(false),
        };
        while taken.len() < 256 && bytes < BATCH {
            match self.stream.next().now_or_never() {
                Some(Some(Ok(frame))) => {
                    bytes += frame.len();
                    taken.push(split_frame(frame));
                }
                Some(Some(Err(e))) => {
                    self.error = Some(e);
                    break;
                }
                _ => break,
            }
        }
        Ok(true)
    }
}

/// The frames, in runs of one id.
pub fn runs(frames: &[(u32, BytesMut)]) -> impl Iterator<Item = &[(u32, BytesMut)]> {
    let mut rest = frames;
    std::iter::from_fn(move || {
        let id = rest.first()?.0;
        let (run, after) = rest.split_at(rest.iter().take_while(|(i, _)| *i == id).count());
        rest = after;
        Some(run)
    })
}

/// "s" seconds, but at most MAX_PAUSE.
fn secs(s: f64) -> Duration {
    Duration::from_secs_f64(s.min(MAX_PAUSE.as_secs_f64()))
}

/// "bytes" in "time", per second.
fn rate(bytes: u64, time: Duration) -> f64 {
    bytes as f64 / time.as_secs_f64().max(1e-6)
}

/// Sleeps for "d" without holding up the other tasks of the runtime.
async fn sleep(d: Duration) {
    if d >= TIMER {
        tokio::time::sleep(d).await;
    } else {
        let _ = tokio::task::spawn_blocking(move || std::thread::sleep(d)).await;
    }
}

async fn send_now(udp: &tokio::net::UdpSocket, to: SocketAddr, datagrams: &[&[u8]]) {
    let (mut sent, mut failed) = (0, false);
    while sent < datagrams.len() {
        match udp.try_io(Interest::WRITABLE, || batch::send(udp, to, &datagrams[sent..])) {
            Ok(n) => (sent, failed) = (sent + n, false),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if udp.writable().await.is_err() {
                    return;
                }
            }
            // An error (such as a refusal) can be that of an earlier
            // datagram, and then this one is not sent yet: it is tried
            // again once. Lost, as with plain UDP, if nothing listens.
            Err(_) if !failed => failed = true,
            Err(_) => (sent, failed) = (sent + 1, false),
        }
    }
}

/// An IPv4-mapped IPv6 address as the IPv4 address it is.
pub(crate) fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(ip.into(), a.port()),
            None => addr,
        },
        _ => addr,
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_util::codec::Decoder;

    #[test]
    fn frames_round_trip() {
        let mut stream = BytesMut::new();
        put_frame(&mut stream, 70000, b"");
        put_frame(&mut stream, 1, &[7; MAX_PAYLOAD]);
        let mut codec = codec();
        let (id, payload) = split_frame(codec.decode(&mut stream).unwrap().unwrap());
        assert_eq!((id, &payload[..]), (70000, &b""[..]));
        let (id, payload) = split_frame(codec.decode(&mut stream).unwrap().unwrap());
        assert_eq!((id, payload.len()), (1, MAX_PAYLOAD));
        assert!(codec.decode(&mut stream).unwrap().is_none());
    }

    #[test]
    fn oversized_frames_are_invalid() {
        let mut stream = BytesMut::new();
        stream.put_u32(1);
        stream.put_u16(MAX_PAYLOAD as u16 + 1);
        assert!(codec().decode(&mut stream).is_err());
    }

    #[test]
    fn frames_before_an_error_still_come() {
        let mut stream = BytesMut::new();
        put_frame(&mut stream, 1, b"a");
        put_frame(&mut stream, 2, b"b");
        stream.put_u32(3);
        stream.put_u16(MAX_PAYLOAD as u16 + 1);
        let mut frames = Frames::new(&stream[..]);
        let mut taken = Vec::new();
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            assert!(frames.next_batch(&mut taken).await.unwrap());
            assert_eq!(taken.iter().map(|(id, _)| *id).collect::<Vec<_>>(), [1, 2]);
            assert!(frames.next_batch(&mut taken).await.is_err());
        });
    }

    #[test]
    fn the_kernel_reports_a_receivers_buffer() {
        let mut pacer = Pacer::new();
        // Without udp_diag the pacer is off, and there is nothing to test.
        if pacer.diag.is_none() {
            return;
        }
        let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let tx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (from, to) = (tx.local_addr().unwrap(), rx.local_addr().unwrap());
        let empty = pacer.receiver(from, to).unwrap();
        assert_eq!((empty.used, empty.queued, empty.size), (0, 0, SockRef::from(&rx).recv_buffer_size().unwrap() as u64));
        tx.send_to(&[1; 1000], to).unwrap();
        tx.send_to(&[1; 1000], to).unwrap();
        let two = pacer.receiver(from, to).unwrap();
        assert!(two.queued > 2000 && two.queued <= two.used && two.cookie == empty.cookie);
        // A read shows in the queue at once.
        rx.recv(&mut [0; 2000]).unwrap();
        assert!(pacer.receiver(from, to).unwrap().queued < two.queued);
        drop(rx);
        assert!(pacer.receiver(from, to).is_none());
    }

    #[test]
    fn a_receiver_with_room_is_not_asked_before_every_run() {
        let mut pacer = Pacer::new();
        if pacer.diag.is_none() {
            return;
        }
        let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        SockRef::from(&rx).set_recv_buffer_size(256 * 1024).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let to = rx.local_addr().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let sends = 100;
        let (asked, elapsed) = runtime.block_on(async {
            let tx = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let from = tx.local_addr().unwrap();
            let run = [(1, BytesMut::from(&b"x"[..]))];
            let (before, started) = (pacer.asked, Instant::now());
            for _ in 0..sends {
                pacer.send(&tx, from, to, &run).await;
            }
            (pacer.asked - before, started.elapsed())
        });
        let mut buf = [0; 8];
        for _ in 0..sends {
            assert_eq!(rx.recv(&mut buf).unwrap(), 1);
        }
        // At most once per FRESH, however slow the machine.
        let bound = (elapsed.as_micros() / FRESH.as_micros()) as u64 + 2;
        assert!(asked <= bound, "asked {asked} times in {elapsed:?}");
    }

    #[test]
    fn a_receiver_that_reads_again_soon_gets_more() {
        let room_with = |pace| Room { free: 0, used: 0, queued: 0, asked: Instant::now(), stalled: None, shared: None, pace };
        let (size, missing) = (212_992, 106_496);
        // While a receiver reads nothing, the pauses grow, but no further
        // than the time it would take to read half its buffer at its pace
        // (about 1 ms at 100 MB/s), or BLIND_PAUSE while its pace is unknown.
        for (pace, longest) in [(100e6, Duration::from_micros(1065)), (0.0, BLIND_PAUSE)] {
            let (room, mut pause) = (room_with(pace), Duration::ZERO);
            for _ in 0..30 {
                pause = room.pause(size, missing, pause, false);
                assert!(pause <= longest, "{pause:?} at {pace} B/s");
            }
        }
        // Started over, the pauses are short again, as a receiver seen
        // reading again may read its whole buffer in less than the pause
        // reached.
        assert_eq!(room_with(0.0).pause(size, missing, Duration::from_micros(400), true), FIRST_PAUSE);
        assert_eq!(room_with(0.0).pause(size, missing, Duration::from_micros(400), false), Duration::from_micros(800));
        // A slow one gets long pauses.
        assert_eq!(room_with(100e3).pause(size, missing, Duration::ZERO, false), MAX_PAUSE);
    }

    #[test]
    fn the_pace_is_measured_over_spans_of_2_ms_and_a_sixteenth_of_the_buffer() {
        let ms = Duration::from_millis;
        let size = 212_992;
        let mut room = Room { free: 0, used: 0, queued: 0, asked: Instant::now(), stalled: None, shared: None, pace: 0.0 };
        // Neither a few datagrams nor a burst read at once is a pace.
        assert!(!room.learn(1_000, ms(4), size));
        assert!(!room.learn(100_000, ms(1), size));
        assert_eq!(room.pace, 0.0);
        // 100 kB in 4 ms is.
        assert!(room.learn(100_000, ms(4), size));
        assert_eq!(room.pace.round(), 25e6);
        // 20 kB in the next 20 ms, as when the receiver was not scheduled:
        // the pace hardly falls.
        assert!(room.learn(20_000, ms(20), size));
        assert_eq!(room.pace.round(), 21.875e6);
        // Of a large buffer, 64 KiB is enough.
        let mut room = Room { free: 0, used: 0, queued: 0, asked: Instant::now(), stalled: None, shared: None, pace: 0.0 };
        assert!(!room.learn(60_000, ms(300), 8 << 20));
        assert!(room.learn(65_536, ms(300), 8 << 20));
    }

    /// What the kernel tells of a receiver with a buffer of 128 KiB: "used"
    /// by the count that decides whether a datagram fits, "queued" still to
    /// be read.
    fn told(used: u64, queued: u64) -> Receiver {
        Receiver { used, queued, size: 131_072, cookie: 1 }
    }

    /// What the pacer knows of a receiver after its first answer "r".
    fn room_after(r: &Receiver, now: Instant, pace: f64) -> Room {
        Room { free: 0, used: r.used, queued: r.queued, asked: now, stalled: None, shared: None, pace }
    }

    /// What the rest of the run takes, which must not be needed.
    fn unneeded() -> u64 {
        panic!("the rest of the run was summed without need")
    }

    #[test]
    fn while_its_pace_is_unknown_a_reader_does_not_start_the_pauses_over_every_time() {
        let (t, us) = (Instant::now(), Duration::from_micros);
        let (need, first) = (3_000, told(130_000, 130_000));
        let (mut room, mut wait) = (room_after(&first, t, 0.0), Wait::default());
        assert_eq!(room.answer(&first, t, need, unneeded, &mut wait), Some(FIRST_PAUSE));
        // It reads a datagram before every answer, but the kernel frees
        // nothing before a quarter of the buffer is read: the pauses start
        // over once, then double, up to BLIND_PAUSE.
        let (mut now, mut queued, mut pauses) = (t, 130_000, Vec::new());
        for _ in 0..7 {
            now += wait.pause;
            queued -= 1_000;
            pauses.push(room.answer(&told(130_000, queued), now, need, unneeded, &mut wait).unwrap());
        }
        assert_eq!(pauses, [100, 200, 400, 800, 1600, 2000, 2000].map(us));
    }

    #[test]
    fn once_its_pace_is_known_the_pauses_start_over_whenever_it_read() {
        let (t, ms) = (Instant::now(), Duration::from_millis);
        let (need, first) = (3_000, told(130_000, 130_000));
        let (mut room, mut wait) = (room_after(&first, t, 10e6), Wait::default());
        // The first answer of a wait needs room for this datagram only, so the
        // rest of the run is not summed. It pauses about as long as it takes
        // to read up to the kernel's next release.
        let full = room.answer(&first, t, need, unneeded, &mut wait).unwrap();
        // Nothing read: the pause doubles.
        let none = room.answer(&told(130_000, 130_000), t + full, need, || need, &mut wait).unwrap();
        assert!(none > full, "{none:?} {full:?}");
        // Read: it starts over, from what is left to read, each time.
        let read = room.answer(&told(130_000, 128_000), t + full + none, need, || need, &mut wait).unwrap();
        assert!(read < full, "{read:?} {full:?}");
        let again = room.answer(&told(130_000, 126_000), t + full + none + read, need, || need, &mut wait).unwrap();
        assert!(again < read, "{again:?} {read:?}");
        assert!(room.pace > 0.0);
        // Once it has read enough, the wait is over, and the room found, less
        // the datagram's, is taken.
        assert_eq!(room.answer(&told(97_000, 95_000), t + ms(20), need, || need, &mut wait), None);
        assert_eq!((room.free, room.stalled), (131_072 - 97_000 - need, None));
        // Found with nothing left to read, it may have been idle: its pace
        // is unknown again. An empty buffer takes even a datagram larger
        // than it is.
        assert_eq!(room.answer(&told(0, 0), t + ms(30), 140_000, unneeded, &mut Wait::default()), None);
        assert_eq!(room.pace, 0.0);
    }

    #[test]
    fn the_pace_is_measured_from_when_a_wait_first_sees_reading() {
        let (t, ms) = (Instant::now(), Duration::from_millis);
        let (need, first) = (3_000, told(130_000, 130_000));
        let (mut room, mut wait) = (room_after(&first, t, 0.0), Wait::default());
        assert!(room.answer(&first, t, need, || need, &mut wait).is_some());
        // Stopped for 100 ms, then 10 kB in 4 ms: 2.5 MB/s, not 11 kB in
        // 105 ms. The kernel frees nothing before a quarter of the buffer is
        // read, so the buffer stays as full.
        for (at, queued) in [(100, 130_000), (101, 129_000), (105, 119_000)] {
            assert!(room.answer(&told(130_000, queued), t + ms(at), need, || need, &mut wait).is_some(), "{at}");
        }
        assert_eq!(room.pace.round(), 2.5e6);
        // The next span starts at that answer: 20 kB in 4 ms.
        assert!(room.answer(&told(130_000, 99_000), t + ms(109), need, || need, &mut wait).is_some());
        assert_eq!(room.pace.round(), 5e6);
    }

    #[test]
    fn what_another_sender_adds_is_not_counted_against_the_receiver() {
        let (t, ms) = (Instant::now(), Duration::from_millis);
        let (need, first) = (3_000, told(130_000, 130_000));
        let (mut room, mut wait) = (room_after(&first, t, 0.0), Wait::default());
        assert!(room.answer(&first, t, need, || need, &mut wait).is_some());
        assert!(room.answer(&told(130_000, 129_000), t + ms(1), need, || need, &mut wait).is_some());
        // Another sender adds 1,000 bytes while the receiver reads 2,000: the
        // queue got shorter, but the buffer fuller. The span starts over there.
        assert!(room.answer(&told(131_000, 128_000), t + ms(2), need, || need, &mut wait).is_some());
        assert_eq!(room.shared, Some(t + ms(2)));
        // 10 kB in the 4 ms since then.
        assert!(room.answer(&told(131_000, 118_000), t + ms(6), need, || need, &mut wait).is_some());
        assert_eq!(room.pace.round(), 2.5e6);
    }

    #[test]
    fn another_sender_filling_the_buffer_is_remembered_for_a_while() {
        let (t, ms) = (Instant::now(), Duration::from_millis);
        let need = 3_000;
        // What the pacer itself sent before the first answer of a wait is
        // no other sender's; a fuller buffer after a pause is.
        let first = told(130_000, 130_000);
        let (mut room, mut wait) = (room_after(&told(100_000, 100_000), t, 10e6), Wait::default());
        let pause = room.answer(&first, t, need, || 100_000, &mut wait).unwrap();
        assert_eq!(room.shared, None);
        assert!(room.answer(&told(131_000, 131_000), t + pause, need, || 100_000, &mut wait).is_some());
        assert_eq!(room.shared, Some(t + pause));
        // An answer "r" after the kernel freed what was read, in a wait for a
        // long run, with another sender last seen "ago".
        let at_release = |r: Receiver, ago: Option<Duration>| {
            let now = t + SHARED + ms(10);
            let mut room = Room { free: 0, used: 130_000, queued: 98_000, asked: now - ms(1),
                                  stalled: Some(now - ms(1)), shared: ago.map(|ago| now - ago), pace: 10e6 };
            room.answer(&r, now, need, || 100_000, &mut Wait { span: None, pause: ms(1) })
        };
        // Alone, it waits for room for half the buffer...
        assert!(at_release(told(97_000, 97_000), None).is_some());
        // ... but with another sender, half of it may never be free: what
        // fits goes, for SHARED.
        assert_eq!(at_release(told(97_000, 97_000), Some(ms(1))), None);
        assert_eq!(at_release(told(97_000, 97_000), Some(SHARED - ms(1))), None);
        assert!(at_release(told(97_000, 97_000), Some(SHARED)).is_some());
        // Another sender shows in the queue too: longer after the release
        // than before it.
        assert_eq!(at_release(told(100_000, 100_000), None), None);
        // A run longer than half the buffer needs room for half of it.
        assert_eq!(at_release(told(62_000, 62_000), None), None);
        // Alone, it pauses until the receiver will have read enough for half
        // the buffer; with another sender, only until the kernel's next
        // release.
        let pause_after_reading = |shared: Option<Instant>| {
            let now = t + ms(10);
            let mut room = Room { free: 0, used: 130_000, queued: 120_000, asked: now - ms(1),
                                  stalled: Some(now - ms(1)), shared, pace: 10e6 };
            room.answer(&told(130_000, 118_000), now, need, || 100_000, &mut Wait { span: None, pause: ms(1) })
                .unwrap()
        };
        let (alone, shared) = (pause_after_reading(None), pause_after_reading(Some(t + ms(9))));
        assert!(alone > shared, "{alone:?} {shared:?}");
    }

    #[test]
    fn a_pace_learned_long_ago_is_not_used_again() {
        let (t, ms) = (Instant::now(), Duration::from_millis);
        let first = told(130_000, 130_000);
        // Its buffer is found full again after a silence of "gap".
        let pace_after = |gap: Duration| {
            let mut room = room_after(&first, t, 10e6);
            assert!(room.answer(&first, t + gap, 3_000, unneeded, &mut Wait::default()).is_some());
            room.pace
        };
        assert_eq!(pace_after(PATIENCE - ms(1)), 10e6);
        assert_eq!(pace_after(PATIENCE), 0.0);
    }

    #[test]
    fn a_slow_reader_is_given_up_on_only_after_reading_nothing_for_patience() {
        let (t, ms) = (Instant::now(), Duration::from_millis);
        let (need, first) = (3_000, told(130_000, 130_000));
        let (mut room, mut wait) = (room_after(&first, t, 0.0), Wait::default());
        assert!(room.answer(&first, t, need, unneeded, &mut wait).is_some());
        // One datagram every 100 ms, which the kernel does not free before a
        // quarter of the buffer is read, so the buffer stays as full.
        let mut queued = 130_000;
        for i in 1..=5 {
            queued -= 1_400;
            let r = told(130_000, queued);
            assert!(room.answer(&r, t + ms(100 * i), need, unneeded, &mut wait).is_some(), "read {i}");
        }
        // Then nothing more.
        let r = told(130_000, queued);
        assert!(room.answer(&r, t + ms(500) + PATIENCE - ms(1), need, unneeded, &mut wait).is_some());
        assert_eq!(room.answer(&r, t + ms(500) + PATIENCE, need, unneeded, &mut wait), None);
    }

    #[test]
    fn ports_are_plain_decimal() {
        assert_eq!(parse_port("53").unwrap(), 53);
        assert_eq!(parse_port("65535").unwrap(), 65535);
        for bad in ["", "0", "053", "+53", "65536", "5x"] {
            assert!(parse_port(bad).is_err(), "{bad}");
        }
    }
}
