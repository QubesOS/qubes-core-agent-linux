//! Frames of the qubes.ConnectUDP stream, and sending them as UDP datagrams
//! into a receiver whose receive-buffer use is known. Shared by both ends:
//! the target sends to the destination application, the source sends replies
//! to local senders.
use crate::sys::{self, errno, SendBatch};
use std::io::{self, ErrorKind};
use std::net::{SocketAddrV4, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::time::Duration;

pub const MAX: usize = 65507;
/// Associations per call: ids 0 to 255, one byte on the stream.
pub const PEERS: usize = 256;
/// Header: association id, then a big-endian length; CLOSE in place of the
/// length closes the association (source) or confirms that (target).
pub const HEAD: usize = 3;
pub const CLOSE: u16 = 0xffff;
/// From the target only, with id 0: PROGRESS in place of the length, then
/// the bytes of the stream the target has handled, as a big-endian u64.
pub const PROGRESS: u16 = 0xfffe;
pub const PROGRESS_LEN: usize = HEAD + 8;
const BATCH: usize = 32;
/// Linux accepts at most 64 UDP_SEGMENT segments in one send.
const SEGS: usize = 64;
/// Receive-buffer charge of one segment beyond its payload: 960 bytes
/// measured on Linux 7.0, with margin.
const SEG_CHARGE: i64 = 1280;
/// Kept free in the receiver's buffer for the kernel's own rounding.
const HEADROOM: i64 = 2048;

pub fn invalid(s: &'static str) -> io::Error { io::Error::new(ErrorKind::InvalidData, s) }

pub enum Frame { Data(usize, usize), Close(usize), Progress(u64) }

/// The complete frame at the front of "buf", if any.
pub fn frame(buf: &[u8]) -> io::Result<Option<Frame>> {
    let (id, n) = match buf { [id, a, b, ..] => (usize::from(*id), u16::from_be_bytes([*a, *b])), _ => return Ok(None) };
    if n == CLOSE { return Ok(Some(Frame::Close(id))); }
    if n == PROGRESS {
        if id != 0 { return Err(invalid("progress report with an id")); }
        let count = match buf.get(HEAD..PROGRESS_LEN) {
            Some(b) => u64::from_be_bytes(b.try_into().map_err(|_| invalid("progress report"))?),
            None => return Ok(None),
        };
        return Ok(Some(Frame::Progress(count)));
    }
    let n = usize::from(n);
    if n > MAX { return Err(invalid("oversized frame")); }
    Ok((buf.len() - HEAD >= n).then_some(Frame::Data(id, n)))
}

/// Payload length of a complete data frame of association "id" at the front
/// of "buf". Anything else ends a batch; the caller reports a bad frame once
/// the datagrams before it have been sent.
fn peek(buf: &[u8], id: usize) -> Option<usize> {
    match frame(buf) { Ok(Some(Frame::Data(i, n))) if i == id => Some(n), _ => None }
}

/// Bytes of the run of data frames of association "id" at the front of "buf".
pub fn run_len(buf: &[u8], id: usize) -> usize {
    let mut pos = 0;
    while let Some(n) = peek(&buf[pos..], id) { pos += HEAD + n; }
    pos
}

/// The frame that closes association "id", or confirms that it closed.
pub fn close_frame(id: usize) -> [u8; HEAD] {
    let [a, b] = CLOSE.to_be_bytes();
    [id as u8, a, b]
}

/// The target's report that it has handled "count" bytes of the stream.
pub fn progress_frame(count: u64) -> [u8; PROGRESS_LEN] {
    let mut f = [0u8; PROGRESS_LEN];
    f[1..HEAD].copy_from_slice(&PROGRESS.to_be_bytes());
    f[HEAD..].copy_from_slice(&count.to_be_bytes());
    f
}

/// Receive-buffer charge of one datagram, rounded up: the kernel's overhead
/// differs between kernels.
fn charge(n: usize) -> i64 {
    let n = n as i64;
    if n < 16384 { 2 * n + 2048 } else { n + 2048 }
}

/// Room left in a receiver's buffer for the datagrams of one send call.
/// Linux 6.15 and later queue a datagram only if it fits, or if the queue is
/// empty; older kernels accept more, never less.
#[derive(Clone, Copy, Debug)]
pub struct Budget { left: i64, empty: bool }

impl Budget {
    /// For a receiver with "used" of "size" bytes of its buffer taken.
    pub fn new(used: u32, size: u32) -> Self {
        Self { left: i64::from(size) - i64::from(used) - HEADROOM, empty: used == 0 }
    }

    fn take(&mut self, charge: i64) -> bool {
        if charge > self.left && !self.empty { return false; }
        self.left -= charge;
        self.empty = false;
        true
    }
}

fn take(budget: &mut Option<Budget>, charge: i64) -> bool { budget.as_mut().map_or(true, |b| b.take(charge)) }

pub struct Egress {
    /// False once this kernel or path refused a segmented send.
    trains: bool,
}

impl Default for Egress {
    fn default() -> Self { Self::new() }
}

/// Errors that leave the datagram unsent for now: the receiver is full or
/// gone, or a signal came.
fn transient(e: &io::Error) -> bool { matches!(errno(e), libc::EAGAIN | libc::ECONNREFUSED | libc::EINTR) }

impl Egress {
    pub fn new() -> Self { Self { trains: true } }

    /// Sends complete data frames of association "id" from the front of
    /// "input" through "udp" while "budget" lasts (None: no limit). "dest"
    /// is the receiver of an unconnected socket; None sends to the connected
    /// peer. Returns the bytes of input sent.
    pub fn send(&mut self, udp: &UdpSocket, dest: Option<SocketAddrV4>, id: usize, input: &[u8],
                mut budget: Option<Budget>) -> io::Result<usize> {
        let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
        let fd = udp.as_raw_fd();
        let mut start = 0;
        while let Some(n) = peek(&input[start..], id) {
            if self.trains && n > 0 && 2 * n <= MAX {
                // A run of equal-size datagrams crosses the loopback stack
                // once. Linux splits it again at the receiving socket, so the
                // application still reads one datagram per frame, each
                // charged to its own receive buffer.
                let mut slices: Vec<&[u8]> = Vec::with_capacity(SEGS);
                let (mut pos, mut total, mut b) = (start, 0, budget);
                while slices.len() < SEGS && peek(&input[pos..], id) == Some(n) && total + n <= MAX
                    && take(&mut b, n as i64 + SEG_CHARGE) {
                    slices.push(&input[pos + HEAD..pos + HEAD + n]);
                    total += n;
                    pos += HEAD + n;
                }
                if slices.len() >= 2 {
                    let segment = u16::try_from(n).map_err(|_| invalid("segment size"))?;
                    match sys::send_train(fd, &slices, segment, dest, flags) {
                        Ok(_) => {
                            start = pos;
                            budget = b;
                            continue;
                        }
                        Err(e) if transient(&e) => break,
                        // No segmentation offload on this path: send datagrams
                        // one by one from now on.
                        Err(e) if matches!(errno(&e), libc::EINVAL | libc::EIO | libc::EOPNOTSUPP
                                           | libc::ENOPROTOOPT | libc::EMSGSIZE) => self.trains = false,
                        Err(e) => return Err(e),
                    }
                }
            }
            let mut slices: Vec<&[u8]> = Vec::with_capacity(BATCH);
            let (mut pos, mut b) = (start, budget);
            while slices.len() < BATCH {
                let n = match peek(&input[pos..], id) { Some(n) => n, _ => { break } };
                // Leave a following equal-size pair to the train path.
                if self.trains && !slices.is_empty() && n > 0 && 2 * n <= MAX
                    && peek(&input[pos + HEAD + n..], id) == Some(n) { break; }
                if !take(&mut b, charge(n)) { break; }
                slices.push(&input[pos + HEAD..pos + HEAD + n]);
                pos += HEAD + n;
            }
            if slices.is_empty() { break; }
            let count = slices.len();
            let sent = match SendBatch::new(&slices, dest).send(fd, flags) {
                Ok(k) => k,
                Err(e) if transient(&e) => 0,
                Err(e) => return Err(e),
            };
            for s in slices.iter().take(sent) { start += HEAD + s.len(); }
            if sent < count { break; }
            budget = b;
        }
        Ok(start)
    }
}

/// Back-off while a receiver has no room. Timer sleeps are costly in a qube,
/// so yield first, then sleep 25 to 200 us.
pub fn pause(misses: u32) {
    if misses <= 2 { std::thread::yield_now(); }
    else { std::thread::sleep(Duration::from_micros(25u64 << (misses - 3).min(3))); }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![id];
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn frames_need_their_whole_payload() {
        let f = data(7, b"abc");
        for cut in 0..f.len() {
            assert!(matches!(frame(&f[..cut]), Ok(None)), "frame cut at {cut}");
        }
        assert!(matches!(frame(&f), Ok(Some(Frame::Data(7, 3)))));
        assert!(matches!(frame(&data(255, b"")), Ok(Some(Frame::Data(255, 0)))));
    }

    #[test]
    fn progress_reports_carry_a_count_and_id_0() {
        let f = progress_frame(0x0102_0304_0506_0708);
        for cut in 0..f.len() {
            assert!(matches!(frame(&f[..cut]), Ok(None)), "report cut at {cut}");
        }
        assert!(matches!(frame(&f), Ok(Some(Frame::Progress(0x0102_0304_0506_0708)))));
        let mut other = f;
        other[0] = 1;
        assert!(frame(&other).is_err());
    }

    #[test]
    fn close_and_oversized_lengths() {
        assert!(matches!(frame(&close_frame(200)), Ok(Some(Frame::Close(200)))));
        for n in [MAX as u16 + 1, PROGRESS - 1] {
            let mut f = vec![0];
            f.extend_from_slice(&n.to_be_bytes());
            assert!(frame(&f).is_err(), "length {n} accepted");
        }
        let mut f = vec![0];
        f.extend_from_slice(&(MAX as u16).to_be_bytes());
        f.resize(HEAD + MAX, 0);
        assert!(matches!(frame(&f), Ok(Some(Frame::Data(0, MAX)))));
    }

    #[test]
    fn a_run_ends_at_another_association_or_an_incomplete_frame() {
        let mut stream = data(1, b"one");
        stream.extend(data(1, b""));
        stream.extend(data(2, b"two"));
        assert_eq!(run_len(&stream, 1), 2 * HEAD + 3);
        assert_eq!(run_len(&stream, 2), 0);
        let mut partial = data(3, b"x");
        partial.extend(&data(3, b"yz")[..HEAD + 1]);
        assert_eq!(run_len(&partial, 3), HEAD + 1);
    }

    #[test]
    fn budget_lets_an_empty_receiver_take_one_datagram_whatever_its_size() {
        let mut empty = Budget::new(0, 4096);
        assert!(empty.take(charge(MAX)));
        assert!(!empty.take(charge(1)));
        let mut busy = Budget::new(1, 4096);
        assert!(!busy.take(charge(MAX)));
        let mut roomy = Budget::new(1000, 212_992);
        let mut taken = 0;
        while roomy.take(charge(1400)) { taken += 1; }
        assert!(taken > 0 && taken * charge(1400) <= 212_992 - 1000 - HEADROOM, "took {taken}");
    }
}
