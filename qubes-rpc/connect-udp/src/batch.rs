//! Many datagrams per system call (recvmmsg, sendmmsg), and datagrams of one
//! size in a row through the network stack as one (UDP segmentation): a pass
//! per datagram costs too much at a gigabit of small datagrams. Neither
//! tokio nor the socket2 versions the distributions ship offer these.

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;
use std::time::Duration;

/// Room for a datagram of any size.
const SLOT: usize = 65536;
/// UDP segmentation: a message whose control message gives a segment size
/// carries datagrams of that size, and the receiving socket gets them as the
/// datagrams they were. Not in the libc crate of every distribution.
const SOL_UDP: libc::c_int = 17;
const UDP_SEGMENT: libc::c_int = 103;
/// Datagrams per message that every such kernel takes.
const SEGMENTS: usize = 64;
const LOOPBACK_MTU: usize = 65536;
/// False where the kernel does not keep the bounds of segments, or refused
/// segmentation.
static SEGMENTING: AtomicBool = AtomicBool::new(true);
static PROBE: Once = Once::new();

/// A UDP socket, of std or of tokio, which recv() and send() borrow for the
/// call, so that it stays open: never a bare descriptor number. (BorrowedFd
/// would do, but tokio before 1.27 has no AsFd.)
pub trait Udp: AsRawFd + sealed::Sealed {}
impl Udp for std::net::UdpSocket {}
impl Udp for tokio::net::UdpSocket {}

mod sealed {
    pub trait Sealed {}
    impl Sealed for std::net::UdpSocket {}
    impl Sealed for tokio::net::UdpSocket {}
}

/// The control message of a segmented message, with its padding spelled out
/// so that no uninitialised byte goes to the kernel.
#[repr(C)]
struct Segment {
    header: libc::cmsghdr,
    size: u16,
    padding: [u8; PADDING],
}
/// glibc aligns the control message's data to size_t.
const PADDING: usize = (size_of::<usize>() - size_of::<u16>()) % size_of::<usize>();

/// Buffers for receiving up to "count" datagrams at once.
pub struct Inbox {
    slots: Vec<u8>,
    lens: Vec<usize>,
    names: Vec<libc::sockaddr_storage>,
}

impl Inbox {
    pub fn new(count: usize) -> Self {
        // SAFETY: sockaddr_storage is plain data; all zeros is a valid value.
        Self { slots: vec![0; count * SLOT], lens: vec![0; count], names: vec![unsafe { zeroed() }; count] }
    }

    /// Receives what has arrived, up to "count" datagrams, without waiting.
    /// Returns how many.
    ///
    /// ```
    /// let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    /// assert!(connect_udp::batch::Inbox::new(1).recv(&udp).is_err()); // nothing yet
    /// ```
    /// ```compile_fail,E0308
    /// // The socket must be borrowed, so that it stays open: not a number.
    /// let _ = connect_udp::batch::Inbox::new(1).recv(0);
    /// ```
    pub fn recv(&mut self, socket: &impl Udp) -> io::Result<usize> {
        let mut iovecs: Vec<libc::iovec> = self.slots.chunks_exact_mut(SLOT)
            .map(|slot| libc::iovec { iov_base: slot.as_mut_ptr().cast(), iov_len: SLOT })
            .collect();
        let mut msgs: Vec<libc::mmsghdr> = iovecs.iter_mut().zip(self.names.iter_mut())
            .map(|(iov, name)| {
                // SAFETY: mmsghdr is plain data; all zeros is a valid value.
                let mut msg: libc::mmsghdr = unsafe { zeroed() };
                msg.msg_hdr.msg_name = (name as *mut libc::sockaddr_storage).cast();
                msg.msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                msg.msg_hdr.msg_iov = iov;
                msg.msg_hdr.msg_iovlen = 1;
                msg
            })
            .collect();
        // SAFETY: every header points at a slot and a name of self, which
        // outlive the call and which &mut self keeps from other use, and
        // gives their sizes; the socket is borrowed, so open.
        let n = unsafe {
            libc::recvmmsg(socket.as_raw_fd(), msgs.as_mut_ptr(), msgs.len() as libc::c_uint, libc::MSG_DONTWAIT,
                           null_mut())
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        for (len, msg) in self.lens.iter_mut().zip(&msgs) {
            *len = msg.msg_len as usize;
        }
        Ok(n as usize)
    }

    /// Datagram "i" of the last recv() and its sender.
    pub fn get(&self, i: usize) -> (&[u8], Option<SocketAddr>) {
        (&self.slots[i * SLOT..i * SLOT + self.lens[i]], address(&self.names[i]))
    }
}

fn address(name: &libc::sockaddr_storage) -> Option<SocketAddr> {
    let family = i32::from(name.ss_family);
    let name: *const libc::sockaddr_storage = name;
    match family {
        libc::AF_INET => {
            // SAFETY: the storage is initialised and has room and alignment
            // for a sockaddr_in, which is plain data; the family says that it
            // holds one.
            let a = unsafe { &*name.cast::<libc::sockaddr_in>() };
            Some(SocketAddr::from((Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)), u16::from_be(a.sin_port))))
        }
        libc::AF_INET6 => {
            // SAFETY: as above, for a sockaddr_in6.
            let a = unsafe { &*name.cast::<libc::sockaddr_in6>() };
            Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(a.sin6_addr.s6_addr), u16::from_be(a.sin6_port),
                                                  a.sin6_flowinfo, a.sin6_scope_id)))
        }
        _ => None,
    }
}

/// "addr" as the kernel takes it.
fn sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: sockaddr_storage is plain data; all zeros is a valid value.
    let mut name: libc::sockaddr_storage = unsafe { zeroed() };
    let storage: *mut libc::sockaddr_storage = &mut name;
    let len = match addr {
        SocketAddr::V4(a) => {
            // SAFETY: sockaddr_storage has room and alignment for a
            // sockaddr_in, which is plain data; nothing else uses name until
            // it is returned.
            let sin = unsafe { &mut *storage.cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr.s_addr = u32::from(*a.ip()).to_be();
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            // SAFETY: as above, for a sockaddr_in6.
            let sin6 = unsafe { &mut *storage.cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_flowinfo = a.flowinfo();
            sin6.sin6_addr.s6_addr = a.ip().octets();
            sin6.sin6_scope_id = a.scope_id();
            size_of::<libc::sockaddr_in6>()
        }
    };
    (name, len as libc::socklen_t)
}

/// Whether a datagram of "len" bytes to "to" can go as a segment, which the
/// kernel puts in pages: one to loopback that fits its MTU. Elsewhere a
/// segment would have to fit the path's MTU.
fn fits(to: SocketAddr, len: usize) -> bool {
    let to = crate::unmap(to);
    let headers = if to.is_ipv6() { 48 } else { 28 };
    to.ip().is_loopback() && (1..=crate::MAX_PAYLOAD).contains(&len) && headers + len <= LOOPBACK_MTU
}

/// Whether this kernel keeps the bounds of segments: Linux before 4.18
/// merges them into one datagram, and before 5.4 drops one sent alone.
fn probe() -> io::Result<bool> {
    let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let tx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    rx.set_read_timeout(Some(Duration::from_secs(1)))?;
    let sent: [&[u8]; 3] = [b"1", b"22", b"33"];
    if send_as(&tx, rx.local_addr()?, &sent, |_| true)? != sent.len() {
        return Ok(false);
    }
    let mut buf = [0; 8];
    for datagram in sent {
        let n = rx.recv(&mut buf)?;
        if buf[..n] != *datagram {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether send() sends a datagram of "len" bytes to "to" as a segment.
fn segmented(to: SocketAddr, len: usize) -> bool {
    PROBE.call_once(|| {
        if !probe().unwrap_or_default() {
            SEGMENTING.store(false, Ordering::Relaxed);
        }
    });
    SEGMENTING.load(Ordering::Relaxed) && fits(to, len)
}

/// At least what the kernel charges a receive buffer for a datagram of "len"
/// bytes: a segment takes its size and a little more, another datagram up
/// to twice its size (one buffer rounded up to a power of two, or IPv6
/// fragments).
fn cost(len: usize, segmented: bool) -> u64 {
    if segmented {
        len as u64 + 2048
    } else {
        2 * len as u64 + 2048
    }
}

/// At least what the kernel charges the receive buffer of a loopback socket
/// "to" for a datagram of "len" bytes from send().
pub fn charge(to: SocketAddr, len: usize) -> u64 {
    cost(len, segmented(to, len))
}

/// Sends datagrams from "socket" to "to", without waiting. Returns how many
/// were sent, from the first.
///
/// ```
/// let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
/// assert_eq!(connect_udp::batch::send(&udp, udp.local_addr().unwrap(), &[b"x"]).unwrap(), 1);
/// ```
/// ```compile_fail,E0308
/// // The socket must be borrowed, so that it stays open: not a number.
/// let _ = connect_udp::batch::send(0, "127.0.0.1:9".parse().unwrap(), &[]);
/// ```
pub fn send(socket: &impl Udp, to: SocketAddr, datagrams: &[&[u8]]) -> io::Result<usize> {
    match send_as(socket, to, datagrams, |len| segmented(to, len)) {
        Err(e) if !datagrams.is_empty() && segmented(to, datagrams[0].len())
            && matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EIO | libc::EMSGSIZE | libc::EOPNOTSUPP
                                                | libc::ENOPROTOOPT)) => {
            SEGMENTING.store(false, Ordering::Relaxed);
            send(socket, to, datagrams)
        }
        sent => sent,
    }
}

/// send(), with "segment" telling which sizes go as segments.
fn send_as(socket: &impl Udp, to: SocketAddr, datagrams: &[&[u8]], segment: impl Fn(usize) -> bool)
           -> io::Result<usize> {
    // The first datagram of each message, how many it carries, and whether
    // it goes segmented.
    let mut messages = Vec::new();
    let mut first = 0;
    while first < datagrams.len() {
        let size = datagrams[first].len();
        let segmented = size > 0 && segment(size);
        let count = if segmented {
            datagrams[first..].iter().take(SEGMENTS.min(crate::MAX_PAYLOAD / size))
                .take_while(|d| d.len() == size).count()
        } else {
            1
        };
        messages.push((first, count, segmented));
        first += count;
    }
    let mut iovecs: Vec<libc::iovec> = datagrams.iter()
        .map(|d| libc::iovec { iov_base: d.as_ptr() as *mut libc::c_void, iov_len: d.len() })
        .collect();
    let mut segments: Vec<Segment> = messages.iter()
        .map(|&(first, _, _)| {
            // SAFETY: cmsghdr is plain data; all zeros is a valid value.
            let mut header: libc::cmsghdr = unsafe { zeroed() };
            header.cmsg_len = (size_of::<libc::cmsghdr>() + size_of::<u16>()) as _;
            header.cmsg_level = SOL_UDP;
            header.cmsg_type = UDP_SEGMENT;
            Segment { header, size: datagrams[first].len() as u16, padding: [0; PADDING] }
        })
        .collect();
    let (mut name, name_len) = sockaddr(to);
    let (name, iovec, segment) = (&mut name as *mut libc::sockaddr_storage, iovecs.as_mut_ptr(), segments.as_mut_ptr());
    let mut msgs: Vec<libc::mmsghdr> = messages.iter().enumerate()
        .map(|(i, &(first, count, segmented))| {
            // SAFETY: mmsghdr is plain data; all zeros is a valid value.
            let mut msg: libc::mmsghdr = unsafe { zeroed() };
            msg.msg_hdr.msg_name = name.cast();
            msg.msg_hdr.msg_namelen = name_len;
            msg.msg_hdr.msg_iov = iovec.wrapping_add(first);
            msg.msg_hdr.msg_iovlen = count as _;
            if segmented {
                msg.msg_hdr.msg_control = segment.wrapping_add(i).cast();
                msg.msg_hdr.msg_controllen = size_of::<Segment>() as _;
            }
            msg
        })
        .collect();
    // SAFETY: every header points at the address, its iovecs, and those at
    // datagrams, and at its control message, all of which outlive the call;
    // the kernel only reads them. The socket is borrowed, so open.
    let n = unsafe {
        libc::sendmmsg(socket.as_raw_fd(), msgs.as_mut_ptr(), msgs.len() as libc::c_uint, libc::MSG_DONTWAIT)
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(messages[..n as usize].iter().map(|&(_, count, _)| count).sum())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs() -> impl Iterator<Item = (UdpSocket, UdpSocket)> {
        // Some build environments have no IPv6.
        ["127.0.0.1:0", "[::1]:0"].into_iter().filter_map(|local| UdpSocket::bind(local).ok().zip(UdpSocket::bind(local).ok()))
    }

    #[test]
    fn datagrams_go_and_come_in_batches() {
        for (rx, tx) in pairs() {
            let big = vec![7; 65507];
            assert_eq!(send(&tx, rx.local_addr().unwrap(), &[b"", b"two", &big]).unwrap(), 3);
            let mut inbox = Inbox::new(4);
            assert_eq!(inbox.recv(&rx).unwrap(), 3);
            let from = Some(tx.local_addr().unwrap());
            assert_eq!(inbox.get(0), (&b""[..], from));
            assert_eq!(inbox.get(1), (&b"two"[..], from));
            assert_eq!(inbox.get(2), (&big[..], from));
            assert_eq!(inbox.recv(&rx).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
    }

    /// Both ways where the kernel keeps the bounds of segments, else as
    /// plain datagrams only.
    fn ways() -> Vec<bool> {
        if probe().unwrap_or_default() {
            vec![true, false]
        } else {
            eprintln!("this kernel does not keep the bounds of segments");
            vec![false]
        }
    }

    #[test]
    fn datagrams_keep_their_bounds_in_runs() {
        // A full message of 46, one of 14, a lone one, two more, and seven
        // whose message is longer than loopback's MTU with an IPv6 header.
        let mut sent: Vec<Vec<u8>> = (0..60).map(|i| vec![i as u8; 1400]).collect();
        sent.extend([vec![1; 3], vec![2; 1400], vec![3; 1400]]);
        sent.extend((0..7).map(|i| vec![i as u8; 9358]));
        let slices: Vec<&[u8]> = sent.iter().map(|d| &d[..]).collect();
        for segmenting in ways() {
            for (rx, tx) in pairs() {
                socket2::SockRef::from(&rx).set_recv_buffer_size(1 << 20).unwrap();
                let to = rx.local_addr().unwrap();
                assert_eq!(send_as(&tx, to, &slices, |len| segmenting && fits(to, len)).unwrap(), sent.len());
                let mut inbox = Inbox::new(sent.len() + 1);
                assert_eq!(inbox.recv(&rx).unwrap(), sent.len());
                for (i, datagram) in sent.iter().enumerate() {
                    assert_eq!(inbox.get(i).0, &datagram[..], "datagram {i} to {to}, segmenting {segmenting}");
                }
            }
        }
    }

    #[test]
    fn charges_cover_what_the_kernel_charges() {
        let mut pacer = crate::Pacer::new();
        if pacer.diag.is_none() {
            eprintln!("no udp_diag: charges not checked");
            return;
        }
        let mut buf = vec![0; 65536];
        for segmenting in ways() {
            for (rx, tx) in pairs() {
                socket2::SockRef::from(&rx).set_recv_buffer_size(1 << 20).unwrap();
                let (from, to) = (tx.local_addr().unwrap(), rx.local_addr().unwrap());
                for size in [0, 1, 100, 1400, 4000, 8192, 16000, 16384, 30000, 65488, 65489, crate::MAX_PAYLOAD] {
                    let segmented = segmenting && fits(to, size);
                    // Alone, then two in one message where they can be.
                    for count in [1, 2] {
                        let datagrams = vec![vec![1; size]; count];
                        let slices: Vec<&[u8]> = datagrams.iter().map(|d| &d[..]).collect();
                        let before = pacer.receiver(from, to).unwrap().used;
                        assert_eq!(send_as(&tx, to, &slices, |_| segmented).unwrap(), count);
                        let used = pacer.receiver(from, to).unwrap().used - before;
                        assert!(used <= count as u64 * cost(size, segmented),
                                "{to}, {count} x {size} bytes, segmented {segmented}: {used} > {count} x {}",
                                cost(size, segmented));
                        for _ in 0..count {
                            assert_eq!(rx.recv(&mut buf).unwrap(), size);
                        }
                    }
                }
            }
        }
    }
}
