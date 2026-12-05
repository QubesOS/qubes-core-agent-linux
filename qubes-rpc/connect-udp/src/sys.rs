//! The few Linux calls the data path needs, on the libc crate alone, so the
//! helper builds with the Rust toolchain and crates of every supported
//! distribution (Debian 12: rustc 1.63, libc 0.2.139).
#![allow(unsafe_code)]

use std::io::{self, IoSlice};
use std::mem::{size_of, zeroed};
use std::net::SocketAddrV4;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

/// -1 into the error that set errno.
fn check(r: libc::c_int) -> io::Result<usize> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r as usize) }
}

fn check_size(r: libc::ssize_t) -> io::Result<usize> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r as usize) }
}

/// The raw errno of an error, 0 if it has none.
pub fn errno(e: &io::Error) -> i32 { e.raw_os_error().unwrap_or(0) }

pub fn sockaddr(a: SocketAddrV4) -> libc::sockaddr_in {
    // SAFETY: sockaddr_in is plain data; all-zero is a valid value.
    let mut s: libc::sockaddr_in = unsafe { zeroed() };
    s.sin_family = libc::AF_INET as libc::sa_family_t;
    s.sin_port = a.port().to_be();
    s.sin_addr.s_addr = u32::from(*a.ip()).to_be();
    s
}

pub fn from_sockaddr(s: &libc::sockaddr_in) -> Option<SocketAddrV4> {
    (s.sin_family == libc::AF_INET as libc::sa_family_t)
        .then(|| SocketAddrV4::new(u32::from_be(s.sin_addr.s_addr).into(), u16::from_be(s.sin_port)))
}

pub fn set_int_opt(fd: RawFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: the kernel reads one int from a live local.
    check(unsafe { libc::setsockopt(fd, level, name, (&value as *const libc::c_int).cast(),
                                    size_of::<libc::c_int>() as libc::socklen_t) }).map(drop)
}

pub fn get_int_opt(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the kernel writes at most "len" bytes into a live local.
    check(unsafe { libc::getsockopt(fd, level, name, (&mut value as *mut libc::c_int).cast(), &mut len) })?;
    Ok(value)
}

/// Datagrams to send in one call: payload slices and their sizes.
pub struct SendBatch<'a> {
    iov: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
    to: Option<libc::sockaddr_in>,
    _data: std::marker::PhantomData<&'a [u8]>,
}

impl<'a> SendBatch<'a> {
    /// One datagram per slice, to "to" or, for None, to the connected peer.
    pub fn new(slices: &[&'a [u8]], to: Option<SocketAddrV4>) -> Self {
        let iov: Vec<libc::iovec> = slices.iter()
            .map(|s| libc::iovec { iov_base: s.as_ptr() as *mut libc::c_void, iov_len: s.len() })
            .collect();
        // SAFETY: mmsghdr is plain data; all-zero is a valid value.
        let msgs = (0..slices.len()).map(|_| unsafe { zeroed::<libc::mmsghdr>() }).collect();
        Self { iov, msgs, to: to.map(sockaddr), _data: std::marker::PhantomData }
    }

    /// Points every header at its iovec and the address, from one borrow
    /// of each, just before the call.
    fn link(&mut self) {
        let (name, namelen) = match self.to.as_mut() {
            Some(s) => ((s as *mut libc::sockaddr_in).cast(), size_of::<libc::sockaddr_in>() as libc::socklen_t),
            None => (null_mut(), 0),
        };
        for (m, v) in self.msgs.iter_mut().zip(self.iov.iter_mut()) {
            m.msg_hdr.msg_name = name;
            m.msg_hdr.msg_namelen = namelen;
            m.msg_hdr.msg_iov = v;
            m.msg_hdr.msg_iovlen = 1 as _;
        }
    }

    /// Datagrams sent by one sendmmsg(), from the first. Only "flags" that
    /// leave the payload unused once the call returns are passed on.
    pub fn send(&mut self, fd: RawFd, flags: libc::c_int) -> io::Result<usize> {
        let flags = flags & SYNC_FLAGS;
        self.link();
        // SAFETY: every msghdr points at iovecs and an address owned by self,
        // and the iovecs at slices that outlive 'a; the kernel only reads.
        check(unsafe { libc::sendmmsg(fd, self.msgs.as_mut_ptr(), self.msgs.len() as _, flags as _) })
    }
}

/// Send flags for which the kernel is done with the payload on return.
const SYNC_FLAGS: libc::c_int = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;

/// Sends the slices as one UDP_SEGMENT train of "segment"-byte datagrams.
pub fn send_train(fd: RawFd, slices: &[&[u8]], segment: u16, to: Option<SocketAddrV4>, flags: libc::c_int)
                  -> io::Result<usize> {
    let flags = flags & SYNC_FLAGS;
    let mut iov: Vec<libc::iovec> = slices.iter()
        .map(|s| libc::iovec { iov_base: s.as_ptr() as *mut libc::c_void, iov_len: s.len() })
        .collect();
    let mut addr = to.map(sockaddr);
    // CMSG_ALIGN(sizeof(struct cmsghdr)) + CMSG_ALIGN(sizeof(u16)).
    let align = |n: usize| (n + size_of::<usize>() - 1) & !(size_of::<usize>() - 1);
    let header = align(size_of::<libc::cmsghdr>());
    let space = header + align(size_of::<u16>());
    let mut control = vec![0u64; (space + 7) / 8];
    // SAFETY: msghdr is plain data; all-zero is a valid value.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    if let Some(a) = addr.as_mut() {
        msg.msg_name = (a as *mut libc::sockaddr_in).cast();
        msg.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    }
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = iov.len() as _;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: cmsghdr is plain data; all-zero is a valid value.
    let mut c: libc::cmsghdr = unsafe { zeroed() };
    c.cmsg_level = libc::SOL_UDP;
    c.cmsg_type = libc::UDP_SEGMENT;
    c.cmsg_len = (header + size_of::<u16>()) as _;
    let base = control.as_mut_ptr().cast::<u8>();
    // SAFETY: the u64 buffer holds "space" bytes, is aligned for cmsghdr,
    // and has room for the header and the u16 after it.
    unsafe {
        base.cast::<libc::cmsghdr>().write(c);
        base.add(header).cast::<u16>().write_unaligned(segment);
    }
    // SAFETY: msg points at buffers that live until the call returns.
    check_size(unsafe { libc::sendmsg(fd, &msg, flags) })
}

/// Buffers for receiving up to "count" datagrams of up to "size" bytes.
pub struct RecvBatch {
    buf: Vec<u8>,
    size: usize,
    iov: Vec<libc::iovec>,
    names: Vec<libc::sockaddr_in>,
    msgs: Vec<libc::mmsghdr>,
}

impl RecvBatch {
    pub fn new(count: usize, size: usize) -> Self {
        // SAFETY: these are plain data; all-zero is a valid value.
        let zero_name = || unsafe { zeroed::<libc::sockaddr_in>() };
        Self { buf: vec![0; count * size], size,
               iov: Vec::with_capacity(count), names: (0..count).map(|_| zero_name()).collect(),
               msgs: (0..count).map(|_| unsafe { zeroed::<libc::mmsghdr>() }).collect() }
    }

    /// Receives with recvmmsg(); returns the number of datagrams.
    pub fn recv(&mut self, fd: RawFd, flags: libc::c_int) -> io::Result<usize> {
        let size = self.size;
        self.iov.clear();
        self.iov.extend(self.buf.chunks_exact_mut(size)
            .map(|chunk| libc::iovec { iov_base: chunk.as_mut_ptr().cast(), iov_len: chunk.len() }));
        // One pass over disjoint elements, so no later borrow invalidates the
        // pointers stored in the headers.
        for ((msg, name), iov) in self.msgs.iter_mut().zip(self.names.iter_mut()).zip(self.iov.iter_mut()) {
            let m = &mut msg.msg_hdr;
            m.msg_name = (name as *mut libc::sockaddr_in).cast();
            m.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            m.msg_iov = iov;
            m.msg_iovlen = 1 as _;
            m.msg_control = null_mut();
            m.msg_controllen = 0 as _;
            m.msg_flags = 0;
            msg.msg_len = 0;
        }
        let count = self.msgs.len();
        // SAFETY: every msghdr points at buffers owned by self.
        check(unsafe { libc::recvmmsg(fd, self.msgs.as_mut_ptr(), count as _, flags as _, null_mut()) })
    }

    /// Datagram "i" of the last recv(): payload and sender.
    pub fn get(&self, i: usize) -> (&[u8], Option<SocketAddrV4>) {
        let n = (self.msgs[i].msg_len as usize).min(self.size);
        let named = self.msgs[i].msg_hdr.msg_namelen as usize >= size_of::<libc::sockaddr_in>();
        (&self.buf[i * self.size..i * self.size + n], if named { from_sockaddr(&self.names[i]) } else { None })
    }

    /// Whether datagram "i" was longer than the buffer.
    pub fn truncated(&self, i: usize) -> bool { self.msgs[i].msg_hdr.msg_flags & libc::MSG_TRUNC != 0 }
}

/// A descriptor just returned by the kernel, or the error.
fn owned(r: libc::c_int) -> io::Result<OwnedFd> {
    let fd = check(r)? as RawFd;
    // SAFETY: a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// An epoll instance: the reply side watches every association's socket at
/// a cost that does not grow with their number.
pub struct Epoll(OwnedFd);

impl Epoll {
    pub fn new() -> io::Result<Self> {
        // SAFETY: no pointers.
        owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) }).map(Self)
    }

    fn ctl(&self, op: libc::c_int, fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        let mut event = libc::epoll_event { events, u64: token };
        // SAFETY: the kernel reads one live epoll_event.
        check(unsafe { libc::epoll_ctl(self.0.as_raw_fd(), op, fd, &mut event) }).map(drop)
    }

    /// Watches "fd" under "token" for "events": EPOLLIN, or 0 for errors
    /// only. Errors are reported whatever "events" asks for.
    pub fn add(&self, fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_ADD, fd, token, events)
    }

    pub fn modify(&self, fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_MOD, fd, token, events)
    }

    pub fn delete(&self, fd: RawFd) -> io::Result<()> { self.ctl(libc::EPOLL_CTL_DEL, fd, 0, 0) }

    /// Waits up to "timeout_ms", then fills "ready" with the token and the
    /// events of each ready descriptor.
    pub fn wait(&self, timeout_ms: libc::c_int, ready: &mut Vec<(u64, u32)>) -> io::Result<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        let n = loop {
            // SAFETY: the kernel writes at most events.len() entries.
            let r = unsafe { libc::epoll_wait(self.0.as_raw_fd(), events.as_mut_ptr(), events.len() as libc::c_int,
                                              timeout_ms) };
            match check(r) {
                Err(e) if errno(&e) == libc::EINTR => continue,
                r => break r?,
            }
        };
        ready.clear();
        ready.extend(events[..n].iter().map(|e| (e.u64, e.events)));
        Ok(())
    }
}

/// An eventfd: wakes a thread that waits in epoll.
pub struct Event(OwnedFd);

impl Event {
    pub fn new() -> io::Result<Self> {
        // SAFETY: no pointers.
        owned(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) }).map(Self)
    }

    pub fn notify(&self) -> io::Result<()> {
        let one = 1u64.to_ne_bytes();
        // SAFETY: the kernel reads 8 bytes from a live local.
        match check_size(unsafe { libc::write(self.0.as_raw_fd(), one.as_ptr().cast(), one.len()) }) {
            // The counter is full: a wake is pending anyway.
            Err(e) if errno(&e) == libc::EAGAIN => Ok(()),
            r => r.map(drop),
        }
    }

    pub fn clear(&self) -> io::Result<()> {
        let mut count = [0u8; 8];
        // SAFETY: the kernel writes 8 bytes into a live local.
        match check_size(unsafe { libc::read(self.0.as_raw_fd(), count.as_mut_ptr().cast(), count.len()) }) {
            Err(e) if errno(&e) == libc::EAGAIN => Ok(()),
            r => r.map(drop),
        }
    }
}

impl AsRawFd for Event {
    fn as_raw_fd(&self) -> RawFd { self.0.as_raw_fd() }
}

/// Writes from "bufs" to the stream socket "fd" with sendmsg(); returns the
/// bytes taken.
pub fn send_vectored(fd: RawFd, bufs: &[IoSlice<'_>], flags: libc::c_int) -> io::Result<usize> {
    // SAFETY: msghdr is plain data; all-zero is a valid value.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    // IoSlice has the layout of iovec; the kernel only reads them.
    msg.msg_iov = bufs.as_ptr() as *mut libc::iovec;
    msg.msg_iovlen = bufs.len() as _;
    // SAFETY: msg points at the caller's live buffers for the call.
    check_size(unsafe { libc::sendmsg(fd, &msg, flags & SYNC_FLAGS) })
}

/// Waits up to "timeout_ms" for "fd" to take more data, or to fail.
pub fn wait_writable(fd: RawFd, timeout_ms: libc::c_int) -> io::Result<()> {
    let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
    // SAFETY: the kernel writes one live pollfd.
    match check(unsafe { libc::poll(&mut p, 1, timeout_ms) }) {
        Err(e) if errno(&e) == libc::EINTR => Ok(()),
        r => r.map(drop),
    }
}

pub fn recv(fd: RawFd, buf: &mut [u8], flags: libc::c_int) -> io::Result<usize> {
    // SAFETY: the kernel writes at most buf.len() bytes into buf.
    check_size(unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), flags) })
}

/// An OFD record lock on byte "at" of "fd": take (F_WRLCK) or release (F_UNLCK).
pub fn ofd_lock(fd: RawFd, at: u16, kind: libc::c_short) -> io::Result<()> {
    let mut region = libc::flock { l_type: kind, l_whence: libc::SEEK_SET as libc::c_short,
                                   l_start: libc::off_t::from(at), l_len: 1, l_pid: 0 };
    // SAFETY: a live, exclusively borrowed lock description; 32-bit C
    // libraries may write it back.
    check(unsafe { libc::fcntl(fd, libc::F_OFD_SETLK, &mut region as *mut libc::flock) }).map(drop)
}

pub fn netlink_socket(protocol: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: no pointers.
    owned(unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) })
}

/// Sends "data" to the kernel (netlink port 0).
pub fn netlink_send(fd: RawFd, data: &[u8]) -> io::Result<()> {
    // SAFETY: sockaddr_nl is plain data; all-zero is a valid value.
    let mut to: libc::sockaddr_nl = unsafe { zeroed() };
    to.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    loop {
        // SAFETY: data and "to" are live for the call.
        let r = unsafe { libc::sendto(fd, data.as_ptr().cast(), data.len(), 0,
                                      (&to as *const libc::sockaddr_nl).cast(),
                                      size_of::<libc::sockaddr_nl>() as libc::socklen_t) };
        match check_size(r) {
            Err(e) if errno(&e) == libc::EINTR => continue,
            r => return r.map(drop),
        }
    }
}

/// Receives one netlink message; returns its length and the sender's port id.
pub fn netlink_recv(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, u32)> {
    loop {
        // SAFETY: sockaddr_nl is plain data; all-zero is a valid value.
        let mut from: libc::sockaddr_nl = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: the kernel writes at most buf.len() bytes into buf and at
        // most "len" bytes into "from".
        let r = unsafe { libc::recvfrom(fd, buf.as_mut_ptr().cast(), buf.len(), 0,
                                        (&mut from as *mut libc::sockaddr_nl).cast(), &mut len) };
        match check_size(r) {
            Err(e) if errno(&e) == libc::EINTR => continue,
            r => return r.map(|n| (n, from.nl_pid)),
        }
    }
}

pub fn set_recv_timeout(fd: RawFd, ms: i64) -> io::Result<()> {
    // SAFETY: timeval is plain data; all-zero is a valid value. Some
    // targets add padding fields, so it is not built field by field.
    let mut tv: libc::timeval = unsafe { zeroed() };
    tv.tv_sec = (ms / 1000) as _;
    tv.tv_usec = ((ms % 1000) * 1000) as _;
    // SAFETY: the kernel reads one timeval from a live local.
    check(unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(),
                                    size_of::<libc::timeval>() as libc::socklen_t) }).map(drop)
}

/// Seconds since boot, suspended time included: one clock for every process.
pub fn boot_seconds() -> u64 {
    // SAFETY: timespec is plain data; all-zero is a valid value.
    let mut t: libc::timespec = unsafe { zeroed() };
    // SAFETY: the kernel writes one timespec into a live local.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
    t.tv_sec as u64
}

pub fn loopback_index() -> u32 {
    // SAFETY: a NUL-terminated string constant.
    unsafe { libc::if_nametoindex(b"lo\0".as_ptr().cast()) }
}

pub fn euid() -> u32 {
    // SAFETY: no arguments; cannot fail.
    unsafe { libc::geteuid() }
}

/// Set once SIGTERM or SIGINT arrived, after stop_on_signals().
pub static STOP: AtomicBool = AtomicBool::new(false);

/// Sets STOP when SIGTERM or SIGINT arrives.
pub fn stop_on_signals() -> io::Result<()> {
    extern "C" fn on_signal(_: libc::c_int) { STOP.store(true, Relaxed); }
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: sigaction is plain data; the handler only stores an atomic.
        let mut sa: libc::sigaction = unsafe { zeroed() };
        sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        // No SA_RESTART: blocking calls return EINTR and the loop sees the flag.
        sa.sa_flags = 0;
        // SAFETY: valid signal number and a live sigaction.
        check(unsafe { libc::sigaction(sig, &sa, null_mut()) })?;
    }
    Ok(())
}

/// struct sched_attr in its first, 48-byte version.
#[repr(C)]
#[derive(Default)]
struct SchedAttr { size: u32, policy: u32, flags: u64, nice: i32, priority: u32, runtime: u64, deadline: u64, period: u64 }

/// Asks the scheduler to run the calling thread as soon as it wakes: a
/// 100 us custom slice (Linux 6.12 and later) lets it preempt the qrexec
/// copy it feeds. It does not raise the thread's share of CPU time, needs no
/// privilege and applies to the calling thread only; threads and processes
/// it starts get the default slice. Returns the slice the kernel reports
/// afterwards; 0 means not supported.
pub fn short_slice() -> io::Result<u64> {
    const SIZE: u32 = 48;
    const RESET_ON_FORK: u64 = 1;
    let get = |attr: &mut SchedAttr| {
        // SAFETY: the kernel writes at most SIZE bytes into this live,
        // exclusively borrowed struct of that size.
        let r = unsafe { libc::syscall(libc::SYS_sched_getattr, 0, attr as *mut SchedAttr, SIZE, 0u32) };
        if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    };
    let mut attr = SchedAttr::default();
    get(&mut attr)?;
    // A policy someone chose deliberately stays as it is.
    if !matches!(attr.policy as libc::c_int, libc::SCHED_OTHER | libc::SCHED_BATCH) { return Ok(0); }
    attr.size = SIZE;
    attr.flags = RESET_ON_FORK;
    attr.runtime = 100_000;
    // SAFETY: the kernel reads attr.size bytes from this live struct.
    if unsafe { libc::syscall(libc::SYS_sched_setattr, 0, &attr as *const SchedAttr, 0u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    get(&mut attr)?;
    Ok(attr.runtime)
}
