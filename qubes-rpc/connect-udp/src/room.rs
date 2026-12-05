//! How full a loopback UDP receiver's own receive buffer is.
//!
//! One exact-match NETLINK_SOCK_DIAG lookup per question, never a socket dump.
//! It needs no privilege. Every failure means "unknown": the caller then sends
//! as plain UDP does, so a missing kernel module can only cost the protection.
use crate::sys::{self, errno};
use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::net::SocketAddrV4;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::path::PathBuf;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
/// nlmsghdr, error code, then the request's own nlmsghdr.
const ERROR_LEN: usize = 36;
const INET_DIAG_SKMEMINFO: u16 = 7;
/// nlmsghdr (16) plus inet_diag_msg (72): attributes follow.
const ATTRIBUTES: usize = 88;

fn bad() -> io::Error { io::Error::new(ErrorKind::InvalidData, "unexpected diagnostic response") }

fn word(data: &[u8], offset: usize) -> io::Result<u32> {
    let bytes = data.get(offset..offset + 4).ok_or_else(bad)?;
    Ok(u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub enum Room {
    /// Receive-buffer bytes in use, and the buffer size, as the kernel
    /// accounts them; and the socket's cookie, which no other socket gets
    /// until the next boot.
    Used { used: u32, size: u32, cookie: u64 },
    /// No socket would receive this datagram.
    NoReceiver,
}

pub struct Gate {
    diag: OwnedFd,
    seq: Cell<u32>,
    /// Loopback's interface index, so receivers bound to "lo" are found too.
    lo: u32,
    record: Option<File>,
}

/// Held while one service looks at the receiver's queue and sends into it.
pub struct Permit<'a>(Option<(&'a File, u16)>);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Some((file, port)) = self.0 {
            if let Err(e) = sys::ofd_lock(file.as_raw_fd(), port, libc::F_UNLCK as libc::c_short) {
                eprintln!("qubes.ConnectUDP: releasing the send turn failed: {e}");
            }
        }
    }
}

/// A file of the services of this user in its private runtime directory
/// ($XDG_RUNTIME_DIR, else /run/user/UID). Without that directory the
/// services do without what the file is for.
pub fn runtime_file(name: &str) -> io::Result<File> {
    let uid = sys::euid();
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_absolute())
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));
    let meta = fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "runtime directory not private"));
    }
    let file = OpenOptions::new().read(true).write(true).create(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dir.join(name))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "untrusted lock file"));
    }
    Ok(file)
}

impl Gate {
    /// None when this kernel cannot answer for "own", a socket of ours that
    /// receives datagrams from "peer".
    pub fn open(own: SocketAddrV4, peer: SocketAddrV4) -> Option<Self> {
        let diag = sys::netlink_socket(libc::NETLINK_SOCK_DIAG).ok()?;
        sys::set_recv_timeout(diag.as_raw_fd(), 200).ok()?;
        let gate = Self { diag, seq: Cell::new(0), lo: sys::loopback_index(), record: None };
        matches!(gate.room(peer, own), Ok(Room::Used { .. })).then(|| gate)
    }

    /// Lets turn() serialise this service with others sending to the same
    /// port: a port is a one-byte lock range of one empty file. Without the
    /// runtime directory turn() always succeeds.
    pub fn with_turns(mut self) -> Self {
        self.record = runtime_file("qubes-connect-udp.lock").ok();
        self
    }

    /// Stops taking turns, for a lock that keeps failing.
    pub fn without_turns(&mut self) { self.record = None; }

    /// Serialises only the look-then-send of cooperating same-user services.
    /// There is no listener, no payload and no shared writable file. None:
    /// another service holds the turn.
    pub fn turn(&self, port: u16) -> io::Result<Option<Permit<'_>>> {
        let file = match &self.record { Some(f) => f, None => return Ok(Some(Permit(None))) };
        match sys::ofd_lock(file.as_raw_fd(), port, libc::F_WRLCK as libc::c_short) {
            Ok(()) => Ok(Some(Permit(Some((file, port))))),
            Err(e) if matches!(errno(&e), libc::EAGAIN | libc::EACCES) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The receiver of a loopback datagram from "from" to "to".
    pub fn room(&self, from: SocketAddrV4, to: SocketAddrV4) -> io::Result<Room> {
        let seq = self.seq.get().wrapping_add(1);
        self.seq.set(seq);
        let mut req = [0u8; 72];
        req[0..4].copy_from_slice(&72u32.to_ne_bytes());
        req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        req[6..8].copy_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST, no dump
        req[8..12].copy_from_slice(&seq.to_ne_bytes());
        req[16..20].copy_from_slice(&[libc::AF_INET as u8, libc::IPPROTO_UDP as u8,
                                      1 << (INET_DIAG_SKMEMINFO - 1), 0]);
        for b in &mut req[20..24] { *b = 0xff; } // any state
        // inet_diag_sockid: source port, destination port, source address,
        // destination address, interface, then INET_DIAG_NOCOOKIE.
        req[24..26].copy_from_slice(&from.port().to_be_bytes());
        req[26..28].copy_from_slice(&to.port().to_be_bytes());
        req[28..32].copy_from_slice(&from.ip().octets());
        req[44..48].copy_from_slice(&to.ip().octets());
        req[60..64].copy_from_slice(&self.lo.to_ne_bytes());
        for b in &mut req[64..72] { *b = 0xff; }
        sys::netlink_send(self.diag.as_raw_fd(), &req)?;
        let mut packet = [0u8; 2048];
        // A reply that came after an earlier timeout has an older number.
        let len = loop {
            let (len, sender) = sys::netlink_recv(self.diag.as_raw_fd(), &mut packet)?;
            if sender != 0 || len < 16 || word(&packet, 0)? as usize != len { return Err(bad()); }
            if word(&packet, 8)? == seq { break len; }
        };
        let b = &packet[..len];
        let kind = u16::from_ne_bytes([b[4], b[5]]);
        if kind == NLMSG_ERROR {
            if len < ERROR_LEN { return Err(bad()); }
            let error = word(b, 16)? as i32;
            if error == -libc::ENOENT { return Ok(Room::NoReceiver); }
            return Err(io::Error::from_raw_os_error(error.checked_neg().ok_or_else(bad)?));
        }
        // The receiver may be an IPv4 socket or a dual-stack IPv6 one.
        if kind != SOCK_DIAG_BY_FAMILY || len < ATTRIBUTES || b[20..22] != to.port().to_be_bytes()
            || !matches!(i32::from(b[16]), libc::AF_INET | libc::AF_INET6) { return Err(bad()); }
        let mut pos = ATTRIBUTES;
        while let Some(header) = b.get(pos..pos + 4) {
            let n = usize::from(u16::from_ne_bytes([header[0], header[1]]));
            if n < 4 || pos + n > len { return Err(bad()); }
            if u16::from_ne_bytes([header[2], header[3]]) == INET_DIAG_SKMEMINFO && n >= 40 {
                // SK_MEMINFO_RMEM_ALLOC, SK_MEMINFO_RCVBUF, and idiag_cookie
                // of inet_diag_sockid, two words, low one first.
                let cookie = u64::from(word(b, 60)?) | u64::from(word(b, 64)?) << 32;
                return Ok(Room::Used { used: word(b, pos + 4)?, size: word(b, pos + 8)?, cookie });
            }
            pos += (n + 3) & !3;
        }
        Err(bad())
    }
}
