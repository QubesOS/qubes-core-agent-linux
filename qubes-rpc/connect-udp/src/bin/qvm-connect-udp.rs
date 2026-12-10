//! qvm-connect-udp: forwards the datagrams sent to a local UDP port to a UDP
//! port in another qube, over one qubes.ConnectUDP call for all senders, and
//! sends the replies back to each sender.

use bytes::BytesMut;
use connect_udp::batch::Inbox;
use connect_udp::{parse_port, put_frame, runs, set_recv_buffer, set_send_buffer, Frames, Pacer, BATCH, CONTROL,
                  MAX_ASSOCIATIONS, MAX_PAYLOAD};
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::io::OwnedFd;
use std::process::{ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UdpSocket, UnixStream};
use tokio::process::Command;

/// A sender that sends and gets nothing for this long loses its place.
const IDLE: Duration = Duration::from_secs(60);
/// When every place is taken, a new sender gets the place of the sender
/// quiet the longest, if that one has been quiet this long.
const QUIET: Duration = Duration::from_secs(1);
/// Datagrams received with one call.
const INBOX: usize = 64;
/// qrexec's largest rings, for throughput. A call with them shares 513 pages
/// through gntalloc (two rings of 256 and a control page); a call with the
/// default rings shares 33.
const LARGE_RINGS: &str = "--buffer-size=1048576";
/// The limit on the pages that the programs of a qube share through gntalloc.
/// At the kernel's default of 1,024, a second call with the largest rings
/// would fail to start, so a call uses them only if the limit has been raised
/// far above that, as the Qubes GUI agent does (to 2^30).
const GNTALLOC_LIMIT: &str = "/sys/module/xen_gntalloc/parameters/limit";
const LARGE_RINGS_FROM: u64 = 16384;

const USAGE: &str = "usage: qvm-connect-udp [--bind ADDRESS] [--max-senders N] [LOCALPORT]:QUBE:PORT";

struct Args {
    bind: IpAddr,
    max_senders: usize,
    target: String,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> io::Result<Args> {
    let usage = || io::Error::new(ErrorKind::InvalidInput, USAGE);
    let mut parsed = Args { bind: [127, 0, 0, 1].into(), max_senders: 256, target: String::new() };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => parsed.bind = args.next().and_then(|a| a.parse().ok()).ok_or_else(usage)?,
            "--max-senders" => {
                parsed.max_senders = args.next().and_then(|n| n.parse().ok())
                    .filter(|n| (1..=MAX_ASSOCIATIONS).contains(n)).ok_or_else(usage)?;
            }
            _ if parsed.target.is_empty() && !arg.starts_with('-') => parsed.target = arg,
            _ => return Err(usage()),
        }
    }
    if parsed.target.is_empty() {
        return Err(usage());
    }
    Ok(parsed)
}

/// The senders of one call and their association ids.
struct Senders {
    ids: HashMap<SocketAddr, u32>,
    senders: HashMap<u32, (SocketAddr, Instant)>,
    last_id: u32,
    max: usize,
    /// While every place is taken: no sender has been quiet for QUIET
    /// before this.
    full_until: Option<Instant>,
    /// No sender expires before this; None while there are none.
    due: Option<Instant>,
}

impl Senders {
    fn new(max: usize) -> Self {
        Self { ids: HashMap::new(), senders: HashMap::new(), last_id: 0, max, full_until: None, due: None }
    }

    /// The id for a datagram from "addr", and the id of a sender that lost
    /// its place to it. None if every place is taken by a recent sender.
    fn admit(&mut self, addr: SocketAddr, now: Instant) -> Option<(u32, Option<u32>)> {
        if let Some(&id) = self.ids.get(&addr) {
            self.senders.insert(id, (addr, now));
            return Some((id, None));
        }
        let mut replaced = None;
        if self.senders.len() >= self.max {
            if self.full_until.map_or(false, |t| now < t) {
                return None;
            }
            let (&id, &(_, last)) = self.senders.iter().min_by_key(|(_, (_, last))| *last)?;
            if now.saturating_duration_since(last) < QUIET {
                self.full_until = Some(last + QUIET);
                return None;
            }
            self.remove(id);
            replaced = Some(id);
        }
        loop {
            self.last_id = self.last_id.wrapping_add(1).max(1);
            if !self.senders.contains_key(&self.last_id) {
                break;
            }
        }
        self.ids.insert(addr, self.last_id);
        self.senders.insert(self.last_id, (addr, now));
        self.due.get_or_insert(now + IDLE);
        Some((self.last_id, replaced))
    }

    /// Where a reply to "id" goes, if its sender still has a place.
    fn reply_to(&mut self, id: u32, now: Instant) -> Option<SocketAddr> {
        let (addr, last) = self.senders.get_mut(&id)?;
        *last = now;
        Some(*addr)
    }

    /// Removes the senders quiet for IDLE and returns their ids.
    fn expire(&mut self, now: Instant) -> Vec<u32> {
        let idle: Vec<u32> = self.senders.iter()
            .filter(|(_, (_, last))| now.saturating_duration_since(*last) >= IDLE)
            .map(|(&id, _)| id)
            .collect();
        for &id in &idle {
            self.remove(id);
        }
        self.due = self.senders.values().map(|&(_, last)| last + IDLE).min();
        idle
    }

    fn remove(&mut self, id: u32) {
        if let Some((addr, _)) = self.senders.remove(&id) {
            self.ids.remove(&addr);
        }
    }
}

/// The ring size option for a call, given the gntalloc limit (None if it is
/// unknown).
fn ring_option(limit: Option<&str>) -> Option<&'static str> {
    match limit.and_then(|l| l.trim().parse::<u64>().ok()) {
        Some(limit) if limit >= LARGE_RINGS_FROM => Some(LARGE_RINGS),
        _ => None,
    }
}

/// LOCALPORT, QUBE and PORT. QUBE may hold a colon, as in @dispvm:NAME.
fn parse_target(s: &str) -> io::Result<(u16, &str, u16)> {
    let usage = || io::Error::new(ErrorKind::InvalidInput, "expected [LOCALPORT]:QUBE:PORT");
    let (local, rest) = s.split_once(':').ok_or_else(usage)?;
    let (qube, port) = rest.rsplit_once(':').ok_or_else(usage)?;
    let port = parse_port(port)?;
    let local = if local.is_empty() { port } else { parse_port(local)? };
    Ok((local, qube, port))
}

/// Frames the first "count" datagrams of "inbox" whose sender gets a place,
/// those of a sender together and in order, so that the service can send
/// them in one call.
fn add(out: &mut BytesMut, inbox: &Inbox, count: usize, senders: &Mutex<Senders>) {
    let now = Instant::now();
    let mut ids = Vec::with_capacity(count);
    let mut senders = senders.lock().unwrap();
    for i in 0..count {
        let (data, from) = inbox.get(i);
        let from = match from {
            // Port 0 cannot be answered.
            Some(from) if data.len() <= MAX_PAYLOAD && from.port() != 0 => from,
            _ => continue,
        };
        if let Some((id, replaced)) = senders.admit(from, now) {
            if let Some(old) = replaced {
                put_frame(out, CONTROL, &old.to_be_bytes());
            }
            ids.push((id, i));
        }
    }
    drop(senders);
    ids.sort_by_key(|&(id, _)| id);
    for (id, i) in ids {
        put_frame(out, id, inbox.get(i).0);
    }
}

/// Forwards the datagrams of the listening socket into the call.
async fn to_target(udp: &UdpSocket, mut call: OwnedWriteHalf, senders: &Mutex<Senders>) -> io::Result<()> {
    let mut inbox = Inbox::new(INBOX);
    let mut out = BytesMut::with_capacity(BATCH);
    // A timer for when a sender can have expired, armed only while there are
    // senders, and set again only when that time changes.
    let expiry = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(expiry);
    let mut armed = None;
    loop {
        let due = senders.lock().unwrap().due;
        if due != armed {
            // A second later, so that one wake-up takes all that expire
            // within that second.
            if let Some(due) = due {
                expiry.as_mut().reset(tokio::time::Instant::from_std(due + QUIET));
            }
            armed = due;
        }
        let readable = tokio::select! {
            r = udp.readable() => {
                r?;
                true
            }
            _ = &mut expiry, if due.is_some() => false,
        };
        if readable {
            // Whatever has arrived, in a few calls of up to INBOX datagrams.
            for _ in 0..16 {
                if out.len() >= BATCH {
                    break;
                }
                match udp.try_io(Interest::READABLE, || inbox.recv(udp)) {
                    Ok(count) => add(&mut out, &inbox, count, senders),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
        } else {
            // The timer has gone off: set it again, even to the same time.
            armed = None;
            for id in senders.lock().unwrap().expire(Instant::now()) {
                put_frame(&mut out, CONTROL, &id.to_be_bytes());
            }
        }
        if !out.is_empty() {
            call.write_all(&out).await?;
            out.clear();
        }
    }
}

/// Sends the replies of the call to their senders. Sets "answered" once
/// anything came from the target.
async fn from_target(udp: Arc<UdpSocket>, call: OwnedReadHalf, senders: Arc<Mutex<Senders>>,
                     answered: Arc<AtomicBool>) -> io::Result<()> {
    let local = udp.local_addr()?;
    let mut pacer = Pacer::new();
    let mut frames = Frames::new(call);
    let mut taken = Vec::new();
    while frames.next_batch(&mut taken).await? {
        answered.store(true, Ordering::Relaxed);
        // The replies to a sender together, in order, to send them at once.
        taken.sort_by_key(|&(id, _)| id);
        for run in runs(&taken) {
            let to = senders.lock().unwrap().reply_to(run[0].0, Instant::now());
            if let Some(to) = to {
                // Bound to all addresses, the socket sends from an address
                // that the kernel picks; the sender's own address will do
                // to look up the sender's socket.
                let from = if local.ip().is_unspecified() { SocketAddr::new(to.ip(), local.port()) } else { local };
                pacer.send(&udp, from, to, run).await;
            }
        }
    }
    Ok(())
}

async fn run() -> io::Result<()> {
    let args = parse_args(std::env::args().skip(1))?;
    let (local, qube, port) = parse_target(&args.target)?;
    let udp = std::net::UdpSocket::bind((args.bind, local))?;
    set_recv_buffer(&udp)?;
    udp.set_nonblocking(true)?;
    let udp = Arc::new(UdpSocket::from_std(udp)?);
    let service = format!("qubes.ConnectUDP+{port}");
    eprintln!("Forwarding UDP {} to {}:{port}", udp.local_addr()?, if qube.is_empty() { "@default" } else { qube });
    loop {
        // A call starts with the first datagram.
        udp.readable().await?;
        let started = tokio::time::Instant::now();
        // qrexec-client-vm uses one socket for both directions; the frames go
        // in with room for bursts. The limit can rise once the GUI agent
        // starts, so it is read for each call.
        let (call, theirs) = std::os::unix::net::UnixStream::pair()?;
        set_send_buffer(&call)?;
        let limit = std::fs::read_to_string(GNTALLOC_LIMIT).ok();
        let mut child = Command::new("qrexec-client-vm")
            .args(ring_option(limit.as_deref()))
            .args(["--use-stdin-socket", "--", qube, &service])
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        call.set_nonblocking(true)?;
        let (from_call, to_call) = UnixStream::from_std(call)?.into_split();
        let senders = Arc::new(Mutex::new(Senders::new(args.max_senders)));
        let answered = Arc::new(AtomicBool::new(false));
        let mut replies = tokio::spawn(from_target(Arc::clone(&udp), from_call, Arc::clone(&senders),
                                                   Arc::clone(&answered)));
        let ended = tokio::select! {
            r = to_target(&udp, to_call, &senders) => r,
            r = &mut replies => r.unwrap_or_else(|e| Err(e.into())),
        };
        replies.abort();
        // A broken or reset stream just means that the call is over.
        if let Err(e) = ended {
            if !matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) {
                eprintln!("qvm-connect-udp: {e}");
            }
        }
        let status = match tokio::time::timeout(Duration::from_secs(1), child.wait()).await {
            Ok(status) => status?,
            Err(_) => {
                child.kill().await?;
                child.wait().await?
            }
        };
        // qrexec-client-vm exits with 126 when the policy refuses the call.
        if status.code() == Some(126) && !answered.load(Ordering::Relaxed) {
            return Err(io::Error::new(ErrorKind::PermissionDenied, format!("{service} was refused")));
        }
        eprintln!("qvm-connect-udp: {service} ended ({status}), the next datagram starts a new call");
        // At most one call a second, so that a call that fails at once is not
        // retried in a tight loop.
        tokio::time::sleep_until(started + Duration::from_secs(1)).await;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qvm-connect-udp: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn a_new_sender_takes_the_place_of_one_quiet_for_a_second() {
        let t = Instant::now();
        let mut s = Senders::new(2);
        assert_eq!(s.admit(addr(1), t), Some((1, None)));
        assert_eq!(s.admit(addr(2), t + Duration::from_millis(500)), Some((2, None)));
        assert_eq!(s.admit(addr(1), t + Duration::from_millis(600)), Some((1, None)));
        // Both were heard from within the last second.
        assert_eq!(s.admit(addr(3), t + Duration::from_millis(1400)), None);
        assert_eq!(s.admit(addr(4), t + Duration::from_millis(1499)), None);
        // Sender 2 has been quiet for a second; its id is not used again.
        assert_eq!(s.admit(addr(3), t + Duration::from_millis(1500)), Some((3, Some(2))));
        assert_eq!(s.reply_to(2, t + Duration::from_millis(1500)), None);
        assert_eq!(s.reply_to(3, t + Duration::from_millis(1500)), Some(addr(3)));
    }

    #[test]
    fn replies_keep_a_sender_and_idle_senders_expire() {
        let t = Instant::now();
        let mut s = Senders::new(256);
        s.admit(addr(1), t);
        s.admit(addr(2), t);
        assert_eq!(s.reply_to(1, t + Duration::from_secs(30)), Some(addr(1)));
        assert_eq!(s.expire(t + Duration::from_secs(60)), vec![2]);
        assert_eq!(s.expire(t + Duration::from_secs(90)), vec![1]);
        assert_eq!(s.due, None);
        // Back after it expired: a new id.
        assert_eq!(s.admit(addr(2), t + Duration::from_secs(91)), Some((3, None)));
    }

    #[test]
    fn the_expiry_timer_runs_only_while_there_are_senders() {
        let t = Instant::now();
        let mut s = Senders::new(256);
        assert_eq!(s.due, None);
        s.admit(addr(1), t);
        s.admit(addr(2), t + Duration::from_secs(10));
        assert_eq!(s.due, Some(t + IDLE));
        s.reply_to(1, t + Duration::from_secs(30));
        // Early is harmless: nothing expires, and the timer moves on.
        assert_eq!(s.expire(t + IDLE), vec![]);
        assert_eq!(s.due, Some(t + Duration::from_secs(10) + IDLE));
        assert_eq!(s.expire(t + Duration::from_secs(10) + IDLE), vec![2]);
        assert_eq!(s.due, Some(t + Duration::from_secs(30) + IDLE));
        assert_eq!(s.expire(t + Duration::from_secs(30) + IDLE), vec![1]);
        assert_eq!(s.due, None);
    }

    #[test]
    fn ids_skip_0_and_ids_in_use() {
        let t = Instant::now();
        let mut s = Senders::new(256);
        s.admit(addr(1), t);
        s.last_id = u32::MAX;
        assert_eq!(s.admit(addr(2), t), Some((2, None)));
    }

    #[test]
    fn options() {
        let parse = |a: &[&str]| parse_args(a.iter().map(|s| s.to_string()));
        let args = parse(&["1053:vm:53"]).unwrap();
        assert_eq!((args.bind, args.max_senders, args.target.as_str()), ("127.0.0.1".parse().unwrap(), 256, "1053:vm:53"));
        let args = parse(&["--bind", "::", "--max-senders", "4096", "1053:vm:53"]).unwrap();
        assert_eq!((args.bind, args.max_senders), ("::".parse().unwrap(), 4096));
        for bad in [&[][..], &["--bind", "localhost", "1053:vm:53"], &["--max-senders", "0", "1053:vm:53"],
                    &["--max-senders", "4097", "1053:vm:53"], &["--max-senders"], &["-x", "1053:vm:53"],
                    &["1053:vm:53", "1054:vm:54"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn large_rings_only_where_the_gntalloc_limit_was_raised() {
        let large = Some("--buffer-size=1048576");
        assert_eq!(ring_option(None), None);
        assert_eq!(ring_option(Some("1024\n")), None);
        assert_eq!(ring_option(Some("-1\n")), None);
        assert_eq!(ring_option(Some("")), None);
        assert_eq!(ring_option(Some("16383")), None);
        assert_eq!(ring_option(Some("16384\n")), large);
        assert_eq!(ring_option(Some("1073741824\n")), large);
        assert_eq!(ring_option(Some("many")), None);
    }

    #[test]
    fn targets() {
        assert_eq!(parse_target("1053:resolver:53").unwrap(), (1053, "resolver", 53));
        assert_eq!(parse_target(":resolver:53").unwrap(), (53, "resolver", 53));
        assert_eq!(parse_target("::53").unwrap(), (53, "", 53));
        assert_eq!(parse_target("53:@dispvm:dvm:53").unwrap(), (53, "@dispvm:dvm", 53));
        for bad in ["53", "resolver:53", "1053:resolver:", "0:resolver:53", "1053:resolver:65536"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
    }
}
