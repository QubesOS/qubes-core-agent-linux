//! qubes.ConnectUDP+PORT: sends the datagrams of a qvm-connect-udp call to
//! 127.0.0.1:PORT and returns the replies. Each association gets a socket of
//! its own, so the receiver sees one source port per sender of the listener.

use bytes::BytesMut;
use connect_udp::{parse_port, put_frame, runs, set_recv_buffer, Frames, Pacer, BATCH, CONTROL, MAX_ASSOCIATIONS};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::io::AsFd;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{UdpSocket, UnixStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Framed replies waiting for the qrexec stream, up to about 128 KiB each.
const QUEUE: usize = 128;

struct Association {
    udp: Arc<UdpSocket>,
    local: SocketAddr,
    replies: JoinHandle<()>,
}

impl Association {
    fn open(id: u32, target: SocketAddr, replies: mpsc::Sender<BytesMut>) -> io::Result<Self> {
        let udp = match std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))? {
            // Connected to its own port, a socket would get its own
            // datagrams back. The first one stays bound, so this one differs.
            first if first.local_addr()?.port() == target.port() => std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
            udp => udp,
        };
        set_recv_buffer(&udp)?;
        udp.connect(target)?;
        udp.set_nonblocking(true)?;
        let udp = Arc::new(UdpSocket::from_std(udp)?);
        let local = udp.local_addr()?;
        let replies = tokio::spawn(read_replies(id, Arc::clone(&udp), target, replies));
        Ok(Self { udp, local, replies })
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.replies.abort();
    }
}

/// Frames the datagrams that come back from the target to association "id".
async fn read_replies(id: u32, udp: Arc<UdpSocket>, target: SocketAddr, replies: mpsc::Sender<BytesMut>) {
    while udp.readable().await.is_ok() {
        // While the queue is full, replies wait in the socket rather than
        // in memory of each association.
        let place = match replies.reserve().await {
            Ok(place) => place,
            Err(_) => return,
        };
        let frames = receive(&udp, id, target);
        if !frames.is_empty() {
            place.send(frames);
        }
    }
}

thread_local! {
    /// The receive buffer of the replies, one per thread rather than one
    /// per association.
    static BUF: RefCell<Vec<u8>> = RefCell::new(vec![0; 65536]);
}

/// The replies that have come, framed: up to 64, and about 64 KiB.
fn receive(udp: &UdpSocket, id: u32, target: SocketAddr) -> BytesMut {
    BUF.with(|buf| {
        let mut buf = buf.borrow_mut();
        let mut frames = BytesMut::new();
        for _ in 0..64 {
            match udp.try_recv_from(&mut buf) {
                Ok((n, from)) if from == target => put_frame(&mut frames, id, &buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                // Sent by another socket before connect(), or the error
                // (such as a refusal) of an earlier datagram.
                _ => {}
            }
            if frames.len() >= 65536 {
                break;
            }
        }
        frames
    })
}

/// qrexec gives a service sockets as its stdin and stdout.
fn stdio(fd: impl AsFd) -> io::Result<UnixStream> {
    let stream = std::os::unix::net::UnixStream::from(fd.as_fd().try_clone_to_owned()?);
    stream.set_nonblocking(true)?;
    UnixStream::from_std(stream)
}

async fn write_replies(mut replies: mpsc::Receiver<BytesMut>) -> io::Result<()> {
    let mut stdout = stdio(io::stdout())?;
    let mut out = BytesMut::with_capacity(BATCH + 65536);
    while let Some(frames) = replies.recv().await {
        out.extend_from_slice(&frames);
        while out.len() < BATCH {
            match replies.try_recv() {
                Ok(frames) => out.extend_from_slice(&frames),
                Err(_) => break,
            }
        }
        stdout.write_all(&out).await?;
        out.clear();
    }
    Ok(())
}

async fn forward(target: SocketAddr, replies: mpsc::Sender<BytesMut>) -> io::Result<()> {
    let mut frames = Frames::new(stdio(io::stdin())?);
    let mut associations: HashMap<u32, Association> = HashMap::new();
    let mut pacer = Pacer::new();
    let mut warned = false;
    let mut taken = Vec::new();
    // The listener sends the datagrams of a sender together.
    while frames.next_batch(&mut taken).await? {
        for run in runs(&taken) {
            let id = run[0].0;
            if id == CONTROL {
                for (_, closed) in run {
                    let closed: [u8; 4] = closed[..].try_into()
                        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid control frame"))?;
                    associations.remove(&u32::from_be_bytes(closed));
                }
                continue;
            }
            if !associations.contains_key(&id) {
                // The datagrams are lost, as ones that find no socket would be.
                let opened = if associations.len() < MAX_ASSOCIATIONS {
                    Association::open(id, target, replies.clone())
                } else {
                    Err(io::Error::new(ErrorKind::Other, "too many senders"))
                };
                match opened {
                    Ok(a) => {
                        associations.insert(id, a);
                    }
                    Err(e) => {
                        if !warned {
                            eprintln!("qubes.ConnectUDP: no socket for a sender: {e}");
                            warned = true;
                        }
                        continue;
                    }
                }
            }
            let a = &associations[&id];
            pacer.send(&a.udp, a.local, target, run).await;
        }
    }
    Ok(())
}

/// Each association needs a socket: allows enough open files for all.
fn raise_open_files_limit() {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: both calls only access the struct passed to them.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur = limit.rlim_cur.max((MAX_ASSOCIATIONS + 64) as libc::rlim_t).min(limit.rlim_max);
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

async fn run() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let port = match (args.next(), args.next()) {
        (Some(port), None) => parse_port(&port)?,
        _ => return Err(io::Error::new(ErrorKind::InvalidInput, "expected one port")),
    };
    raise_open_files_limit();
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let (replies, queued) = mpsc::channel(QUEUE);
    let mut writer = tokio::spawn(write_replies(queued));
    tokio::select! {
        r = forward(target, replies) => r?,
        r = &mut writer => return r?,
    }
    // The input has ended. Replies already queued still go out, if the
    // caller takes them soon.
    let _ = tokio::time::timeout(Duration::from_secs(1), writer).await;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        // The call is over.
        Err(e) if matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) => ExitCode::SUCCESS,
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qubes.ConnectUDP: {e}");
            ExitCode::FAILURE
        }
    }
}
