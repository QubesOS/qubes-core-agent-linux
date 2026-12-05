//! Frames waiting for a qrexec stream, one queue per association, written in
//! turn so that one busy association cannot hold back the others.
use std::collections::VecDeque;
use std::io::{self, ErrorKind, IoSlice, Write};
use std::sync::atomic::{AtomicU64, Ordering::{AcqRel, Acquire, Relaxed, Release}};
use std::sync::{Condvar, Mutex, MutexGuard};

const BLOCK: usize = 65536;

/// Frames of one association, written in one piece. A control frame is a
/// block of its own, so that the queue can tell when it has been written.
struct Block { frames: Vec<u8>, control: bool }

#[derive(PartialEq, Eq, Clone, Copy)]
enum State {
    Open,
    /// No new frames; the writer stops once the queued ones are written.
    Finishing,
    /// Queued frames discarded; the writer stops.
    Closed,
}

struct Pending {
    peers: Vec<VecDeque<Block>>,
    /// Bytes queued or being written, per association and in all.
    bytes: Vec<usize>,
    total: usize,
    /// Control frames queued, and taken for writing but not yet written,
    /// per association.
    queued_controls: Vec<usize>,
    writing_controls: Vec<usize>,
    /// Associations with queued blocks, in the order they are served.
    turns: VecDeque<usize>,
    state: State,
}

pub struct Queue {
    pending: Mutex<Pending>,
    ready: Condvar,
    total_limit: usize,
    share_limit: usize,
    written: AtomicU64,
    /// The bytes written once the write in progress, if any, has taken all
    /// it was offered: what the other end can have received at most.
    offered: AtomicU64,
    /// Per association: the bytes written up to the end of its last
    /// written data frame.
    data_ends: Vec<AtomicU64>,
    /// The bytes taken and not discarded: how long the stream is once
    /// everything queued is written.
    end: AtomicU64,
}

impl Queue {
    /// For associations 0 to "lanes" - 1: at most "total" bytes queued, and
    /// "share" for one association.
    pub fn new(lanes: usize, total: usize, share: usize) -> Self {
        let pending = Pending { peers: (0..lanes).map(|_| VecDeque::new()).collect(), bytes: vec![0; lanes],
                                total: 0, queued_controls: vec![0; lanes], writing_controls: vec![0; lanes],
                                turns: VecDeque::new(), state: State::Open };
        Self { pending: Mutex::new(pending), ready: Condvar::new(), total_limit: total, share_limit: share,
               written: AtomicU64::new(0), offered: AtomicU64::new(0),
               data_ends: (0..lanes).map(|_| AtomicU64::new(0)).collect(), end: AtomicU64::new(0) }
    }

    fn lock(&self) -> MutexGuard<'_, Pending> { self.pending.lock().unwrap_or_else(|e| e.into_inner()) }

    /// Appends frames of one association; false when refused by the limits
    /// or once the queue no longer takes frames. Control frames are not
    /// limited.
    pub fn push(&self, id: usize, frames: &[u8], control: bool) -> bool { self.push_after(id, frames, control, || ()) }

    /// Queues a control frame of association "id" and runs "mark" just
    /// before, both under the queue's lock, only if the frame is taken:
    /// whoever sees what "mark" did and then asks unsent_controls() also
    /// sees this frame.
    pub fn push_control_after(&self, id: usize, frames: &[u8], mark: impl FnOnce()) -> bool {
        self.push_after(id, frames, true, mark)
    }

    fn push_after(&self, id: usize, frames: &[u8], control: bool, mark: impl FnOnce()) -> bool {
        let n = frames.len();
        if n == 0 { return true; }
        let mut guard = self.lock();
        let p = &mut *guard;
        if p.state != State::Open || (!control && (p.total + n > self.total_limit || p.bytes[id] + n > self.share_limit)) {
            return false;
        }
        mark();
        let wake = p.total == 0;
        let q = &mut p.peers[id];
        if q.is_empty() { p.turns.push_back(id); }
        // Later frames append to the same tail block while qrexec is behind.
        let append = !control && q.back().map_or(false, |b| !b.control && b.frames.len() + n <= BLOCK);
        match q.back_mut() {
            Some(b) if append => b.frames.extend_from_slice(frames),
            _ => {
                let mut b = Vec::with_capacity(if control { n } else { n.max(2048) });
                b.extend_from_slice(frames);
                q.push_back(Block { frames: b, control });
            }
        }
        p.queued_controls[id] += usize::from(control);
        p.bytes[id] += n;
        p.total += n;
        self.end.fetch_add(n as u64, AcqRel);
        drop(guard);
        if wake { self.ready.notify_one(); }
        true
    }

    /// Discards what is queued; later pushes fail and the writer stops.
    /// Blocks being written are released by the writer.
    pub fn close(&self) {
        let mut guard = self.lock();
        let p = &mut *guard;
        p.state = State::Closed;
        for (q, bytes) in p.peers.iter_mut().zip(p.bytes.iter_mut()) {
            let dropped: usize = q.iter().map(|b| b.frames.len()).sum();
            q.clear();
            *bytes -= dropped;
            p.total -= dropped;
            self.end.fetch_sub(dropped as u64, AcqRel);
        }
        for c in &mut p.queued_controls { *c = 0; }
        p.turns.clear();
        self.ready.notify_all();
    }

    /// Takes no new frames; the writer stops once the queued ones are written.
    pub fn finish(&self) {
        let mut p = self.lock();
        if p.state == State::Open { p.state = State::Finishing; }
        self.ready.notify_all();
    }

    /// True once queued frames are discarded: nothing is written any more.
    pub fn is_closed(&self) -> bool { self.lock().state == State::Closed }

    /// Blocks while nothing is queued and the queue is open; false when the
    /// writer should stop.
    fn wait(&self) -> bool {
        let p = self.ready.wait_while(self.lock(), |p| p.total == 0 && p.state == State::Open)
            .unwrap_or_else(|e| e.into_inner());
        p.state != State::Closed && p.total > 0
    }

    /// One block from each association in turn, up to 16 blocks. Up to 8
    /// control frames at the front of associations' queues go first, so that
    /// they wait behind at most one batch of data; data still gets half of
    /// every batch.
    fn take(&self, out: &mut Vec<(usize, Block)>) {
        let mut guard = self.lock();
        let p = &mut *guard;
        let mut k = 0;
        while k < p.turns.len() && out.len() < 8 {
            let id = p.turns[k];
            if p.peers[id].front().map_or(false, |b| b.control) {
                if let Some(b) = p.peers[id].pop_front() {
                    p.queued_controls[id] -= 1;
                    p.writing_controls[id] += 1;
                    out.push((id, b));
                }
                // Served: its next block waits for the next turn.
                p.turns.remove(k);
                if !p.peers[id].is_empty() { p.turns.push_back(id); }
                continue;
            }
            k += 1;
        }
        while out.len() < 16 {
            let id = match p.turns.pop_front() { Some(id) => id, None => break };
            if let Some(b) = p.peers[id].pop_front() {
                if b.control {
                    p.queued_controls[id] -= 1;
                    p.writing_controls[id] += 1;
                }
                out.push((id, b));
            }
            if !p.peers[id].is_empty() { p.turns.push_back(id); }
        }
    }

    /// Taken blocks, written or not, stop counting against the limits.
    fn release(&self, done: &[(usize, Block)]) {
        if done.is_empty() { return; }
        let mut guard = self.lock();
        let p = &mut *guard;
        for (i, b) in done {
            p.bytes[*i] -= b.frames.len();
            p.total -= b.frames.len();
            p.writing_controls[*i] -= usize::from(b.control);
        }
    }

    pub fn queued(&self, id: usize) -> usize { self.lock().bytes[id] }

    /// Control frames of association "id" not yet written.
    pub fn controls(&self, id: usize) -> usize {
        let p = self.lock();
        p.queued_controls[id] + p.writing_controls[id]
    }

    /// Control frames of association "id" not yet given to the stream at
    /// all: the other end cannot have seen them.
    pub fn unsent_controls(&self, id: usize) -> usize { self.lock().queued_controls[id] }

    /// Discards the data frames queued for association "id" that are not
    /// being written; its control frames stay, in order.
    pub fn drop_data(&self, id: usize) {
        let mut guard = self.lock();
        let p = &mut *guard;
        let before = p.peers[id].len();
        let dropped: usize = p.peers[id].iter().filter(|b| !b.control).map(|b| b.frames.len()).sum();
        p.peers[id].retain(|b| b.control);
        p.bytes[id] -= dropped;
        p.total -= dropped;
        self.end.fetch_sub(dropped as u64, AcqRel);
        if before > 0 && p.peers[id].is_empty() { p.turns.retain(|&t| t != id); }
    }

    /// Bytes association "id" may still queue; 0 once the queue takes no
    /// frames.
    pub fn room(&self, id: usize) -> usize {
        let p = self.lock();
        if p.state != State::Open { return 0; }
        self.total_limit.saturating_sub(p.total).min(self.share_limit.saturating_sub(p.bytes[id]))
    }
    pub fn total(&self) -> usize { self.lock().total }
    /// Bytes written so far.
    pub fn written(&self) -> u64 { self.written.load(Relaxed) }
    /// The most the other end can have received so far.
    pub fn offered(&self) -> u64 { self.offered.load(Acquire) }
    /// How long the stream is once everything queued is written.
    pub fn stream_end(&self) -> u64 { self.end.load(Acquire) }
    /// Where the last written data frame of association "id" ended in the
    /// stream. Stored before its block stops counting in queued().
    pub fn data_end(&self, id: usize) -> u64 { self.data_ends[id].load(Relaxed) }

    /// Writes queued frames to "stream" until the queue is closed, or is
    /// finishing and empty. A failed write closes the queue.
    pub fn drain_to<W: Write>(&self, stream: &mut W) -> io::Result<()> {
        let mut blocks = Vec::with_capacity(16);
        while self.wait() {
            self.take(&mut blocks);
            let result = self.write_blocks(stream, &mut blocks);
            // After a failed write the queue is closed before the blocks it
            // left are released: whoever sees them leave queued() also sees
            // the queue closed, and does not take them for written.
            if result.is_err() { self.close(); }
            self.release(&blocks);
            blocks.clear();
            result?;
        }
        Ok(())
    }

    /// Writes "blocks" in order. Every write counts as progress at once, and
    /// each block is released as soon as it is written whole, so a control
    /// frame is known to be written before the rest follows. Leaves the
    /// blocks not written whole.
    fn write_blocks<W: Write>(&self, stream: &mut W, blocks: &mut Vec<(usize, Block)>) -> io::Result<()> {
        let mut result = Ok(());
        let (mut done, mut offset) = (0, 0);
        while done < blocks.len() {
            let first = IoSlice::new(&blocks[done].1.frames[offset..]);
            let slices: Vec<IoSlice<'_>> = std::iter::once(first)
                .chain(blocks[done + 1..].iter().map(|(_, b)| IoSlice::new(&b.frames))).collect();
            let size: usize = slices.iter().map(|s| s.len()).sum();
            self.offered.store(self.written.load(Relaxed) + size as u64, Release);
            let mut n = match stream.write_vectored(&slices) {
                Ok(0) => { result = Err(io::Error::from(ErrorKind::WriteZero)); break; }
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => { result = Err(e); break; }
            };
            let mut pos = self.written.fetch_add(n as u64, Relaxed);
            let start = done;
            while n > 0 {
                let left = blocks[done].1.frames.len() - offset;
                if n < left { offset += n; break; }
                n -= left;
                pos += left as u64;
                // Stored before the block is released, so that whoever sees
                // the data frame written also sees where it ended.
                if !blocks[done].1.control { self.data_ends[blocks[done].0].store(pos, Relaxed); }
                done += 1;
                offset = 0;
            }
            self.release(&blocks[start..done]);
        }
        blocks.drain(..done);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::PEERS;

    fn drained(q: &Queue) -> Vec<u8> {
        q.finish();
        let mut out = Vec::new();
        q.drain_to(&mut out).unwrap();
        out
    }

    #[test]
    fn limits_apply_to_data_but_not_to_control_frames() {
        let q = Queue::new(PEERS, 10, 6);
        assert!(q.push(1, b"abcdef", false));
        assert!(!q.push(1, b"g", false), "share limit");
        assert!(q.push(2, b"hijk", false));
        assert!(!q.push(3, b"l", false), "total limit");
        assert!(q.push(1, b"CLS", true));
        assert_eq!(q.controls(1), 1);
        assert_eq!(q.room(2), 0);
        assert_eq!(q.queued(1), 9);
    }

    #[test]
    fn associations_are_written_in_turn_and_in_order() {
        let q = Queue::new(PEERS, 1 << 20, 1 << 20);
        let big = vec![b'a'; BLOCK];
        assert!(q.push(1, &big, false));
        assert!(q.push(1, b"second", false));
        assert!(q.push(2, b"other", false));
        let out = drained(&q);
        assert_eq!(out.len(), BLOCK + 11);
        // One block of association 1, then association 2, then the rest of 1.
        assert_eq!(&out[BLOCK..BLOCK + 5], b"other");
        assert_eq!(&out[BLOCK + 5..], b"second");
        assert_eq!(q.total(), 0);
        assert_eq!(q.controls(1), 0);
    }

    #[test]
    fn a_closed_queue_discards_and_refuses() {
        let q = Queue::new(PEERS, 100, 100);
        assert!(q.push(4, b"lost", false));
        assert!(q.push(4, b"CLS", true));
        q.close();
        assert!(q.is_closed());
        assert_eq!((q.total(), q.queued(4), q.controls(4)), (0, 0, 0));
        assert!(!q.push(4, b"late", false));
        assert!(!q.push(4, b"CLS", true));
        let mut out = Vec::new();
        q.drain_to(&mut out).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn closing_while_a_control_frame_is_written_keeps_the_counts() {
        let q = Queue::new(PEERS, 100, 100);
        assert!(q.push(3, b"CLS", true));
        let mut taken = Vec::new();
        q.take(&mut taken);
        assert_eq!((q.controls(3), q.unsent_controls(3)), (1, 0));
        q.close();
        q.release(&taken);
        assert_eq!((q.controls(3), q.total()), (0, 0));
    }

    #[test]
    fn progress_and_written_controls_count_before_the_batch_ends() {
        // Takes 4 bytes per write, and notes what the queue reports meanwhile.
        struct Slow<'a> { q: &'a Queue, seen: Vec<(u64, usize)> }
        impl Write for Slow<'_> {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.seen.push((self.q.written(), self.q.controls(1)));
                Ok(data.len().min(4))
            }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }
        let q = Queue::new(PEERS, 1 << 20, 1 << 20);
        assert!(q.push(1, b"CLS", true));
        assert!(q.push(2, &[7u8; 64], false));
        q.finish();
        let mut slow = Slow { q: &q, seen: Vec::new() };
        q.drain_to(&mut slow).unwrap();
        // The first write took the 3-byte close whole: from the second write
        // on it counts as written, and every write counts as progress, long
        // before the data of association 2 is written.
        assert_eq!(slow.seen[0], (0, 1));
        assert_eq!(slow.seen[1], (3, 0));
        assert_eq!(slow.seen[2], (7, 0));
        assert_eq!(q.written(), 67);
        assert_eq!(q.total(), 0);
    }

    #[test]
    fn control_frames_go_before_the_data_of_other_associations() {
        let q = Queue::new(PEERS, 1 << 22, 1 << 22);
        for id in 0..20 { assert!(q.push(id, &vec![b'd'; BLOCK], false)); }
        assert!(q.push(30, b"CLS", true));
        let mut taken = Vec::new();
        q.take(&mut taken);
        assert_eq!(taken[0].0, 30);
        assert_eq!(q.controls(30), 1);
        assert_eq!(q.unsent_controls(30), 0);
    }

    #[test]
    fn control_frames_do_not_starve_data() {
        let q = Queue::new(PEERS, 1 << 22, 1 << 22);
        for id in 0..16 {
            assert!(q.push(id, b"CLS", true));
            assert!(q.push(id, b"CLS", true));
        }
        assert!(q.push(40, b"data", false));
        let mut seen_data = false;
        for _ in 0..4 {
            let mut taken = Vec::new();
            q.take(&mut taken);
            seen_data |= taken.iter().any(|(id, _)| *id == 40);
            q.release(&taken);
            for id in 0..16 { assert!(q.push(id, b"CLS", true)); }
        }
        assert!(seen_data, "data of association 40 waited behind control frames");
    }

    #[test]
    fn dropping_an_associations_data_keeps_its_control_frames() {
        let q = Queue::new(PEERS, 1 << 20, 1 << 20);
        assert!(q.push(4, b"reply one", false));
        assert!(q.push(4, b"CLS", true));
        assert!(q.push(4, b"reply two", false));
        assert!(q.push(5, b"other", false));
        q.drop_data(4);
        assert_eq!(q.queued(4), 3);
        assert_eq!(drained(&q), b"CLSother".to_vec());
    }

    #[test]
    fn the_stream_end_counts_what_is_queued_and_not_discarded() {
        let q = Queue::new(PEERS, 1 << 20, 1 << 20);
        assert!(q.push(1, b"abc", false));
        assert!(q.push(2, b"CLS", true));
        assert!(q.push(2, b"de", false));
        assert_eq!(q.stream_end(), 8);
        q.drop_data(2);
        assert_eq!(q.stream_end(), 6);
        // The close goes first, then the data of association 1.
        assert_eq!(drained(&q), b"CLSabc".to_vec());
        assert_eq!((q.stream_end(), q.written()), (6, 6));
        assert_eq!((q.data_end(1), q.data_end(2)), (6, 0));
        let q = Queue::new(PEERS, 1 << 20, 1 << 20);
        assert!(q.push(3, b"lost", false));
        q.close();
        assert_eq!(q.stream_end(), 0);
    }

    #[test]
    fn a_refused_control_frame_leaves_nothing_marked() {
        let q = Queue::new(PEERS, 100, 100);
        q.close();
        let mut marked = false;
        assert!(!q.push_control_after(5, b"CLS", || marked = true));
        assert!(!marked);
        let q = Queue::new(PEERS, 100, 100);
        assert!(q.push_control_after(5, b"CLS", || marked = true));
        assert!(marked && q.unsent_controls(5) == 1);
    }

    #[test]
    fn a_failed_write_closes_the_queue() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> { Err(ErrorKind::BrokenPipe.into()) }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }
        let q = Queue::new(PEERS, 100, 100);
        assert!(q.push(0, b"data", false));
        assert!(q.drain_to(&mut Broken).is_err());
        assert!(q.is_closed());
        assert_eq!(q.room(0), 0);
    }
}
