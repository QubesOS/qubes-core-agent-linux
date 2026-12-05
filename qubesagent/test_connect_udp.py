"""Tests for qubes.ConnectUDP and qvm-connect-udp (QubesOS/qubes-issues#11335).

Both programs run as subprocesses and exchange datagrams with real UDP
sockets on 127.0.0.1. On the qrexec stream each frame is a one-byte
association id (0 to 255), then a two-byte big-endian length (0 to 65507)
and that many bytes. 0xffff in place of the length closes the association
(source to target) or confirms the close (target to source). Every close is
confirmed exactly once, and nothing of the association it ends follows.
0xfffe in place of the length, then an eight-byte count, is a progress
report of the target: how many bytes of the stream it has handled.

For qvm-connect-udp only qrexec-client-vm is replaced: a shim placed first
in PATH accepts only the expected target qube and service name, then runs
qubes.ConnectUDP locally with the port as its argument, as qrexec would.

In a source tree the programs built in qubes-rpc/ are tested; they are
built by "make -C qubes-rpc". An installed copy of this module tests the
installed /etc/qubes-rpc/qubes.ConnectUDP and /usr/bin/qvm-connect-udp.
"""

import os
import select
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.isdir(os.path.join(ROOT, 'qubes-rpc')):
    SERVICE = os.path.join(ROOT, 'qubes-rpc', 'qubes.ConnectUDP')
    CLIENT = os.path.join(ROOT, 'qubes-rpc', 'qvm-connect-udp')
else:
    SERVICE = '/etc/qubes-rpc/qubes.ConnectUDP'
    CLIENT = '/usr/bin/qvm-connect-udp'
MISSING = [p for p in (SERVICE, CLIENT) if not os.path.exists(p)]
LOOPBACK = '127.0.0.1'
MAX_PAYLOAD = 65507
PEERS = 256
TIMEOUT = 10
TARGET = 'udp-target'
CLOSE = 0xffff
PROGRESS = 0xfffe

SHIM = '''#!/bin/sh
case "$1" in --buffer-size=*) shift;; esac
if [ "$#" -eq 4 ] && [ "$1" = --use-stdin-socket ] && [ "$2" = -- ] &&
        [ "$3" = {target} ] && [ "$4" = {service} ]; then
    echo "$$" >>{calls}
    exec {program} {port} >&0
fi
echo "unexpected call: $*" >>{calls}
exit 1
'''


def frame(sid, payload):
    return struct.pack('>BH', sid, len(payload)) + payload


def close_frame(sid):
    return struct.pack('>BH', sid, CLOSE)


def progress_frame(count):
    return struct.pack('>BHQ', 0, PROGRESS, count)


def pattern(size):
    return bytes(i % 251 for i in range(size))


def udp_socket(testcase):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    testcase.addCleanup(sock.close)
    sock.settimeout(TIMEOUT)
    sock.bind((LOOPBACK, 0))
    return sock


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


def pending(sock):
    return bool(select.select([sock], [], [], 0)[0])


def write_all(pipe, data):
    view = memoryview(data)
    deadline = time.monotonic() + TIMEOUT
    while view:
        if not select.select([], [pipe], [], max(0, deadline - time.monotonic()))[1]:
            raise AssertionError(f'{len(view)} bytes left unread')
        view = view[os.write(pipe.fileno(), view):]


def read_exact(pipe, size):
    data = bytearray()
    deadline = time.monotonic() + TIMEOUT
    while len(data) < size:
        if not select.select([pipe], [], [], max(0, deadline - time.monotonic()))[0]:
            raise AssertionError(f'only {len(data)} of {size} bytes arrived')
        chunk = os.read(pipe.fileno(), size - len(data))
        if not chunk:
            raise AssertionError(f'EOF after {len(data)} of {size} bytes')
        data += chunk
    return bytes(data)


def read_any(pipe):
    """The next frame: (id, payload), (id, None) for a close, or
    ('progress', count) for a progress report."""
    sid, size = struct.unpack('>BH', read_exact(pipe, 3))
    if size == CLOSE:
        return sid, None
    if size == PROGRESS:
        return 'progress', struct.unpack('>Q', read_exact(pipe, 8))[0]
    return sid, read_exact(pipe, size)


def read_frame(pipe):
    """The next frame that is not a progress report."""
    while (got := read_any(pipe))[0] == 'progress':
        pass
    return got


def frames_within(pipe, seconds):
    """The frames other than progress reports that arrive within "seconds",
    or before the end of the output."""
    got = []
    deadline = time.monotonic() + seconds
    while select.select([pipe], [], [], max(0, deadline - time.monotonic()))[0]:
        head = os.read(pipe.fileno(), 3)
        if not head:
            break
        head += read_exact(pipe, 3 - len(head)) if len(head) < 3 else b''
        sid, size = struct.unpack('>BH', head)
        if size == PROGRESS:
            read_exact(pipe, 8)
        else:
            got.append((sid, None if size == CLOSE else read_exact(pipe, size)))
    return got


def private_runtime(testcase):
    """An environment whose runtime directory is a fresh private one, so the
    services' table of recent ports is that test's own."""
    runtime = tempfile.mkdtemp(prefix='qubes-connect-udp-run-')
    testcase.addCleanup(shutil.rmtree, runtime)
    os.chmod(runtime, 0o700)
    return dict(os.environ, XDG_RUNTIME_DIR=runtime)


def receive_queues(ports):
    """Bytes waiting in the receive buffers of the 127.0.0.1 sockets on "ports"."""
    queues = {}
    with open('/proc/net/udp') as f:
        next(f)
        for line in f:
            fields = line.split()
            address, port = fields[1].split(':')
            if address == '0100007F' and int(port, 16) in ports:
                queues[int(port, 16)] = int(fields[4].split(':')[1], 16)
    return queues


def cpu_seconds(pid):
    with open(f'/proc/{pid}/stat') as f:
        fields = f.read().rsplit(')', 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')


def reap(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=TIMEOUT)
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe and not pipe.closed:
            pipe.close()


@unittest.skipIf(MISSING, f'{MISSING} not built')
class TestService(unittest.TestCase):
    """qubes.ConnectUDP PORT, as qrexec runs it in the target qube."""

    def setUp(self):
        self.backend = udp_socket(self)
        self.env = private_runtime(self)

    def start(self):
        proc = subprocess.Popen([SERVICE, str(self.backend.getsockname()[1])],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, bufsize=0, env=self.env)
        self.addCleanup(reap, proc)
        os.set_blocking(proc.stdin.fileno(), False)
        return proc

    def test_00_associations_have_their_own_source_port(self):
        proc = self.start()
        write_all(proc.stdin, frame(0, b'zero') + frame(5, b'five') + frame(0, b'zero again'))
        got = [self.backend.recvfrom(65536) for _ in range(3)]
        self.assertEqual([d for d, _ in got], [b'zero', b'five', b'zero again'])
        self.assertEqual(got[0][1], got[2][1])
        self.assertNotEqual(got[0][1], got[1][1])
        self.backend.sendto(b'to five', got[1][1])
        self.backend.sendto(b'to zero', got[0][1])
        replies = {read_frame(proc.stdout), read_frame(proc.stdout)}
        self.assertEqual(replies, {(5, b'to five'), (0, b'to zero')})
        # End of input closes both associations: each is confirmed once.
        proc.stdin.close()
        self.assertEqual({read_frame(proc.stdout), read_frame(proc.stdout)}, {(0, None), (5, None)})
        self.assertEqual(proc.wait(timeout=TIMEOUT), 0, proc.stderr.read())
        self.assertEqual(frames_within(proc.stdout, TIMEOUT), [])

    def test_10_empty_and_largest(self):
        proc = self.start()
        largest = pattern(MAX_PAYLOAD)
        write_all(proc.stdin, frame(3, b'') + frame(3, largest))
        data, peer = self.backend.recvfrom(65536)
        self.assertEqual(data, b'')
        self.assertEqual(self.backend.recv(65536), largest)
        for reply in (b'', largest[::-1]):
            self.backend.sendto(reply, peer)
            self.assertEqual(read_frame(proc.stdout), (3, reply))

    def test_11_split_and_joined_frames(self):
        proc = self.start()
        stream = frame(1, b'one') + frame(1, b'') + frame(2, b'three') + frame(1, b'four')
        for i in range(len(stream)):
            write_all(proc.stdin, stream[i:i + 1])
        for want in (b'one', b'', b'three', b'four'):
            self.assertEqual(self.backend.recv(65536), want)

    def test_12_every_id_is_an_association(self):
        proc = self.start()
        write_all(proc.stdin, frame(255, b'last') + frame(16, b'sixteen'))
        got = [self.backend.recvfrom(65536) for _ in range(2)]
        self.assertEqual([d for d, _ in got], [b'last', b'sixteen'])
        self.assertNotEqual(got[0][1], got[1][1])
        self.backend.sendto(b'to last', got[0][1])
        self.assertEqual(read_frame(proc.stdout), (255, b'to last'))

    def test_20_nothing_of_a_closed_association_follows_its_confirmation(self):
        proc = self.start()
        write_all(proc.stdin, frame(7, b'hello'))
        _, peer = self.backend.recvfrom(65536)
        self.backend.sendto(b'reply', peer)
        self.assertEqual(read_frame(proc.stdout), (7, b'reply'))
        # Replies on their way when the close comes may be forwarded before
        # the confirmation or dropped, never after it.
        for i in range(3):
            self.backend.sendto(b'late %d' % i, peer)
        write_all(proc.stdin, close_frame(7))
        while (got := read_frame(proc.stdout)) != (7, None):
            self.assertRegex(got[1], rb'^late \d$')
        # A new association with the same id has a new source port.
        write_all(proc.stdin, frame(7, b'again'))
        data, peer2 = self.backend.recvfrom(65536)
        self.assertEqual(data, b'again')
        self.assertNotEqual(peer, peer2)
        # The old source port is gone: nothing reaches the stream from it.
        self.backend.sendto(b'stale', peer)
        self.backend.sendto(b'fresh', peer2)
        self.assertEqual(read_frame(proc.stdout), (7, b'fresh'))

    def test_22_closed_source_ports_are_not_reused(self):
        # 1,200 open/close pairs on one id, more than a stock limit of 1,024
        # open files: every one is confirmed and every datagram comes from a
        # source port of its own, yet no descriptor stays open for a closed
        # association. A second service of the same user, sharing the
        # runtime directory, takes none of the ports the first one closed
        # within the minute. The backend reads after every 100, so that its
        # stock buffer never overflows.
        rounds, chunk = 1200, 100
        used = []
        for _ in range(2):
            proc = self.start()
            peers = set()
            for _ in range(rounds // chunk):
                write_all(proc.stdin, b''.join(frame(4, b'x') + close_frame(4) for _ in range(chunk)))
                for _ in range(chunk):
                    self.assertEqual(read_frame(proc.stdout), (4, None))
                peers.update(self.backend.recvfrom(65536)[1] for _ in range(chunk))
            self.assertEqual(len(peers), rounds)
            self.assertLess(len(os.listdir(f'/proc/{proc.pid}/fd')), 64)
            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=TIMEOUT), 0, proc.stderr.read())
            used.append(peers)
        self.assertFalse(used[0] & used[1])

    def test_23_every_close_is_confirmed_once(self):
        proc = self.start()
        write_all(proc.stdin, frame(2, b'open'))
        _, peer = self.backend.recvfrom(65536)
        self.backend.sendto(b'reply', peer)
        self.assertEqual(read_frame(proc.stdout), (2, b'reply'))
        write_all(proc.stdin, close_frame(2) + close_frame(2))
        # The source gets exactly one confirmation per close it sent.
        self.assertEqual([read_frame(proc.stdout) for _ in range(2)], [(2, None), (2, None)])
        self.assertEqual(frames_within(proc.stdout, 0.5), [], 'extra confirmation')

    def test_24_reopen_waits_for_the_old_confirmation(self):
        proc = self.start()
        write_all(proc.stdin, frame(5, b'first'))
        _, old = self.backend.recvfrom(65536)
        self.backend.sendto(b'old reply', old)
        self.assertEqual(read_frame(proc.stdout), (5, b'old reply'))
        # A source that does not wait for the confirmation before reusing id 5.
        write_all(proc.stdin, close_frame(5) + frame(5, b'second'))
        data, new = self.backend.recvfrom(65536)
        self.assertEqual(data, b'second')
        self.backend.sendto(b'new reply', new)
        # The confirmation for the old association comes before anything of
        # the new one, or the source would free the new association's id.
        self.assertEqual([read_frame(proc.stdout) for _ in range(2)], [(5, None), (5, b'new reply')])

    def test_25_close_of_a_reused_id_that_sent_nothing_is_confirmed(self):
        # The source may close an association whose only datagram it had to
        # drop. That close must be confirmed too, or the source ends the call
        # for every sender.
        proc = self.start()
        write_all(proc.stdin, frame(4, b'open'))
        self.assertEqual(self.backend.recv(65536), b'open')
        write_all(proc.stdin, close_frame(4))
        self.assertEqual(read_frame(proc.stdout), (4, None))
        write_all(proc.stdin, close_frame(4))
        self.assertEqual(read_frame(proc.stdout), (4, None))

    def test_26_end_of_input_confirms_open_associations(self):
        proc = self.start()
        write_all(proc.stdin, frame(1, b'question'))
        _, peer = self.backend.recvfrom(65536)
        for i in range(3):
            self.backend.sendto(b'answer %d' % i, peer)
        self.assertEqual([read_frame(proc.stdout) for _ in range(3)],
                         [(1, b'answer 0'), (1, b'answer 1'), (1, b'answer 2')])
        proc.stdin.close()
        self.assertEqual(read_frame(proc.stdout), (1, None))
        self.assertEqual(proc.wait(timeout=TIMEOUT), 0, proc.stderr.read())
        self.assertEqual(frames_within(proc.stdout, TIMEOUT), [])

    def test_27_service_exits_when_its_output_is_gone(self):
        # qrexec closes the output once the source is gone. Nothing can be
        # delivered any more, so the service ends, whatever is still open.
        proc = self.start()
        write_all(proc.stdin, frame(1, b'open'))
        self.assertEqual(self.backend.recv(65536), b'open')
        proc.stdout.close()
        write_all(proc.stdin, close_frame(9))
        self.assertEqual(proc.wait(timeout=TIMEOUT), 0, proc.stderr.read())

    def test_28_refused_destination_costs_no_cpu(self):
        # A datagram that reaches a closed port comes back as "port
        # unreachable". That error must not keep the reply side busy.
        proc = self.start()
        # The backend reads nothing. Once its stock buffer is full the
        # service waits for room, and after its 250 ms patience sends the
        # rest regardless; the waits below are that patience and a CPU
        # measurement window, not synchronisation.
        write_all(proc.stdin, frame(0, pattern(1400)) * 200)
        time.sleep(1)
        self.backend.close()
        write_all(proc.stdin, frame(0, b'gone') * 8)
        before = cpu_seconds(proc.pid)
        time.sleep(1)
        self.assertLess(cpu_seconds(proc.pid) - before, 0.25)

    def test_29_close_is_confirmed_while_the_reply_queue_is_full(self):
        # Replies of 210 associations fill the service's 40 MiB reply queue
        # while the source reads nothing. The close of another association,
        # one without replies, is confirmed at once: its id opens again at
        # once, and the confirmation is in the output when the source reads.
        proc = self.start()
        count, size, each = 210, 50000, 4
        write_all(proc.stdin, b''.join(frame(i, b'open') for i in range(count)) + frame(250, b'quiet'))
        peers = set()
        for _ in range(count + 1):
            data, peer = self.backend.recvfrom(65536)
            if data == b'open':
                peers.add(peer)
        self.assertEqual(len(peers), count)
        # Four replies fit in each association's stock socket buffer, so
        # none is lost, and together they exceed what the queue takes.
        reply = pattern(size)
        for peer in peers:
            for _ in range(each):
                self.backend.sendto(reply, peer)
        # The service stops reading once its queue is full; the replies it
        # leaves in the sockets then stay where they are.
        ports = {port for _, port in peers}
        deadline = time.monotonic() + TIMEOUT
        last = None
        while True:
            queues = receive_queues(ports)
            if queues == last and any(queues.values()):
                break
            self.assertLess(time.monotonic(), deadline, 'the service kept reading replies')
            last = queues
            time.sleep(0.05)
        write_all(proc.stdin, close_frame(250) + frame(250, b'again'))
        self.assertEqual(self.backend.recv(65536), b'again')
        while read_frame(proc.stdout) != (250, None):
            pass

    def test_31_invalid_input_ends_the_service_while_its_output_waits(self):
        # A broken source sends an invalid frame while it reads nothing: the
        # service ends at once instead of waiting to write what it queued.
        proc = self.start()
        write_all(proc.stdin, frame(0, b'open'))
        _, peer = self.backend.recvfrom(65536)
        for _ in range(4):
            self.backend.sendto(pattern(60000), peer)
        # The service has taken the replies; they wait for the source.
        deadline = time.monotonic() + TIMEOUT
        while receive_queues({peer[1]}).get(peer[1]) != 0:
            self.assertLess(time.monotonic(), deadline, 'the service read no replies')
            time.sleep(0.01)
        write_all(proc.stdin, struct.pack('>BH', 0, MAX_PAYLOAD + 1))
        self.assertNotEqual(proc.wait(timeout=TIMEOUT), 0)

    def test_32_incomplete_input_at_its_end_ends_the_service_while_its_output_waits(self):
        # The source reads nothing, so confirmations wait behind replies in
        # the output. An incomplete frame at the end of the input ends the
        # service at once, instead of closing the open association first.
        proc = self.start()
        write_all(proc.stdin, frame(0, b'open'))
        _, peer = self.backend.recvfrom(65536)
        for _ in range(4):
            self.backend.sendto(pattern(60000), peer)
        # All four replies are queued for the source; the first is written.
        deadline = time.monotonic() + TIMEOUT
        while receive_queues({peer[1]}).get(peer[1]) != 0:
            self.assertLess(time.monotonic(), deadline, 'the service read no replies')
            time.sleep(0.01)
        self.assertTrue(select.select([proc.stdout], [], [], TIMEOUT)[0])
        # 64 closes, each followed by data that opens id 0 again: their
        # confirmations wait in the output, as many as the service allows.
        write_all(proc.stdin, (close_frame(0) + frame(0, b'x')) * 64 + b'\x00\x00\x05abc')
        proc.stdin.close()
        self.assertNotEqual(proc.wait(timeout=TIMEOUT), 0)

    def test_33_ports_of_a_service_that_ended_are_not_reused(self):
        # A service that ends on invalid input records the source ports of
        # the associations it still had open; the next one passes over them.
        proc = self.start()
        count = 200
        write_all(proc.stdin, b''.join(frame(i, b'open') for i in range(count)))
        first = {self.backend.recvfrom(65536)[1] for _ in range(count)}
        self.assertEqual(len(first), count)
        write_all(proc.stdin, struct.pack('>BH', 0, MAX_PAYLOAD + 1))
        self.assertNotEqual(proc.wait(timeout=TIMEOUT), 0)
        proc = self.start()
        later = set()
        for _ in range(12):
            write_all(proc.stdin, b''.join(frame(4, b'x') + close_frame(4) for _ in range(100)))
            for _ in range(100):
                self.assertEqual(read_frame(proc.stdout), (4, None))
            later.update(self.backend.recvfrom(65536)[1] for _ in range(100))
        self.assertFalse(first & later)

    def test_34_service_reports_how_much_of_the_stream_it_has_handled(self):
        # The service reports 0 as it starts, before anything else, then how
        # much of the stream it has handled; the reports only grow, and reach
        # the end of what the source sent.
        proc = self.start()
        stream = frame(1, b'x') + close_frame(1) + frame(2, b'yy')
        self.assertEqual(read_any(proc.stdout), ('progress', 0))
        write_all(proc.stdin, stream)
        last, confirmed = 0, False
        while (got := read_any(proc.stdout)) != ('progress', len(stream)):
            if got == (1, None):
                confirmed = True
            else:
                self.assertEqual(got[0], 'progress', got)
                self.assertTrue(last <= got[1] <= len(stream), got)
                last = got[1]
        self.assertTrue(confirmed or read_frame(proc.stdout) == (1, None))
        self.assertEqual(sorted(self.backend.recv(65536) for _ in range(2)), [b'x', b'yy'])

    def test_35_close_drops_replies_not_yet_written(self):
        # The source drops the replies of a closing association, so its
        # confirmation does not wait behind them: replies still queued when
        # the close comes are dropped. The source reads nothing meanwhile,
        # so most of the 160 replies are still queued then.
        proc = self.start()
        write_all(proc.stdin, frame(3, b'open'))
        _, peer = self.backend.recvfrom(65536)
        reply = pattern(50000)
        for _ in range(40):
            for _ in range(4):
                self.backend.sendto(reply, peer)
            deadline = time.monotonic() + TIMEOUT
            while receive_queues({peer[1]}).get(peer[1]) != 0:
                self.assertLess(time.monotonic(), deadline, 'the service read no replies')
                time.sleep(0.005)
        write_all(proc.stdin, close_frame(3))
        before = 0
        while (got := read_frame(proc.stdout)) != (3, None):
            self.assertEqual(got, (3, reply))
            before += 1
        self.assertLess(before, 100, f'{before} of 160 replies came before the confirmation')

    def test_36_end_of_input_keeps_queued_replies(self):
        # A source that has sent everything but still reads: its replies
        # queued when its input ends all arrive before the confirmations.
        proc = self.start()
        write_all(proc.stdin, frame(6, b'question'))
        _, peer = self.backend.recvfrom(65536)
        reply = pattern(50000)
        for _ in range(40):
            for _ in range(4):
                self.backend.sendto(reply, peer)
            deadline = time.monotonic() + TIMEOUT
            while receive_queues({peer[1]}).get(peer[1]) != 0:
                self.assertLess(time.monotonic(), deadline, 'the service read no replies')
                time.sleep(0.005)
        proc.stdin.close()
        got = 0
        while (frame_ := read_frame(proc.stdout)) != (6, None):
            self.assertEqual(frame_, (6, reply))
            got += 1
        self.assertEqual(got, 160)
        self.assertEqual(proc.wait(timeout=TIMEOUT), 0, proc.stderr.read())

    def test_37_service_repeats_its_count_while_a_frame_comes_in_slowly(self):
        # Two parts of a frame arrive 0.3 seconds apart, then nothing more.
        # Within about a second of the second part the service repeats its
        # count, however soon after its last report the input came: the
        # source hears that the service is there and taking the frame in.
        proc = self.start()
        self.assertEqual(read_any(proc.stdout), ('progress', 0))
        data = frame(1, pattern(1000))
        write_all(proc.stdin, data[:300])
        time.sleep(0.3)
        while pending(proc.stdout):
            self.assertEqual(read_any(proc.stdout), ('progress', 0))
        write_all(proc.stdin, data[300:600])
        self.assertTrue(select.select([proc.stdout], [], [], 2)[0], 'no report within 2 seconds')
        self.assertEqual(read_any(proc.stdout), ('progress', 0))
        write_all(proc.stdin, data[600:])
        self.assertEqual(self.backend.recv(65536), pattern(1000))

    def test_38_service_reports_at_most_ten_times_a_second(self):
        # The source sends 300 datagrams one at a time, each once the last
        # has reached its destination, so the service runs out of input
        # again and again. Its reports, each a write back through qrexec,
        # still come at most every 100 ms, and the last one counts the whole
        # stream once the input stops.
        proc = self.start()
        self.assertEqual(read_any(proc.stdout), ('progress', 0))
        one = frame(1, b'x' * 100)
        begun = time.monotonic()
        for _ in range(300):
            write_all(proc.stdin, one)
            self.assertEqual(self.backend.recv(65536), b'x' * 100)
        sent = 300 * len(one)
        reports = []
        while not reports or reports[-1] != sent:
            self.assertTrue(select.select([proc.stdout], [], [], TIMEOUT)[0],
                            f'the count of {sent} bytes did not arrive; got {reports[-1:]}')
            got = read_any(proc.stdout)
            self.assertEqual(got[0], 'progress', got)
            reports.append(got[1])
        elapsed = time.monotonic() - begun
        self.assertLessEqual(len(reports), elapsed / 0.1 + 2, f'{len(reports)} reports in {elapsed:.2f} s')

    def test_21_close_of_unknown_association_is_confirmed(self):
        proc = self.start()
        write_all(proc.stdin, close_frame(9))
        self.assertEqual(read_frame(proc.stdout), (9, None))

    def test_30_invalid_frames(self):
        # A progress report is for the target to send, not the source.
        for bad in (struct.pack('>BH', 0, MAX_PAYLOAD + 1), struct.pack('>BH', 255, PROGRESS - 1),
                    progress_frame(0), b'\x00', b'\x00\x00', b'\x00\x00\x05abc'):
            with self.subTest(bad=bad):
                proc = self.start()
                write_all(proc.stdin, frame(0, b'before') + bad)
                proc.stdin.close()
                self.assertNotEqual(proc.wait(timeout=TIMEOUT), 0)
                self.assertEqual(self.backend.recv(65536), b'before')
                self.assertFalse(pending(self.backend))

    def test_40_invalid_port(self):
        port = str(self.backend.getsockname()[1])
        for args in ([], [port, port], [''], ['0'], ['053'], ['+53'], ['-53'], ['65536'], ['53.0'], ['udp']):
            with self.subTest(args=args):
                result = subprocess.run([SERVICE, *args], stdin=subprocess.DEVNULL,
                                        capture_output=True, timeout=TIMEOUT)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, b'')


@unittest.skipIf(MISSING, f'{MISSING} not built')
class TestClient(unittest.TestCase):
    """qvm-connect-udp LOCALPORT:QUBE:PORT with a qrexec-client-vm shim."""

    def setUp(self):
        self.backend = udp_socket(self)
        self.remote = self.backend.getsockname()[1]
        self.tmpdir = tempfile.mkdtemp(prefix='qvm-connect-udp-')
        self.addCleanup(shutil.rmtree, self.tmpdir)
        self.calls = os.path.join(self.tmpdir, 'calls')
        open(self.calls, 'w').close()
        self.shim(SERVICE)
        self.env = private_runtime(self)
        self.env['PATH'] = self.tmpdir + os.pathsep + os.environ.get('PATH', os.defpath)

    def shim(self, program):
        """qrexec-client-vm that runs "program" as the target service."""
        shim = os.path.join(self.tmpdir, 'qrexec-client-vm')
        with open(shim, 'w') as f:
            f.write(SHIM.format(target=shlex.quote(TARGET),
                                service=shlex.quote(f'qubes.ConnectUDP+{self.remote}'),
                                calls=shlex.quote(self.calls), program=shlex.quote(program),
                                port=self.remote))
        os.chmod(shim, 0o755)

    def call_count(self):
        with open(self.calls) as f:
            return len(f.read().split())

    def start(self):
        self.listener = (LOOPBACK, free_port())
        proc = subprocess.Popen([CLIENT, f'{self.listener[1]}:{TARGET}:{self.remote}'],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, bufsize=0, env=self.env,
                                start_new_session=True)
        self.addCleanup(self.stop, proc)
        line = b''
        deadline = time.monotonic() + TIMEOUT
        while b'\n' not in line:
            if not select.select([proc.stderr], [], [], max(0, deadline - time.monotonic()))[0]:
                self.fail(f'no readiness report: {line!r}')
            chunk = os.read(proc.stderr.fileno(), 4096)
            if not chunk:
                self.fail(f'exited with {proc.wait(TIMEOUT)}: {line!r}')
            line += chunk
        return proc

    @staticmethod
    def stop(proc):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=TIMEOUT)
        proc.stderr.close()

    def fill(self):
        """Senders until one is refused: every association of the call."""
        socks, peers = [], []
        self.backend.settimeout(0.5)
        try:
            while len(socks) <= 4096:
                sock = udp_socket(self)
                sock.sendto(b'hi', self.listener)
                try:
                    data, peer = self.backend.recvfrom(65536)
                except socket.timeout:
                    return socks, peers, sock
                self.assertEqual(data, b'hi')
                socks.append(sock)
                peers.append(peer)
        finally:
            self.backend.settimeout(TIMEOUT)
        self.fail('no limit on senders')

    def accepted(self, sock, payload):
        """Sends until the backend gets "payload": a refused sender's
        datagrams are dropped. Returns the source port the backend saw. A
        refused sender's "hi" may still arrive once it got an association."""
        self.backend.settimeout(0.2)
        deadline = time.monotonic() + TIMEOUT
        try:
            while time.monotonic() < deadline:
                sock.sendto(payload, self.listener)
                try:
                    data, peer = self.backend.recvfrom(65536)
                    while data == b'hi':
                        data, peer = self.backend.recvfrom(65536)
                except socket.timeout:
                    continue
                self.assertEqual(data, payload)
                return peer
        finally:
            self.backend.settimeout(TIMEOUT)
        self.fail('sender never accepted')

    def calls_made(self):
        with open(self.calls) as f:
            lines = f.read().splitlines()
        for line in lines:
            self.assertTrue(line.isdigit(), line)
        return len(lines)

    def test_00_each_sender_gets_its_own_replies(self):
        self.start()
        first, second = udp_socket(self), udp_socket(self)
        first.connect(self.listener)
        first.send(b'from first')
        data, first_peer = self.backend.recvfrom(65536)
        self.assertEqual(data, b'from first')
        second.sendto(b'from second', self.listener)
        data, second_peer = self.backend.recvfrom(65536)
        self.assertEqual(data, b'from second')
        # One qrexec call carries both senders; each has its own source port.
        self.assertEqual(self.calls_made(), 1)
        self.assertNotEqual(first_peer, second_peer)
        self.backend.sendto(b'second 1', second_peer)
        self.backend.sendto(b'second 2', second_peer)
        self.backend.sendto(b'first 1', first_peer)
        self.assertEqual(first.recvfrom(65536), (b'first 1', self.listener))
        self.assertEqual(second.recvfrom(65536), (b'second 1', self.listener))
        self.assertEqual(second.recvfrom(65536), (b'second 2', self.listener))
        self.backend.sendto(b'unsolicited', first_peer)
        self.assertEqual(first.recvfrom(65536), (b'unsolicited', self.listener))

    def test_10_empty_and_largest(self):
        self.start()
        sock = udp_socket(self)
        largest = pattern(MAX_PAYLOAD)
        for request, reply in ((b'', b''), (largest, largest[::-1])):
            sock.sendto(request, self.listener)
            data, peer = self.backend.recvfrom(65536)
            self.assertEqual(data, request)
            self.backend.sendto(reply, peer)
            self.assertEqual(sock.recvfrom(65536), (reply, self.listener))

    def test_20_every_association_then_one_more_refused(self):
        self.start()
        socks, peers, _ = self.fill()
        self.assertEqual(len(socks), PEERS)
        self.assertEqual(len(set(peers)), PEERS)
        self.assertEqual(self.calls_made(), 1)

    def test_21_reclaimed_association_keeps_its_new_sender(self):
        self.start()
        socks, peers, late = self.fill()
        # One sender goes away; a late reply to it finds its socket gone.
        socks[0].close()
        self.backend.sendto(b'late', peers[0])
        new_peer = self.accepted(late, b'new')
        # The association it frees is the new sender's from then on: the
        # backend keeps seeing one source port, and every reply arrives.
        late.settimeout(2)
        self.backend.settimeout(2)
        deadline = time.monotonic() + 1
        seq = 0
        while time.monotonic() < deadline:
            payload = b'%d' % seq
            late.sendto(payload, self.listener)
            self.assertEqual(self.backend.recvfrom(65536), (payload, new_peer))
            self.backend.sendto(payload, new_peer)
            self.assertEqual(late.recvfrom(65536), (payload, self.listener))
            seq += 1

    def test_22_closed_senders_free_their_associations(self):
        # Senders such as DNS clients use a new socket for every query.
        # Once a socket is closed its association is freed, without waiting
        # for the idle timeout or for a reply.
        self.start()
        socks, _, waiting = self.fill()
        for sock in socks:
            sock.close()
        self.accepted(waiting, b'after')
        for _ in range(len(socks) - 1):
            self.accepted(udp_socket(self), b'fresh')

    def test_23_one_shot_senders_wait_for_freed_associations(self):
        # More one-shot senders than associations, each sending a single
        # datagram and closing at once, as a DNS client does per query, while
        # every association still belongs to a closed socket: each datagram
        # waits for a freed association instead of being dropped.
        self.start()
        socks, _, _ = self.fill()
        for sock in socks:
            sock.close()
        want = {b'one-shot %d' % i for i in range(PEERS + 44)}
        for payload in sorted(want):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(payload, self.listener)
        got = set()
        while got != want:
            data = self.backend.recv(65536)
            if data != b'hi':
                self.assertIn(data, want)
                got.add(data)

    def test_24_slow_target_keeps_the_call(self):
        # A target that takes its input slowly but steadily, 16 KiB a second,
        # reports its progress and confirms nothing. The call goes on: the
        # close stays behind a megabyte the target has not handled yet.
        target = os.path.join(self.tmpdir, 'slow-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct, time
                done = 0
                while True:
                    os.write(1, struct.pack('>BHQ', 0, 0xfffe, done))
                    data = os.read(0, 8192)
                    if not data:
                        break
                    done += len(data)
                    time.sleep(0.5)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = udp_socket(self)
        for _ in range(16):
            sender.sendto(pattern(MAX_PAYLOAD), self.listener)
        # The listener finds the closed sender within about two seconds and
        # queues its close behind the megabyte the target has not read yet.
        sender.close()
        probe = udp_socket(self)
        deadline = time.monotonic() + 14
        while time.monotonic() < deadline:
            probe.sendto(b'probe', self.listener)
            time.sleep(0.5)
        self.assertEqual(self.call_count(), 1)

    def test_24a_slow_target_reads_a_close_late_but_keeps_the_call(self):
        # A sender sends 192 KiB and closes. All of it, close included, fits
        # in the stream socket at once, and a target taking 16 KiB a second
        # reads and confirms the close only after 12 seconds. The call goes
        # on.
        target = os.path.join(self.tmpdir, 'slow-confirming-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct, time
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                buf, done = b'', 0
                while True:
                    data = os.read(0, 8192)
                    if not data:
                        break
                    buf += data
                    while len(buf) >= 3:
                        sid, size = struct.unpack('>BH', buf[:3])
                        if size == 0xffff:
                            os.write(1, buf[:3])
                            buf, done = buf[3:], done + 3
                        elif len(buf) >= 3 + size:
                            buf, done = buf[3 + size:], done + 3 + size
                        else:
                            break
                    os.write(1, struct.pack('>BHQ', 0, 0xfffe, done))
                    time.sleep(0.5)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = udp_socket(self)
        for _ in range(3):
            sender.sendto(pattern(MAX_PAYLOAD), self.listener)
        sender.close()
        probe = udp_socket(self)
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline:
            probe.sendto(b'probe', self.listener)
            time.sleep(0.5)
        self.assertEqual(self.call_count(), 1)

    def test_24b_target_that_takes_nothing_loses_the_call(self):
        # A target that announces itself, then reads nothing, while what the
        # listener sent fits in the stream socket. Ten seconds later the
        # listener ends the call, not earlier, and the next datagram starts
        # a new one.
        target = os.path.join(self.tmpdir, 'stuck-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct, time
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                time.sleep(60)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        proc = self.start()
        sender = udp_socket(self)
        sender.sendto(b'hi', self.listener)
        sent = time.monotonic()
        log = b''
        while b'ending the call' not in log:
            left = sent + 14 - time.monotonic()
            self.assertTrue(left > 0 and select.select([proc.stderr], [], [], left)[0], 'the call went on')
            log += os.read(proc.stderr.fileno(), 4096)
        self.assertGreaterEqual(time.monotonic() - sent, 10, 'the call ended early')
        deadline = time.monotonic() + TIMEOUT
        while self.call_count() < 2:
            self.assertLess(time.monotonic(), deadline, 'no new call')
            sender.sendto(b'again', self.listener)
            time.sleep(0.2)

    def test_24c_target_that_buffers_its_input_confirms_late_but_keeps_the_call(self):
        # As qrexec and the service buffer the stream, this target takes all
        # of it at once and works through it at 16 KiB a second: it reaches
        # and confirms the close about 12 seconds after the stream socket
        # was empty. The call goes on.
        target = os.path.join(self.tmpdir, 'buffering-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct, threading, time
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                chunks = []
                def read():
                    while True:
                        data = os.read(0, 65536)
                        if not data:
                            break
                        chunks.append(data)
                threading.Thread(target=read, daemon=True).start()
                buf, done, allowance = b'', 0, 0
                while True:
                    while chunks:
                        buf += chunks.pop(0)
                    allowance += 8192
                    while len(buf) >= 3:
                        sid, size = struct.unpack('>BH', buf[:3])
                        if size == 0xffff:
                            os.write(1, buf[:3])
                            buf, done = buf[3:], done + 3
                        elif len(buf) >= 3 + size and allowance >= 3 + size:
                            allowance -= 3 + size
                            buf, done = buf[3 + size:], done + 3 + size
                        else:
                            break
                    os.write(1, struct.pack('>BHQ', 0, 0xfffe, done))
                    time.sleep(0.5)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = udp_socket(self)
        for _ in range(3):
            sender.sendto(pattern(MAX_PAYLOAD), self.listener)
        sender.close()
        probe = udp_socket(self)
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline:
            probe.sendto(b'probe', self.listener)
            time.sleep(0.5)
        self.assertEqual(self.call_count(), 1)

    def test_24d_call_that_takes_long_to_start_is_kept(self):
        # qrexec may hold a call for a long time before the target service
        # runs: an "ask" policy waits for the user, a disposable has to
        # start. Datagrams wait meanwhile; the call is not ended for that.
        target = os.path.join(self.tmpdir, 'late-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent(f'''\
                import os, sys, time
                time.sleep(14)
                os.execv({SERVICE!r}, [{SERVICE!r}] + sys.argv[1:])
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = udp_socket(self)
        sender.sendto(b'early', self.listener)
        self.backend.settimeout(25)
        data, peer = self.backend.recvfrom(65536)
        self.assertEqual(data, b'early')
        self.backend.sendto(b'reply', peer)
        self.assertEqual(sender.recv(65536), b'reply')
        self.assertEqual(self.call_count(), 1)

    def test_24e_slowly_working_target_keeps_the_call_past_a_minute(self):
        # The service takes 2 MiB at once, as qrexec and its own buffers do,
        # then works through it at 32 KiB a second, reporting its progress,
        # and confirms the close at its end after about 64 seconds. The call
        # goes on.
        target = os.path.join(self.tmpdir, 'slowly-working-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct, threading, time
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                chunks = []
                def read():
                    while True:
                        data = os.read(0, 65536)
                        if not data:
                            break
                        chunks.append(data)
                threading.Thread(target=read, daemon=True).start()
                buf, done, allowance = b'', 0, 0
                while True:
                    while chunks:
                        buf += chunks.pop(0)
                    allowance += 16384
                    while len(buf) >= 3:
                        sid, size = struct.unpack('>BH', buf[:3])
                        if size == 0xffff:
                            os.write(1, buf[:3])
                            buf, done = buf[3:], done + 3
                        elif len(buf) >= 3 + size and allowance >= 3 + size:
                            allowance -= 3 + size
                            buf, done = buf[3 + size:], done + 3 + size
                        else:
                            break
                    os.write(1, struct.pack('>BHQ', 0, 0xfffe, done))
                    time.sleep(0.5)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = udp_socket(self)
        for _ in range(32):
            sender.sendto(pattern(MAX_PAYLOAD), self.listener)
        sender.close()
        probe = udp_socket(self)
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline:
            probe.sendto(b'probe', self.listener)
            time.sleep(0.5)
        self.assertEqual(self.call_count(), 1)

    def test_24f_target_that_reports_no_progress_loses_the_call(self):
        # A target that announces itself, then takes everything and reports
        # nothing more while datagrams wait. Ten seconds later the call ends,
        # not earlier, and the next datagram starts a new one.
        target = os.path.join(self.tmpdir, 'silent-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                while os.read(0, 65536):
                    pass
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        proc = self.start()
        sender = udp_socket(self)
        sender.sendto(b'hi', self.listener)
        sent = time.monotonic()
        log = b''
        while b'ending the call' not in log:
            left = sent + 14 - time.monotonic()
            self.assertTrue(left > 0 and select.select([proc.stderr], [], [], left)[0], 'the call went on')
            log += os.read(proc.stderr.fileno(), 4096)
        self.assertGreaterEqual(time.monotonic() - sent, 10, 'the call ended early')
        deadline = time.monotonic() + TIMEOUT
        while self.call_count() < 2:
            self.assertLess(time.monotonic(), deadline, 'no new call')
            sender.sendto(b'again', self.listener)
            time.sleep(0.2)

    def test_24g_paused_listener_keeps_a_working_call(self):
        # A qube can be paused, and the listener in it. The target works
        # through the data at 32 KiB a second, then reports nothing while
        # the listener is stopped for 12 seconds and for 3 seconds after.
        # The call goes on: time while the listener does not run counts as
        # at most a second.
        hold = os.path.join(self.tmpdir, 'hold')
        target = os.path.join(self.tmpdir, 'pausing-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent(f'''\
                import os, struct, threading, time
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                chunks = []
                def read():
                    while True:
                        data = os.read(0, 65536)
                        if not data:
                            break
                        chunks.append(data)
                threading.Thread(target=read, daemon=True).start()
                buf, done, allowance = b'', 0, 0
                while True:
                    while os.path.exists({hold!r}):
                        time.sleep(0.1)
                    while chunks:
                        buf += chunks.pop(0)
                    allowance += 16384
                    while len(buf) >= 3:
                        sid, size = struct.unpack('>BH', buf[:3])
                        if size == 0xffff:
                            os.write(1, buf[:3])
                            buf, done = buf[3:], done + 3
                        elif len(buf) >= 3 + size and allowance >= 3 + size:
                            allowance -= 3 + size
                            buf, done = buf[3 + size:], done + 3 + size
                        else:
                            break
                    os.write(1, struct.pack('>BHQ', 0, 0xfffe, done))
                    time.sleep(0.5)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        proc = self.start()
        sender = udp_socket(self)
        for _ in range(32):
            sender.sendto(pattern(MAX_PAYLOAD), self.listener)
        deadline = time.monotonic() + TIMEOUT
        while self.call_count() < 1:
            self.assertLess(time.monotonic(), deadline, 'no call')
            time.sleep(0.1)
        time.sleep(1)
        open(hold, 'w').close()
        os.kill(proc.pid, signal.SIGSTOP)
        time.sleep(12)
        os.kill(proc.pid, signal.SIGCONT)
        time.sleep(3)
        os.remove(hold)
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            sender.sendto(b'probe', self.listener)
            time.sleep(0.5)
        self.assertEqual(self.call_count(), 1)

    def test_24h_sender_keeps_its_place_while_the_call_is_set_up(self):
        # A call that takes more than a minute to set up, as an "ask" prompt
        # left open does. The sender that waited keeps its place and gets
        # its reply: its minute without traffic counts from the start of
        # the call.
        target = os.path.join(self.tmpdir, 'very-late-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent(f'''\
                import os, sys, time
                time.sleep(62)
                os.execv({SERVICE!r}, [{SERVICE!r}] + sys.argv[1:])
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = udp_socket(self)
        sender.sendto(b'early', self.listener)
        self.backend.settimeout(75)
        data, peer = self.backend.recvfrom(65536)
        self.assertEqual(data, b'early')
        self.backend.sendto(b'reply', peer)
        self.assertEqual(sender.recv(65536), b'reply')
        self.assertEqual(self.call_count(), 1)

    def test_24i_target_reporting_more_than_it_was_sent_loses_the_call(self):
        # A target that reads nothing and reports having handled more of
        # the stream than the listener sent: its call ends at once, and the
        # next datagram starts a new one.
        target = os.path.join(self.tmpdir, 'boasting-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct, time
                count = 0
                while True:
                    os.write(1, struct.pack('>BHQ', 0, 0xfffe, count))
                    count += 1 << 30
                    time.sleep(0.5)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = udp_socket(self)
        deadline = time.monotonic() + 5
        while self.call_count() < 2:
            self.assertLess(time.monotonic(), deadline, 'the call went on')
            sender.sendto(b'hi', self.listener)
            time.sleep(0.2)

    def test_24j_target_sending_a_reply_slowly_keeps_the_call(self):
        # A target whose way back is slow: it sends a 60,000-byte reply at
        # 4 KiB a second and reports nothing meanwhile, while more datagrams
        # wait. What arrives of the reply shows the target is alive: the
        # call goes on.
        target = os.path.join(self.tmpdir, 'trickling-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct, time
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                sid, size = struct.unpack('>BH', os.read(0, 3))
                body = b''
                while len(body) < size:
                    body += os.read(0, size - len(body))
                reply = struct.pack('>BH', sid, 60000) + bytes(60000)
                for i in range(0, len(reply), 1024):
                    os.write(1, reply[i:i + 1024])
                    time.sleep(0.25)
                done = 3 + size
                while True:
                    data = os.read(0, 65536)
                    if not data:
                        break
                    done += len(data)
                    os.write(1, struct.pack('>BHQ', 0, 0xfffe, done))
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = udp_socket(self)
        sender.sendto(b'first', self.listener)
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline:
            sender.sendto(b'more', self.listener)
            time.sleep(0.5)
        self.assertEqual(self.call_count(), 1)
        self.assertEqual(sender.recv(65536), bytes(60000))

    def test_24k_late_listener_still_ends_a_stalled_call(self):
        # A listener that runs late every time, as in a starved qube:
        # stopped for 1.2 seconds, then running for 0.05. A target that
        # reads nothing still loses its call: the deadlines are checked at
        # least every other pass.
        target = os.path.join(self.tmpdir, 'stuck-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct, time
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                time.sleep(120)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        proc = self.start()
        sender = udp_socket(self)
        sender.sendto(b'hi', self.listener)
        deadline = time.monotonic() + TIMEOUT
        while self.call_count() < 1:
            self.assertLess(time.monotonic(), deadline, 'no call')
            time.sleep(0.1)
        log = b''
        deadline = time.monotonic() + 45
        try:
            while b'ending the call' not in log:
                self.assertLess(time.monotonic(), deadline, 'the call went on')
                os.kill(proc.pid, signal.SIGSTOP)
                time.sleep(1.2)
                os.kill(proc.pid, signal.SIGCONT)
                time.sleep(0.05)
                while select.select([proc.stderr], [], [], 0)[0]:
                    chunk = os.read(proc.stderr.fileno(), 4096)
                    if not chunk:
                        break
                    log += chunk
        finally:
            os.kill(proc.pid, signal.SIGCONT)

    def test_24l_target_receiving_a_large_request_slowly_keeps_the_call(self):
        # The way to the target is slow: a 65,507-byte datagram reaches the
        # service at 4 KiB a second and the destination never answers. The
        # service reports that it is taking the frame in, and the call goes
        # on until the datagram is delivered.
        sink = os.path.join(self.tmpdir, 'slow-pipe')
        with open(sink, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent(f'''\
                import os, subprocess, sys, threading, time
                service = subprocess.Popen([{SERVICE!r}] + sys.argv[1:], stdin=subprocess.PIPE, stdout=1)
                while True:
                    data = os.read(0, 1024)
                    if not data:
                        break
                    service.stdin.write(data)
                    service.stdin.flush()
                    time.sleep(0.25)
                service.stdin.close()
                service.wait()
                '''))
        os.chmod(sink, 0o755)
        self.shim(sink)
        self.start()
        sender = udp_socket(self)
        sender.sendto(b'first', self.listener)
        self.assertEqual(self.backend.recv(65536), b'first')
        sender.sendto(pattern(MAX_PAYLOAD), self.listener)
        self.backend.settimeout(30)
        self.assertEqual(self.backend.recv(65536), pattern(MAX_PAYLOAD))
        self.assertEqual(self.call_count(), 1)

    def test_24m_request_on_its_way_for_over_a_minute_keeps_its_sender(self):
        # The way to the target is very slow: a 65,507-byte datagram takes
        # about 64 seconds to reach the service, which reports that it is
        # taking it in. Its sender sends nothing more meanwhile, yet keeps
        # its association past the minute: the reply reaches it.
        sink = os.path.join(self.tmpdir, 'very-slow-pipe')
        with open(sink, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent(f'''\
                import os, subprocess, sys, time
                service = subprocess.Popen([{SERVICE!r}] + sys.argv[1:], stdin=subprocess.PIPE, stdout=1)
                while True:
                    data = os.read(0, 1024)
                    if not data:
                        break
                    service.stdin.write(data)
                    service.stdin.flush()
                    time.sleep(1)
                service.stdin.close()
                service.wait()
                '''))
        os.chmod(sink, 0o755)
        self.shim(sink)
        self.start()
        sender = udp_socket(self)
        sender.sendto(b'first', self.listener)
        self.assertEqual(self.backend.recv(65536), b'first')
        sender.sendto(pattern(MAX_PAYLOAD), self.listener)
        self.backend.settimeout(90)
        data, peer = self.backend.recvfrom(65536)
        self.assertEqual(data, pattern(MAX_PAYLOAD))
        self.backend.sendto(b'reply', peer)
        self.assertEqual(sender.recv(65536), b'reply')
        self.assertEqual(self.call_count(), 1)

    def test_24n_reply_to_a_closed_sender_does_not_reach_a_new_socket_on_its_port(self):
        # A sender closes its socket while its reply comes in slowly, 1,000
        # bytes every 0.2 seconds. The listener finds the socket closed
        # within about two seconds, however the reply keeps coming; a new
        # socket bound to the same port after that gets nothing of it.
        replied = os.path.join(self.tmpdir, 'replied')
        target = os.path.join(self.tmpdir, 'slowly-replying-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent(f'''\
                import os, struct, time
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                sid, size = struct.unpack('>BH', os.read(0, 3))
                while size:
                    size -= len(os.read(0, size))
                reply = struct.pack('>BH', sid, 30000) + bytes(30000)
                for i in range(0, len(reply), 1000):
                    os.write(1, reply[i:i + 1000])
                    time.sleep(0.2)
                open({replied!r}, 'w').close()
                time.sleep(60)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.bind((LOOPBACK, 0))
        address = sender.getsockname()
        sender.sendto(b'hi', self.listener)
        time.sleep(0.5)
        sender.close()
        time.sleep(3)
        newcomer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(newcomer.close)
        newcomer.bind(address)
        deadline = time.monotonic() + TIMEOUT
        while not os.path.exists(replied):
            self.assertLess(time.monotonic(), deadline, 'the target did not finish its reply')
            time.sleep(0.1)
        self.assertFalse(select.select([newcomer], [], [], 2)[0], 'the new socket got the reply')

    def test_24o_report_does_not_delay_finding_a_closed_sender(self):
        # A sender sends one datagram and closes its socket. The target
        # reports handling it 0.75 seconds later; that report is not the
        # sender's traffic, so the listener still finds the socket closed
        # about a second after the datagram. The target answers only once a
        # new socket is bound to the same port, which gets nothing.
        closed = os.path.join(self.tmpdir, 'closed')
        bound = os.path.join(self.tmpdir, 'bound')
        replied = os.path.join(self.tmpdir, 'replied')
        target = os.path.join(self.tmpdir, 'late-reporting-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent(f'''\
                import os, struct, time
                def read_exact(size):
                    data = b''
                    while len(data) < size:
                        chunk = os.read(0, size - len(data))
                        if not chunk:
                            raise SystemExit('end of input')
                        data += chunk
                    return data
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                sid, size = struct.unpack('>BH', read_exact(3))
                read_exact(size)
                got = time.monotonic()
                time.sleep(0.75)
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 3 + size))
                while struct.unpack('>BH', read_exact(3)) != (sid, 0xffff):
                    pass
                with open({closed!r}, 'w') as f:
                    f.write(repr(time.monotonic() - got))
                while not os.path.exists({bound!r}):
                    time.sleep(0.05)
                os.write(1, struct.pack('>BH', sid, 5) + b'reply')
                open({replied!r}, 'w').close()
                time.sleep(60)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.bind((LOOPBACK, 0))
        address = sender.getsockname()
        sender.sendto(b'hi', self.listener)
        sender.close()
        deadline = time.monotonic() + TIMEOUT
        while not os.path.exists(closed):
            self.assertLess(time.monotonic(), deadline, 'the closed sender was never found')
            time.sleep(0.05)
        newcomer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(newcomer.close)
        newcomer.bind(address)
        open(bound, 'w').close()
        while not os.path.exists(replied):
            self.assertLess(time.monotonic(), deadline, 'the target did not reply')
            time.sleep(0.05)
        self.assertFalse(select.select([newcomer], [], [], 1)[0], 'the new socket got the reply')
        with open(closed) as f:
            delay = float(f.read())
        self.assertLess(delay, 1.45, f'the closed sender was found {delay:.2f} s after its datagram')

    def test_24p_reply_goes_only_to_the_socket_that_sent(self):
        # Once its datagram reached the target, a sender closes its socket
        # and a new socket binds the same port at once, well before the
        # listener would look for the closed one. The reply that follows is
        # the first sender's: the new socket gets nothing of it.
        got = os.path.join(self.tmpdir, 'got')
        bound = os.path.join(self.tmpdir, 'bound')
        replied = os.path.join(self.tmpdir, 'replied')
        target = os.path.join(self.tmpdir, 'replying-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent(f'''\
                import os, struct, time
                os.write(1, struct.pack('>BHQ', 0, 0xfffe, 0))
                sid, size = struct.unpack('>BH', os.read(0, 3))
                while size:
                    size -= len(os.read(0, size))
                open({got!r}, 'w').close()
                while not os.path.exists({bound!r}):
                    time.sleep(0.01)
                os.write(1, struct.pack('>BH', sid, 5) + b'reply')
                open({replied!r}, 'w').close()
                time.sleep(60)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.bind((LOOPBACK, 0))
        address = sender.getsockname()
        sender.sendto(b'hi', self.listener)
        deadline = time.monotonic() + TIMEOUT
        while not os.path.exists(got):
            self.assertLess(time.monotonic(), deadline, 'the datagram never reached the target')
            time.sleep(0.01)
        sender.close()
        newcomer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(newcomer.close)
        newcomer.bind(address)
        open(bound, 'w').close()
        while not os.path.exists(replied):
            self.assertLess(time.monotonic(), deadline, 'the target did not reply')
            time.sleep(0.01)
        self.assertFalse(select.select([newcomer], [], [], 1)[0], 'the new socket got the reply')

    def test_24r_waiting_sender_is_known_by_its_own_socket(self):
        # Every association is taken, so a new sender's datagram waits for
        # one. Meanwhile the sender closes its socket and a new socket binds
        # the same port; only then do associations free up. The reply to the
        # datagram is the first socket's: the new socket gets nothing of it.
        self.start()
        socks, _, _ = self.fill()
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.bind((LOOPBACK, 0))
        address = sender.getsockname()
        sender.sendto(b'waiting', self.listener)
        # A datagram of a sender that has an association, sent after it,
        # shows that the listener has read the waiting one.
        socks[2].sendto(b'marker', self.listener)
        self.assertEqual(self.backend.recv(65536), b'marker')
        sender.close()
        newcomer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(newcomer.close)
        newcomer.bind(address)
        # Two places free up: one may go to the sender fill() left waiting.
        socks[0].close()
        socks[1].close()
        data, peer = self.backend.recvfrom(65536)
        while data == b'hi':
            data, peer = self.backend.recvfrom(65536)
        self.assertEqual(data, b'waiting')
        self.backend.sendto(b'reply', peer)
        self.assertFalse(select.select([newcomer], [], [], 1)[0], 'the new socket got the reply')

    def test_24s_new_socket_on_a_closed_senders_port_gets_its_own_replies(self):
        # DNS clients use a new socket for every query, and the kernel can
        # give a new socket the port of one closed a moment ago, before the
        # listener has noticed. The new socket's query gets an association of
        # its own, and its answer.
        self.start()
        first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        first.settimeout(TIMEOUT)
        first.bind((LOOPBACK, 0))
        address = first.getsockname()
        first.sendto(b'first query', self.listener)
        data, peer = self.backend.recvfrom(65536)
        self.assertEqual(data, b'first query')
        self.backend.sendto(b'first answer', peer)
        self.assertEqual(first.recv(65536), b'first answer')
        first.close()
        second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(second.close)
        second.settimeout(TIMEOUT)
        second.bind(address)
        # A pause between queries, far shorter than the listener's
        # one-second look for closed sockets.
        time.sleep(0.05)
        second.sendto(b'second query', self.listener)
        data, second_peer = self.backend.recvfrom(65536)
        self.assertEqual(data, b'second query')
        self.assertNotEqual(second_peer, peer, 'the new socket shares the old association')
        self.backend.sendto(b'second answer', second_peer)
        self.assertEqual(second.recv(65536), b'second answer')

    def test_24q_target_that_stops_inside_its_first_report_loses_the_call(self):
        # A target that sends the first three bytes of its first progress
        # report and then nothing, while a datagram waits for it. It runs:
        # ten seconds later the call ends, not earlier.
        target = os.path.join(self.tmpdir, 'stopping-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, time
                os.write(1, bytes([0, 0xff, 0xfe]))
                time.sleep(120)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        proc = self.start()
        sender = udp_socket(self)
        sender.sendto(b'hi', self.listener)
        sent = time.monotonic()
        log = b''
        while b'ending the call' not in log:
            left = sent + 16 - time.monotonic()
            self.assertTrue(left > 0 and select.select([proc.stderr], [], [], left)[0], 'the call went on')
            log += os.read(proc.stderr.fileno(), 4096)
        self.assertGreaterEqual(time.monotonic() - sent, 10, 'the call ended early')

    def test_25_slow_sender_keeps_its_replies(self):
        # More replies than a stock socket holds reach a sender that is not
        # reading. The listener holds the rest; every reply then arrives, in
        # order, and the other sender's reply does not wait behind them.
        # 3,500-byte payloads cost about 4.3 KiB of receive buffer each, so 80
        # of them overflow a stock 212,992-byte socket but fit, without any
        # reader, in the target's reply socket even at rmem_max 212,992.
        self.start()
        slow, fast = udp_socket(self), udp_socket(self)
        slow.connect(self.listener)
        fast.connect(self.listener)
        slow.send(b'open')
        _, slow_peer = self.backend.recvfrom(65536)
        fast.send(b'open')
        _, fast_peer = self.backend.recvfrom(65536)
        body = pattern(3496)
        for seq in range(80):
            self.backend.sendto(struct.pack('>I', seq) + body, slow_peer)
        self.backend.sendto(b'fast reply', fast_peer)
        self.assertEqual(fast.recv(65536), b'fast reply')
        for seq in range(80):
            self.assertEqual(slow.recv(65536), struct.pack('>I', seq) + body, f'reply {seq}')

    def test_26_reply_larger_than_a_small_receive_buffer(self):
        # Linux queues a datagram into an empty socket whatever its size; the
        # listener must not hold it back because it exceeds the buffer.
        self.start()
        sock = udp_socket(self)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        sock.sendto(b'hi', self.listener)
        _, peer = self.backend.recvfrom(65536)
        large = pattern(60000)
        self.backend.sendto(large, peer)
        self.assertEqual(sock.recvfrom(65536), (large, self.listener))

    def test_27_sender_on_another_loopback_address(self):
        self.start()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.settimeout(TIMEOUT)
        sock.bind(('127.0.0.2', 0))
        sock.sendto(b'from 127.0.0.2', self.listener)
        data, peer = self.backend.recvfrom(65536)
        self.assertEqual(data, b'from 127.0.0.2')
        self.backend.sendto(b'back to 127.0.0.2', peer)
        self.assertEqual(sock.recvfrom(65536), (b'back to 127.0.0.2', self.listener))

    def test_28_target_confirming_unsent_closes_loses_the_call(self):
        # A target that confirms closes it cannot have read could otherwise
        # make the listener reuse ids while their closes still wait, and so
        # queue closes without end. This one reads nothing and confirms every
        # id's close again and again.
        target = os.path.join(self.tmpdir, 'confirming-target')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent('''\
                import os, struct, time
                confirmations = b''.join(struct.pack('>BH', i, 0xffff) for i in range(256))
                while True:
                    os.write(1, confirmations)
                    time.sleep(0.05)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        self.start()
        # Enough data that the stream backs up, so the close the listener
        # queues for this sender once it is gone stays unsent.
        sender = udp_socket(self)
        for _ in range(64):
            sender.sendto(pattern(60000), self.listener)
        sender.close()
        # The listener finds the closed sender within about two seconds and
        # then ends the call; the next datagram starts a new one. A call
        # that takes no data would only end after ten seconds.
        probe = udp_socket(self)
        deadline = time.monotonic() + 6
        while self.call_count() < 2:
            self.assertLess(time.monotonic(), deadline, 'the call went on')
            probe.sendto(b'probe', self.listener)
            time.sleep(0.2)

    def test_29_held_replies_give_their_memory_back(self):
        # A target that answers senders that read nothing: what the listener
        # holds for them never exceeds its 32 MiB limit, and what it held for
        # earlier senders is given back.
        target = os.path.join(self.tmpdir, 'flooding-target')
        done = os.path.join(self.tmpdir, 'flooded')
        with open(target, 'w') as f:
            f.write(f'#!{sys.executable}\n' + textwrap.dedent(f'''\
                import os, struct, time
                ids = []
                while len(ids) < 96:
                    sid, size = struct.unpack('>BH', os.read(0, 3))
                    while size:
                        size -= len(os.read(0, size))
                    ids.append(sid)
                reply = struct.pack('>BH', 0, 60000) + bytes(60000)
                for wave in range(6):
                    for sid in ids[wave * 16:(wave + 1) * 16]:
                        os.write(1, (bytes([sid]) + reply[1:]) * 36)
                    # Past the listener's 250 ms patience its held replies
                    # are sent regardless and dropped by the full sockets.
                    time.sleep(0.6)
                open({done!r}, 'w').close()
                time.sleep(60)
                '''))
        os.chmod(target, 0o755)
        self.shim(target)
        proc = self.start()
        senders = []
        for _ in range(96):
            sender = udp_socket(self)
            sender.sendto(b'hi', self.listener)
            senders.append(sender)
        deadline = time.monotonic() + 3 * TIMEOUT
        while not os.path.exists(done):
            self.assertLess(time.monotonic(), deadline, 'the target did not finish')
            time.sleep(0.1)
        with open(f'/proc/{proc.pid}/status') as f:
            rss = next(int(l.split()[1]) for l in f if l.startswith('VmRSS:'))
        self.assertLess(rss, 80 * 1024, 'KiB resident')

    def test_30_sigterm_stops_listener_and_call(self):
        proc = self.start()
        sock = udp_socket(self)
        sock.sendto(b'hello', self.listener)
        self.assertEqual(self.backend.recvfrom(65536)[0], b'hello')
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=TIMEOUT), 0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(self.listener)

    def test_40_invalid_arguments(self):
        local, remote = free_port(), self.remote
        for args in ([], [f'{local}:{TARGET}'], [f'{local}:{TARGET}:{remote}:{remote}'],
                     [f'{local}:{TARGET}:{remote}', 'extra'], [f'0:{TARGET}:{remote}'],
                     [f'65536:{TARGET}:{remote}'], [f'{local}:{TARGET}:'], [f'{local}:{TARGET}:0'],
                     [f'{local}:{TARGET}:053'], [f'{local}:{TARGET}:+53'], [f'{local}:{TARGET}:65536'],
                     [f'{local}:{TARGET}:udp']):
            with self.subTest(args=args):
                result = subprocess.run([CLIENT, *args], stdin=subprocess.DEVNULL,
                                        capture_output=True, timeout=TIMEOUT, env=self.env)
                self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls_made(), 0)


if __name__ == '__main__':
    unittest.main()
