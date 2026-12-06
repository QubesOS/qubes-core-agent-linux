"""Tests for qubes.ConnectUDP and qvm-connect-udp.

Both programs run as subprocesses and exchange datagrams with real UDP
sockets. On the qrexec stream a frame is a 4-byte association id, a 2-byte
payload length (both big-endian) and the payload. Id 0 is for control: its
payload is the id of an association the listener has dropped.

For qvm-connect-udp only qrexec-client-vm is replaced: a shim first in PATH
checks its arguments and runs qubes.ConnectUDP with the port, as qrexec
would.

In a source tree the programs built by "make -C qubes-rpc" are tested, and
the installed ones otherwise.
"""

import os
import resource
import select
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILT = os.environ.get(
    "CARGO_TARGET_DIR", os.path.join(ROOT, "qubes-rpc", "connect-udp", "target")
)
if os.path.isdir(os.path.join(ROOT, "qubes-rpc", "connect-udp")):
    SERVICE = os.path.join(BUILT, "release", "connect-udp-service")
    CLIENT = os.path.join(BUILT, "release", "qvm-connect-udp")
else:
    SERVICE = "/etc/qubes-rpc/qubes.ConnectUDP"
    CLIENT = "/usr/bin/qvm-connect-udp"
LOCALHOST = "127.0.0.1"
MAX_PAYLOAD = 65507
MAX_ASSOCIATIONS = 4096
TIMEOUT = 10


def frame(sid, payload):
    return struct.pack(">IH", sid, len(payload)) + payload


def close_frame(sid):
    return frame(0, struct.pack(">I", sid))


def pattern(size, seed=0):
    return bytes((i + seed) % 251 for i in range(size))


def wakeups(pid):
    """How often the threads of a process have gone to sleep."""
    total = 0
    for tid in os.listdir(f"/proc/{pid}/task"):
        try:
            with open(f"/proc/{pid}/task/{tid}/status", encoding="ascii") as status:
                for line in status:
                    if line.startswith("voluntary_ctxt_switches:"):
                        total += int(line.split()[1])
        except FileNotFoundError:
            pass
    return total


def cpu_seconds(pid):
    """The processor time a process and its threads have used, in seconds."""
    with open(f"/proc/{pid}/stat", encoding="ascii") as stat:
        fields = stat.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def ring_option():
    """The ring size option qvm-connect-udp passes in this qube: the largest
    rings only where the gntalloc limit has been raised far above the
    kernel's default, to at least 16384."""
    try:
        with open("/sys/module/xen_gntalloc/parameters/limit", encoding="ascii") as limit:
            large = int(limit.read()) >= 16384
    except (OSError, ValueError):
        large = False
    return "--buffer-size=1048576 " if large else ""


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((LOCALHOST, 0))
        return sock.getsockname()[1]


class Service:
    """qubes.ConnectUDP with its stdin and stdout on a socket, as qrexec runs
    services."""

    def __init__(self, testcase, *args):
        self.stream, theirs = socket.socketpair()
        self.proc = subprocess.Popen(
            [SERVICE, *args], stdin=theirs, stdout=theirs, stderr=subprocess.PIPE
        )
        theirs.close()
        testcase.addCleanup(self.proc.wait)
        testcase.addCleanup(self.proc.kill)
        testcase.addCleanup(self.proc.stderr.close)
        testcase.addCleanup(self.stream.close)

    def send(self, data):
        self.stream.sendall(data)

    def end(self):
        self.stream.shutdown(socket.SHUT_WR)

    def read_exact(self, size, timeout=TIMEOUT):
        data = b""
        deadline = time.monotonic() + timeout
        while len(data) < size:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.stream], [], [], left)[0]:
                return None
            chunk = self.stream.recv(size - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def read_frame(self, timeout=TIMEOUT):
        head = self.read_exact(6, timeout)
        if head is None:
            return None
        sid, size = struct.unpack(">IH", head)
        return sid, self.read_exact(size)


@unittest.skipUnless(os.path.exists(SERVICE), "qubes.ConnectUDP not built")
class TestService(unittest.TestCase):
    def setUp(self):
        self.target = self.udp_socket()
        self.port = self.target.getsockname()[1]
        self.service = Service(self, str(self.port))

    def udp_socket(self, address=LOCALHOST):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.settimeout(TIMEOUT)
        sock.bind((address, 0))
        return sock

    def test_00_round_trip(self):
        for size in (0, 3, MAX_PAYLOAD):
            self.service.send(frame(1, pattern(size)))
            data, source = self.target.recvfrom(65536)
            self.assertEqual(data, pattern(size))
            self.target.sendto(pattern(size, 1), source)
            self.assertEqual(self.service.read_frame(), (1, pattern(size, 1)))

    def test_01_each_association_has_its_own_port(self):
        ids = (1, 2, 300, 70000)
        sources = {}
        for sid in ids:
            self.service.send(frame(sid, b"%d" % sid))
            data, source = self.target.recvfrom(65536)
            sources[int(data)] = source
        self.assertEqual(len(set(sources.values())), len(ids))
        for sid in reversed(ids):
            self.target.sendto(b"reply %d" % sid, sources[sid])
        replies = [self.service.read_frame() for _ in ids]
        self.assertCountEqual(replies, [(sid, b"reply %d" % sid) for sid in ids])

    def test_02_control_frame_closes_an_association(self):
        self.service.send(frame(5, b"a"))
        _, closed = self.target.recvfrom(65536)
        self.service.send(close_frame(5) + frame(6, b"b"))
        _, source = self.target.recvfrom(65536)
        self.target.sendto(b"to 6", source)
        self.assertEqual(self.service.read_frame(), (6, b"to 6"))
        # The close was handled before the datagram after it.
        self.target.sendto(b"to 5", closed)
        self.assertIsNone(self.service.read_frame(timeout=0.5))

    def test_03_only_the_target_port_replies(self):
        self.service.send(frame(1, b"a"))
        _, source = self.target.recvfrom(65536)
        self.udp_socket().sendto(b"not from the target", source)
        self.target.sendto(b"reply", source)
        self.assertEqual(self.service.read_frame(), (1, b"reply"))

    def test_04_nothing_listening(self):
        port = free_port()
        service = Service(self, str(port))
        service.send(frame(1, b"lost") + frame(2, b"lost"))
        time.sleep(0.2)
        self.assertIsNone(service.proc.poll())
        target = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(target.close)
        target.settimeout(TIMEOUT)
        target.bind((LOCALHOST, port))
        service.send(frame(1, b"found"))
        self.assertEqual(target.recv(65536), b"found")

    def test_05_end_of_input_ends_the_service(self):
        self.service.end()
        self.assertEqual(self.service.proc.wait(TIMEOUT), 0)

    def test_06_invalid_input(self):
        for args in ((), ("0",), ("053",), ("65536",), ("53", "54")):
            with self.subTest(args=args):
                self.assertEqual(Service(self, *args).proc.wait(TIMEOUT), 1)
        for data in (
            struct.pack(">IH", 1, MAX_PAYLOAD + 1),
            frame(0, b"abc"),
        ):
            with self.subTest(data=data):
                service = Service(self, str(self.port))
                service.send(data)
                service.end()
                self.assertEqual(service.proc.wait(TIMEOUT), 1)

    def test_07_slow_receiver_loses_nothing(self):
        # A buffer that holds only a few of these, whatever the system default.
        self.target.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        count, size = 200, 8192
        writer = threading.Thread(
            target=self.service.send,
            args=(b"".join(frame(1, pattern(size, i)) for i in range(count)),),
        )
        writer.start()
        self.addCleanup(writer.join)
        for i in range(count):
            self.assertEqual(self.target.recv(65536), pattern(size, i))
            time.sleep(0.001)

    def test_08_associations_per_call_are_limited(self):
        if resource.getrlimit(resource.RLIMIT_NOFILE)[1] < MAX_ASSOCIATIONS + 64:
            self.skipTest("hard limit of open files too low")
        writer = threading.Thread(
            target=self.service.send,
            args=(b"".join(frame(sid, b"") for sid in range(1, MAX_ASSOCIATIONS + 2)),),
        )
        writer.start()
        self.addCleanup(writer.join)
        sources = set()
        for _ in range(MAX_ASSOCIATIONS):
            sources.add(self.target.recvfrom(65536)[1])
        self.assertEqual(len(sources), MAX_ASSOCIATIONS)
        self.target.settimeout(0.5)
        self.assertRaises(socket.timeout, self.target.recvfrom, 65536)

    def test_09_replies_queued_at_the_end_of_input_still_come(self):
        # More replies than the stream's buffer holds, then the end of input.
        count, size = 40, 8192
        self.service.send(frame(1, b"start"))
        _, source = self.target.recvfrom(65536)
        for i in range(count):
            self.target.sendto(pattern(size, i), source)
            time.sleep(0.001)
        time.sleep(0.2)
        self.service.end()
        for i in range(count):
            self.assertEqual(self.service.read_frame(), (1, pattern(size, i)))
        self.assertEqual(self.service.proc.wait(TIMEOUT), 0)

    def test_10_slow_receiver_wakes_the_service_rarely(self):
        # The service has to wait for room again and again. It should sleep
        # until the receiver has had time to make room, not look again every
        # millisecond.
        self.target.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        self.service.send(frame(1, b"started"))
        self.assertEqual(self.target.recv(65536), b"started")
        count, size = 150, 1400
        writer = threading.Thread(
            target=self.service.send,
            args=(b"".join(frame(1, pattern(size, i)) for i in range(count)),),
        )
        pid = self.service.proc.pid
        before, cpu, started = wakeups(pid), cpu_seconds(pid), time.monotonic()
        writer.start()
        self.addCleanup(writer.join)
        for i in range(count):
            self.assertEqual(self.target.recv(65536), pattern(size, i))
            time.sleep(0.01)
        # Looking every millisecond would take hundreds of wake-ups a
        # second, and looking without sleeping would take processor time
        # instead; sleeping until the receiver has made room, a few dozen.
        elapsed = time.monotonic() - started
        self.assertLess(wakeups(pid) - before, 50 + 100 * elapsed)
        self.assertLess(cpu_seconds(pid) - cpu, elapsed / 10)

    def test_10a_slow_reader_is_not_given_up_on(self):
        # The kernel frees what a receiver read a quarter of its buffer at a
        # time: here every 8 to 14 reads, 320 to 560 ms, longer than the
        # 250 ms after which a receiver that reads nothing is given up on.
        self.target.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        count, size = 80, 1400
        writer = threading.Thread(
            target=self.service.send,
            args=(b"".join(frame(1, pattern(size, i)) for i in range(count)),),
        )
        writer.start()
        self.addCleanup(writer.join)
        for i in range(count):
            self.assertEqual(self.target.recv(65536), pattern(size, i))
            time.sleep(0.04)


@unittest.skipUnless(os.path.exists(CLIENT), "qvm-connect-udp not built")
class TestClient(unittest.TestCase):
    def setUp(self):
        self.target = self.udp_socket()
        self.port = self.target.getsockname()[1]
        self.local = free_port()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.calls = os.path.join(tmp.name, "calls")
        self.pids = os.path.join(tmp.name, "pids")
        self.shim = os.path.join(tmp.name, "qrexec-client-vm")
        self.write_shim(
            f"""[ "$*" = "{ring_option()}--use-stdin-socket -- target-vm qubes.ConnectUDP+{self.port}" ] || exit 1
exec {SERVICE} {self.port} >&0"""
        )

    def write_shim(self, body):
        with open(self.shim, "w", encoding="ascii") as shim:
            shim.write(
                f'#!/bin/sh\necho "$*" >>{self.calls}\necho $$ >>{self.pids}\n{body}\n'
            )
        os.chmod(self.shim, 0o755)

    def udp_socket(self, address=LOCALHOST):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.settimeout(TIMEOUT)
        sock.bind((address, 0))
        return sock

    def start(self, *options, target=None):
        if target is None:
            target = f"{self.local}:target-vm:{self.port}"
        env = dict(os.environ)
        env["PATH"] = os.path.dirname(self.shim) + os.pathsep + env["PATH"]
        proc = subprocess.Popen(
            [CLIENT, *options, target],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        self.addCleanup(proc.stderr.close)
        return proc

    def listen(self, *options):
        proc = self.start(*options)
        self.assertIn(b"Forwarding UDP", proc.stderr.readline())
        return proc

    def calls_made(self):
        try:
            with open(self.calls, encoding="ascii") as calls:
                return calls.read().splitlines()
        except FileNotFoundError:
            return []

    def echo(self, count=1):
        """Echoes "count" datagrams, adding where they came from."""
        sources = []
        for _ in range(count):
            data, source = self.target.recvfrom(65536)
            self.target.sendto(data, source)
            sources.append(source)
        return sources

    def test_10_round_trip(self):
        self.listen()
        senders = [self.udp_socket() for _ in range(2)]
        for size in (0, 3, MAX_PAYLOAD):
            for i, sender in enumerate(senders):
                sender.sendto(pattern(size, i), (LOCALHOST, self.local))
            sources = self.echo(2)
            for i, sender in enumerate(senders):
                data, source = sender.recvfrom(65536)
                self.assertEqual((data, source), (pattern(size, i), (LOCALHOST, self.local)))
        # Each sender has its own source port in the target.
        self.assertEqual(len(set(sources)), 2)
        self.assertEqual(len(self.calls_made()), 1)

    def test_11_bind_to_all_addresses(self):
        self.listen("--bind", "0.0.0.0")
        sender = self.udp_socket("127.0.0.2")
        sender.sendto(b"hello", ("127.0.0.2", self.local))
        self.echo()
        data, (_, port) = sender.recvfrom(65536)
        self.assertEqual((data, port), (b"hello", self.local))

    def test_12_more_than_256_senders(self):
        self.listen("--max-senders", "300")
        senders = [self.udp_socket() for _ in range(300)]
        for i, sender in enumerate(senders):
            sender.sendto(b"%d" % i, (LOCALHOST, self.local))
        self.assertEqual(len(set(self.echo(300))), 300)
        for i, sender in enumerate(senders):
            self.assertEqual(sender.recv(65536), b"%d" % i)

    def test_13_new_sender_waits_for_a_quiet_place(self):
        self.listen("--max-senders", "2")
        first, second, third = (self.udp_socket() for _ in range(3))
        for sender in (first, second):
            sender.sendto(b"x", (LOCALHOST, self.local))
            self.echo()
            sender.recv(65536)
        third.sendto(b"refused", (LOCALHOST, self.local))
        self.target.settimeout(0.5)
        self.assertRaises(socket.timeout, self.target.recvfrom, 65536)
        self.target.settimeout(TIMEOUT)
        time.sleep(1.1)
        third.sendto(b"admitted", (LOCALHOST, self.local))
        self.echo()
        self.assertEqual(third.recv(65536), b"admitted")

    def test_14_slow_sender_gets_every_reply(self):
        self.listen()
        sender = self.udp_socket()
        # A buffer that holds only a few of these, whatever the system default.
        sender.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        sender.sendto(b"start", (LOCALHOST, self.local))
        _, source = self.target.recvfrom(65536)
        count, size = 40, 8192
        for i in range(count):
            self.target.sendto(pattern(size, i), source)
            time.sleep(0.001)
        for i in range(count):
            self.assertEqual(sender.recv(65536), pattern(size, i))
            time.sleep(0.002)

    def test_15_new_call_after_the_last_one_ended(self):
        proc = self.listen()
        sender = self.udp_socket()
        sender.sendto(b"first", (LOCALHOST, self.local))
        self.target.recvfrom(65536)
        # The shim runs the service in its own process.
        with open(self.pids, encoding="ascii") as pids:
            os.kill(int(pids.read()), signal.SIGKILL)
        self.assertIn(b"ended", proc.stderr.readline())
        sender.sendto(b"second", (LOCALHOST, self.local))
        self.echo()
        self.assertEqual(sender.recv(65536), b"second")
        self.assertEqual(len(self.calls_made()), 2)

    def test_15a_new_call_at_once_after_a_long_one(self):
        proc = self.listen()
        sender = self.udp_socket()
        sender.sendto(b"first", (LOCALHOST, self.local))
        self.target.recvfrom(65536)
        time.sleep(1.1)
        killed = time.monotonic()
        with open(self.pids, encoding="ascii") as pids:
            os.kill(int(pids.read()), signal.SIGKILL)
        self.assertIn(b"ended", proc.stderr.readline())
        sender.sendto(b"second", (LOCALHOST, self.local))
        self.echo()
        # Only a call that ended within a second of starting delays the next:
        # this one lasted longer.
        self.assertLess(time.monotonic() - killed, 0.9)
        self.assertEqual(sender.recv(65536), b"second")

    def test_15b_call_that_ends_at_once_delays_the_next(self):
        failed = os.path.join(os.path.dirname(self.shim), "failed")
        self.write_shim(f"[ -e {failed} ] || {{ : >{failed}; exit 1; }}\nexec {SERVICE} {self.port} >&0")
        proc = self.listen()
        sender = self.udp_socket()
        sent = time.monotonic()
        sender.sendto(b"first", (LOCALHOST, self.local))
        self.assertIn(b"ended", proc.stderr.readline())
        sender.sendto(b"second", (LOCALHOST, self.local))
        self.assertEqual(self.target.recvfrom(65536)[0], b"second")
        # A call that fails at once is not retried in a tight loop.
        self.assertGreaterEqual(time.monotonic() - sent, 1.0)
        self.assertEqual(len(self.calls_made()), 2)

    def test_15c_idle_listener_sleeps(self):
        proc = self.listen()
        sender = self.udp_socket()
        sender.sendto(b"hello", (LOCALHOST, self.local))
        self.echo()
        self.assertEqual(sender.recv(65536), b"hello")
        # The call stays open; without traffic nothing should wake the
        # listener up.
        time.sleep(0.2)
        before, cpu = wakeups(proc.pid), cpu_seconds(proc.pid)
        time.sleep(2.5)
        self.assertLessEqual(wakeups(proc.pid) - before, 1)
        self.assertLess(cpu_seconds(proc.pid) - cpu, 0.05)

    def test_16_refused_call_ends_the_listener(self):
        self.write_shim("exit 126")
        proc = self.listen()
        self.udp_socket().sendto(b"x", (LOCALHOST, self.local))
        self.assertEqual(proc.wait(TIMEOUT), 1)
        self.assertIn(b"refused", proc.stderr.read())

    def test_16a_sender_that_reads_nothing_holds_up_no_other(self):
        self.listen()
        stuck, other = self.udp_socket(), self.udp_socket()
        stuck.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        stuck.sendto(b"stuck", (LOCALHOST, self.local))
        other.sendto(b"other", (LOCALHOST, self.local))
        sources = dict(self.target.recvfrom(65536) for _ in range(2))
        started = time.monotonic()
        for i in range(30):
            self.target.sendto(pattern(8192, i), sources[b"stuck"])
            self.target.sendto(b"%d" % i, sources[b"other"])
        for i in range(30):
            self.assertEqual(other.recv(65536), b"%d" % i)
        # About one wait of 250 ms for the stuck sender, not one per reply.
        self.assertLess(time.monotonic() - started, 2)

    def test_17_invalid_arguments(self):
        for args in (
            ("53",),
            ("vm:53",),
            ("1053:vm:",),
            ("1053:vm:0",),
            ("0:vm:53",),
            ("1053:vm:65536",),
            ("--max-senders", "0", "1053:vm:53"),
            ("--max-senders", "4097", "1053:vm:53"),
            ("--bind", "localhost", "1053:vm:53"),
            ("1053:vm:53", "extra"),
        ):
            with self.subTest(args=args):
                proc = self.start(*args[:-1], target=args[-1])
                self.assertNotEqual(proc.wait(TIMEOUT), 0)
        self.assertEqual(self.calls_made(), [])

    def test_18_a_burst_of_mixed_sizes(self):
        # Sent at once, so that the listener reads them in batches and the
        # service sends each run of one size in one message.
        self.listen()
        senders = [self.udp_socket() for _ in range(2)]
        sizes = [1400] * 30 + [0, 3, 3, 8192, 8192, 1]
        for i, size in enumerate(sizes):
            for n, sender in enumerate(senders):
                sender.sendto(pattern(size, 2 * i + n), (LOCALHOST, self.local))
        received = {}
        for _ in range(len(sizes) * len(senders)):
            data, source = self.target.recvfrom(65536)
            received.setdefault(source, []).append(data)
            self.target.sendto(data, source)
        sent = [[pattern(size, 2 * i + n) for i, size in enumerate(sizes)] for n in range(len(senders))]
        self.assertCountEqual(received.values(), sent)
        for sender, datagrams in zip(senders, sent):
            self.assertEqual([sender.recv(65536) for _ in sizes], datagrams)

    def test_19_frames_have_room_for_bursts(self):
        # The fake qrexec-client-vm reads nothing until the listener has put
        # frames for one and a half times the default buffer size into the
        # call, or the time is up, and reports how much it found.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            default = probe.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
            raised = probe.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        if raised < 2 * default:
            self.skipTest("the kernel allows no send buffer twice the default")
        enough = default * 3 // 2
        tmp = os.path.dirname(self.shim)
        seen = os.path.join(tmp, "seen")
        check = os.path.join(tmp, "check.py")
        with open(check, "w", encoding="ascii") as script:
            script.write(
                f"""import fcntl, struct, termios, time
queued, deadline = 0, time.monotonic() + {TIMEOUT / 2}
while queued <= {enough} and time.monotonic() < deadline:
    time.sleep(0.01)
    queued = struct.unpack("i", fcntl.ioctl(0, termios.FIONREAD, bytes(4)))[0]
print(queued)
"""
            )
        self.write_shim(f"python3 {check} >{seen}\nexec {SERVICE} {self.port} >&0")
        self.listen()
        sender = self.udp_socket()
        count = enough // 8192 + 6
        for i in range(count):
            sender.sendto(pattern(8192, i), (LOCALHOST, self.local))
            time.sleep(0.001)
        for i in range(count):
            self.assertEqual(self.target.recv(65536), pattern(8192, i))
        with open(seen, encoding="ascii") as queued:
            self.assertGreater(int(queued.read()), enough)


if __name__ == "__main__":
    unittest.main()
