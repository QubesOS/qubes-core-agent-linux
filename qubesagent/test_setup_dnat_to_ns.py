"""Tests for network/qubes-setup-dnat-to-ns DNAT update and conntrack flush."""

import importlib.machinery
import importlib.util
from ipaddress import IPv4Address
import os
import subprocess
import sys
import types
import unittest
from unittest import mock

SCRIPT_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..",
    "network",
    "qubes-setup-dnat-to-ns",
)


def load_dnat_module(qdb_entries):
    """Load network/qubes-setup-dnat-to-ns with stubbed qubesdb and dbus."""
    fake_qdb_mod = types.ModuleType("qubesdb")
    fake_qdb_mod.QubesDB = lambda: types.SimpleNamespace(read=qdb_entries.get)
    fake_dbus_mod = types.ModuleType("dbus")
    fake_dbus_mod.exceptions = types.SimpleNamespace(DBusException=Exception)

    loader = importlib.machinery.SourceFileLoader(
        "qubes_setup_dnat_to_ns", SCRIPT_PATH
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(
        sys.modules,
        {"qubesdb": fake_qdb_mod, "dbus": fake_dbus_mod},
    ):
        loader.exec_module(module)
    module.qubesdb = fake_qdb_mod
    return module


class TestSetupDnatToNs(unittest.TestCase):
    """Verify nft rule updates and port-53 conntrack flushes."""

    DEFAULT_QDB = {
        "/qubes-netvm-primary-dns": b"10.139.1.1",
        "/qubes-netvm-secondary-dns": b"10.139.1.2",
    }

    def test_000_dnat_change_flushes_port53_conntrack(self):
        """Flush UDP and TCP port-53 conntrack entries after updating DNAT."""
        mod = load_dnat_module(self.DEFAULT_QDB)
        run_calls = []

        def fake_run(cmd, **kwargs):
            run_calls.append((cmd, kwargs.get("input")))
            return subprocess.CompletedProcess(cmd, 0)

        with (
            mock.patch.object(
                mod,
                "get_dns_resolved",
                side_effect=AssertionError("should use passed dns argument"),
            ),
            mock.patch.object(
                mod.subprocess,
                "check_output",
                side_effect=subprocess.CalledProcessError(1, ["nft"]),
            ),
            mock.patch.object(mod.os.path, "exists", return_value=False),
            mock.patch.object(mod.os, "execvp"),
            mock.patch.object(mod.subprocess, "run", side_effect=fake_run),
        ):
            mod.install_firewall_rules([IPv4Address("203.0.113.2")])

        self.assertEqual(run_calls[0][0], ["nft", "-f", "-"])
        self.assertIn(
            "ip daddr 10.139.1.1 udp dport 53 dnat to 203.0.113.2",
            run_calls[0][1],
        )
        self.assertIn(
            "ip daddr 10.139.1.2 tcp dport 53 dnat to 203.0.113.2",
            run_calls[0][1],
        )
        self.assertEqual(
            [cmd for cmd, _ in run_calls[1:]],
            [
                [
                    "conntrack", "-D", "--family", "ipv4",
                    "--proto", "udp", "--dport", "53", "--dst", "10.139.1.1",
                ],
                [
                    "conntrack", "-D", "--family", "ipv4",
                    "--proto", "tcp", "--dport", "53", "--dst", "10.139.1.1",
                ],
                [
                    "conntrack", "-D", "--family", "ipv4",
                    "--proto", "udp", "--dport", "53", "--dst", "10.139.1.2",
                ],
                [
                    "conntrack", "-D", "--family", "ipv4",
                    "--proto", "tcp", "--dport", "53", "--dst", "10.139.1.2",
                ],
            ],
        )

    def test_010_empty_dns_drops_and_flushes_conntrack(self):
        """Emit drop rules and flush port-53 conntrack when no IPv4 DNS exists."""
        mod = load_dnat_module({"/qubes-netvm-primary-dns": b"10.139.1.1"})
        run_calls = []

        def fake_run(cmd, **kwargs):
            run_calls.append((cmd, kwargs.get("input")))
            return subprocess.CompletedProcess(cmd, 0)

        with (
            mock.patch.object(mod, "get_dns_resolved", return_value=[]),
            mock.patch.object(
                mod.subprocess,
                "check_output",
                side_effect=subprocess.CalledProcessError(1, ["nft"]),
            ),
            mock.patch.object(mod.os.path, "exists", return_value=False),
            mock.patch.object(mod.os, "execvp"),
            mock.patch.object(mod.subprocess, "run", side_effect=fake_run),
        ):
            mod.install_firewall_rules([])

        self.assertEqual(len(run_calls), 3)
        self.assertEqual(run_calls[0][0], ["nft", "-f", "-"])
        self.assertIn("ip daddr 10.139.1.1 udp dport 53 drop", run_calls[0][1])
        self.assertIn("ip daddr 10.139.1.1 tcp dport 53 drop", run_calls[0][1])

    def test_020_unchanged_rules_exit_100_without_flush(self):
        """Exit 100 without touching nft or conntrack if rules did not change."""
        mod = load_dnat_module({"/qubes-netvm-primary-dns": b"10.139.1.1"})
        existing = (
            "table ip qubes {\n"
            "  chain dnat-dns {\n"
            "    type nat hook prerouting priority dstnat; policy accept;\n"
            "    ip daddr 10.139.1.1 udp dport 53 dnat to 198.51.100.1\n"
            "    ip daddr 10.139.1.1 tcp dport 53 dnat to 198.51.100.1\n"
            "  }\n"
            "}\n"
        ).encode("ascii")

        with (
            mock.patch.object(
                mod,
                "get_dns_resolved",
                return_value=[IPv4Address("198.51.100.1")],
            ),
            mock.patch.object(
                mod.subprocess, "check_output", return_value=existing
            ),
            mock.patch.object(mod.os, "execvp") as mock_execvp,
            mock.patch.object(mod.subprocess, "run") as mock_run,
        ):
            with self.assertRaises(SystemExit) as exc:
                mod.install_firewall_rules([IPv4Address("198.51.100.1")])
        self.assertEqual(exc.exception.code, 100)
        mock_execvp.assert_not_called()
        mock_run.assert_not_called()

    def test_030_nft_failure_propagates_exit_code_without_flush(self):
        """Propagate nft's non-zero exit status without flushing conntrack."""
        mod = load_dnat_module(self.DEFAULT_QDB)
        run_calls = []

        def fake_run(cmd, **_kwargs):
            run_calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 2)

        with (
            mock.patch.object(
                mod,
                "get_dns_resolved",
                return_value=[IPv4Address("203.0.113.2")],
            ),
            mock.patch.object(
                mod.subprocess,
                "check_output",
                side_effect=subprocess.CalledProcessError(1, ["nft"]),
            ),
            mock.patch.object(mod.os.path, "exists", return_value=False),
            mock.patch.object(mod.os, "execvp"),
            mock.patch.object(mod.subprocess, "run", side_effect=fake_run),
        ):
            with self.assertRaises(SystemExit) as exc:
                mod.install_firewall_rules([IPv4Address("203.0.113.2")])
        self.assertEqual(exc.exception.code, 2)
        self.assertEqual(run_calls, [["nft", "-f", "-"]])

    def test_040_missing_conntrack_binary_ignored(self):
        """Do not fail rule installation if conntrack is absent from PATH."""
        mod = load_dnat_module(self.DEFAULT_QDB)
        conntrack_attempts = []

        def fake_run(cmd, **_kwargs):
            if cmd[0] == "conntrack":
                conntrack_attempts.append(cmd)
                raise FileNotFoundError("conntrack")
            return subprocess.CompletedProcess(cmd, 0)

        with (
            mock.patch.object(
                mod,
                "get_dns_resolved",
                return_value=[IPv4Address("203.0.113.2")],
            ),
            mock.patch.object(
                mod.subprocess,
                "check_output",
                side_effect=subprocess.CalledProcessError(1, ["nft"]),
            ),
            mock.patch.object(mod.os.path, "exists", return_value=False),
            mock.patch.object(mod.os, "execvp"),
            mock.patch.object(mod.subprocess, "run", side_effect=fake_run),
        ):
            mod.install_firewall_rules([IPv4Address("203.0.113.2")])
        self.assertEqual(len(conntrack_attempts), 1)


if __name__ == "__main__":
    unittest.main()
