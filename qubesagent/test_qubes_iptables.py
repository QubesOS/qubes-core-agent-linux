"""Tests that qubes-iptables loads the IPv6 rules matching the IPv6 setting."""

import os
import subprocess
import tempfile
import unittest

NETWORK_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "network"
)


def _write_stub(bindir, name, body):
    path = os.path.join(bindir, name)
    with open(path, "w", encoding="ascii") as stub:
        stub.write("#!/bin/sh\n" + body)
    os.chmod(path, 0o755)


def _setup_sandbox(tmp, ip6_status, gw6_status):
    bindir = os.path.join(tmp, "bin")
    etcdir = os.path.join(tmp, "etc")
    os.mkdir(bindir)
    os.mkdir(etcdir)
    for name in (
        "qubes-ipv4.nft",
        "qubes-ipv6.nft",
        "qubes-ipv6-disabled.nft",
    ):
        with open(os.path.join(etcdir, name), "w", encoding="ascii") as rules:
            rules.write("# dummy\n")
    log = os.path.join(tmp, "nft.log")
    _write_stub(bindir, "nft", f'echo "$2" >> "{log}"\n')
    _write_stub(
        bindir,
        "qubesdb-read",
        (
            'case "$1" in\n'
            f"    /qubes-ip6) exit {ip6_status} ;;\n"
            f"    /qubes-netvm-gateway6) exit {gw6_status} ;;\n"
            "    *) exit 2 ;;\n"
            "esac\n"
        ),
    )
    with open(
        os.path.join(NETWORK_DIR, "qubes-iptables"), encoding="utf-8"
    ) as script:
        source = script.read()
    test_script = os.path.join(tmp, "qubes-iptables")
    with open(test_script, "w", encoding="utf-8") as script:
        script.write(
            source.replace(
                "IPTABLES_DATA_DIR=/etc/qubes",
                "IPTABLES_DATA_DIR=" + etcdir,
            ).replace("/sbin/$IPTABLES", os.path.join(bindir, "nft"))
        )
    return bindir, test_script, log


class TestQubesIptables(unittest.TestCase):
    """Verify qubes-iptables rule selection when IPv6 is off or on."""

    def run_qubes_iptables(self, ip6_status, gw6_status=None):
        """Run network/qubes-iptables start with stubbed nft and qubesdb-read."""
        if gw6_status is None:
            gw6_status = ip6_status
        with tempfile.TemporaryDirectory() as tmp:
            bindir, test_script, log = _setup_sandbox(
                tmp, ip6_status, gw6_status
            )
            env = dict(
                os.environ, PATH=bindir + ":" + os.environ.get("PATH", "")
            )
            result = subprocess.run(
                ["bash", test_script, "start"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(
                result.returncode, 0, result.stdout + result.stderr
            )
            with open(log, encoding="utf-8") as loaded:
                return [
                    os.path.basename(path)
                    for path in loaded.read().splitlines()
                ]

    def test_000_ipv6_disabled_loads_disabled_rules(self):
        """Load qubes-ipv6-disabled.nft when no IPv6 QubesDB keys exist."""
        self.assertEqual(
            self.run_qubes_iptables(ip6_status=2, gw6_status=2),
            ["qubes-ipv4.nft", "qubes-ipv6-disabled.nft"],
        )

    def test_010_ipv6_enabled_loads_ipv6_rules(self):
        """Load qubes-ipv6.nft when /qubes-ip6 exists."""
        self.assertEqual(
            self.run_qubes_iptables(ip6_status=0, gw6_status=2),
            ["qubes-ipv4.nft", "qubes-ipv6.nft"],
        )

    def test_020_gateway6_only_loads_ipv6_rules(self):
        """Load qubes-ipv6.nft when only /qubes-netvm-gateway6 exists."""
        self.assertEqual(
            self.run_qubes_iptables(ip6_status=2, gw6_status=0),
            ["qubes-ipv4.nft", "qubes-ipv6.nft"],
        )


if __name__ == "__main__":
    unittest.main()
