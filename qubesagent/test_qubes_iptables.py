import os
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(__file__), '..', 'network',
                      'qubes-iptables')


class TestQubesIptables(unittest.TestCase):
    def loaded_rules(self, *qubesdb_keys):
        with tempfile.TemporaryDirectory() as tmpdir:
            for name in ('qubes-ipv4.nft', 'qubes-ipv6.nft',
                         'qubes-ipv6-disabled.nft'):
                open(os.path.join(tmpdir, name), 'w').close()
            stubs = {
                'nft': 'echo "$2" >> loaded\n',
                'qubesdb-read': 'case " $QUBESDB_KEYS " in *" $1 "*) exit 0;;'
                                ' esac\nexit 2\n',
            }
            for name, body in stubs.items():
                path = os.path.join(tmpdir, name)
                with open(path, 'w') as f:
                    f.write('#!/bin/sh\n' + body)
                os.chmod(path, 0o755)
            with open(SCRIPT) as f:
                script = f.read().replace(
                    'IPTABLES_DATA_DIR=/etc/qubes', 'IPTABLES_DATA_DIR=.'
                    ).replace('/sbin/$IPTABLES', './nft')
            env = dict(os.environ, QUBESDB_KEYS=' '.join(qubesdb_keys),
                       PATH=tmpdir + os.pathsep + os.environ['PATH'])
            subprocess.run(['bash', '-c', script, 'qubes-iptables', 'start'],
                           cwd=tmpdir, env=env, check=True,
                           stdout=subprocess.DEVNULL)
            with open(os.path.join(tmpdir, 'loaded')) as f:
                return [os.path.basename(line)
                        for line in f.read().splitlines()]

    def test_00_ipv6_disabled(self):
        self.assertEqual(self.loaded_rules(),
                         ['qubes-ipv4.nft', 'qubes-ipv6-disabled.nft'])

    def test_01_ipv6_address(self):
        self.assertEqual(self.loaded_rules('/qubes-ip6'),
                         ['qubes-ipv4.nft', 'qubes-ipv6.nft'])

    def test_02_ipv6_gateway(self):
        self.assertEqual(self.loaded_rules('/qubes-netvm-gateway6'),
                         ['qubes-ipv4.nft', 'qubes-ipv6.nft'])
