import os
import shutil
import subprocess
import tempfile
import unittest

TOPDIR = os.path.join(os.path.dirname(__file__), '..')

STUB = '#!/bin/sh\necho "${0##*/} $*" >> "$TEST_CALLS"\n'

FUNCTIONS_OVERRIDES = '''
under_systemd() { [ "$TEST_INIT" = systemd ]; }
initialize_home() { :; }
'''


class TestMountDirs(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir)
        for name in ('mount', 'systemctl', 'qubesdb-read',
                     'qubesdb-multiread', 'setup-rwdev.sh', 'setup-rw.sh'):
            self.write(name, STUB)
            os.chmod(os.path.join(self.tmpdir, name), 0o755)
        self.rundir = os.path.join(self.tmpdir, 'run')
        os.makedirs(os.path.join(self.rundir, 'qubes'))
        os.makedirs(os.path.join(self.rundir, 'qubes-service'))
        # custom-persist with no /persist/ entries in QubesDB
        self.write('run/qubes-service/custom-persist', '')
        with open(os.path.join(TOPDIR, 'init', 'functions')) as f:
            self.write('functions', f.read().replace(
                '/var/run/', self.rundir + '/') + FUNCTIONS_OVERRIDES)
        with open(os.path.join(TOPDIR, 'vm-systemd', 'mount-dirs.sh')) as f:
            self.write('mount-dirs.sh', f.read().replace(
                '/usr/lib/qubes/init/', self.tmpdir + '/'))
        self.write('calls', '')

    def write(self, name, content):
        with open(os.path.join(self.tmpdir, name), 'w') as f:
            f.write(content)

    def run_mount_dirs(self, init):
        env = dict(os.environ, TEST_INIT=init,
                   TEST_CALLS=os.path.join(self.tmpdir, 'calls'),
                   PATH=self.tmpdir + ':' + os.environ['PATH'])
        proc = subprocess.run(
            ['bash', os.path.join(self.tmpdir, 'mount-dirs.sh')],
            env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(self.tmpdir, 'calls')) as f:
            return f.read().splitlines()

    def test_00_custom_persist_without_reload(self):
        calls = self.run_mount_dirs('systemd')
        self.assertEqual([c for c in calls if c.startswith('systemctl')], [])
        # checked by ConditionPathExists= in home.mount and usr-local.mount
        for flag in ('disable_persistent_home_dir',
                     'disable_persistent_usrlocal_dir'):
            self.assertTrue(
                os.path.exists(os.path.join(self.rundir, 'qubes', flag)))

    def test_01_exit_status_without_systemd(self):
        # vm-init.d/qubes-core-early checks the exit status
        self.run_mount_dirs('sysvinit')
