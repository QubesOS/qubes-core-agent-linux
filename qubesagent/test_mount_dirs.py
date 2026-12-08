import os
import shutil
import subprocess
import tempfile
import unittest

TOPDIR = os.path.join(os.path.dirname(__file__), '..')

LOGGING_STUB = '''#!/bin/sh
echo "${0##*/}${1+ $*}" >> "$TEST_LOG"
case "${0##*/} $1" in
    "qubesdb-read /qubes-vm-persistence") echo rw-only;;
esac
'''

FUNCTIONS_OVERRIDES = '''
under_systemd() { [ "$TEST_INIT" = systemd ]; }
initialize_home() { echo "initialize_home $*" >> "$TEST_LOG"; }
'''


class TestMountDirs(unittest.TestCase):
    def setUp(self):
        tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmpdir)
        bindir = os.path.join(tmpdir, 'bin')
        os.mkdir(bindir)
        for name in ('mount', 'systemctl', 'qubesdb-read',
                     'qubesdb-multiread', 'setup-rwdev.sh', 'setup-rw.sh'):
            path = os.path.join(bindir, name)
            with open(path, 'w') as f:
                f.write(LOGGING_STUB)
            os.chmod(path, 0o755)
        self.rundir = os.path.join(tmpdir, 'run')
        os.makedirs(os.path.join(self.rundir, 'qubes'))
        os.makedirs(os.path.join(self.rundir, 'qubes-service'))
        with open(os.path.join(TOPDIR, 'init', 'functions')) as f:
            functions = f.read().replace('/var/run/', self.rundir + '/')
        with open(os.path.join(bindir, 'functions'), 'w') as f:
            f.write(functions + FUNCTIONS_OVERRIDES)
        with open(os.path.join(TOPDIR, 'vm-systemd', 'mount-dirs.sh')) as f:
            script = f.read().replace('/usr/lib/qubes/init/', bindir + '/')
        self.script = os.path.join(tmpdir, 'mount-dirs.sh')
        with open(self.script, 'w') as f:
            f.write(script)
        self.log = os.path.join(tmpdir, 'log')
        open(self.log, 'w').close()
        self.env = dict(os.environ, TEST_LOG=self.log,
                        PATH=bindir + ':' + os.environ['PATH'])

    def run_mount_dirs(self, init, custom_persist=False):
        if custom_persist:
            # with no /persist/ entries in QubesDB
            open(os.path.join(self.rundir, 'qubes-service', 'custom-persist'),
                 'w').close()
        proc = subprocess.run(['bash', self.script],
                              env=dict(self.env, TEST_INIT=init),
                              capture_output=True, text=True)
        with open(self.log) as f:
            return proc, f.read().splitlines()

    def assertNoDaemonReload(self, calls):
        # mask, enable and daemon-reexec reload the manager too
        self.assertEqual([c for c in calls if c.startswith('systemctl')], [])

    def flag_exists(self, name):
        return os.path.exists(os.path.join(self.rundir, 'qubes', name))

    def test_00_no_daemon_reload(self):
        proc, calls = self.run_mount_dirs('systemd')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNoDaemonReload(calls)

    def test_01_custom_persist_without_daemon_reload(self):
        proc, calls = self.run_mount_dirs('systemd', custom_persist=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNoDaemonReload(calls)
        # checked by ConditionPathExists= of home.mount and usr-local.mount
        self.assertTrue(self.flag_exists('disable_persistent_home_dir'))
        self.assertTrue(self.flag_exists('disable_persistent_usrlocal_dir'))

    def test_10_exit_status_without_systemd(self):
        # vm-init.d/qubes-core-early checks the exit status
        proc, _ = self.run_mount_dirs('sysvinit', custom_persist=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
