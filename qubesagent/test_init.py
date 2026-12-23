import os
import os.path
import subprocess
import tempfile
import unittest

FUNCTIONS = os.path.join(os.path.dirname(__file__), '..', 'init', 'functions')


@unittest.skipUnless(os.path.exists(FUNCTIONS), 'init/functions not found')
class TestInitializeHome(unittest.TestCase):
    def setUp(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        self.home = os.path.join(tmpdir.name, 'home')

    def initialize_home(self, overrides=''):
        """Set up homes of "first" and "second" like mount-dirs.sh does"""
        script = '''
            . "$1"
            getent() {
                echo "first:x:$(id -u):$(id -g)::/home/first:/bin/sh"
                echo "second:x:$(id -u):$(id -g)::/home/second:/bin/sh"
            }
            ''' + overrides + '''
            set -e
            initialize_home "$2" ifneeded
        '''
        subprocess.run(['bash', '-c', script, 'bash', FUNCTIONS, self.home],
                       check=True, stderr=subprocess.DEVNULL)

    def test_000_create_all(self):
        self.initialize_home()
        self.assertCountEqual(os.listdir(self.home), ['first', 'second'])

    def test_001_mkdir_failure_skips_user(self):
        self.initialize_home('''
            mkdir() {
                case "$*" in (*/first) return 1;; esac
                command mkdir "$@"
            }
        ''')
        self.assertEqual(os.listdir(self.home), ['second'])

    def test_002_incomplete_home_removed(self):
        self.initialize_home('''
            cp() {
                case "$*" in (*/first) touch "$home_root/first/a"; return 1;; esac
                command cp "$@"
            }
        ''')
        self.assertEqual(os.listdir(self.home), ['second'])
        # populated once there is enough space
        self.initialize_home()
        self.assertCountEqual(os.listdir(self.home), ['first', 'second'])
        self.assertNotIn('a', os.listdir(os.path.join(self.home, 'first')))
