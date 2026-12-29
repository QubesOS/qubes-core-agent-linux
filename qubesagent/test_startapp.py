import importlib.machinery
import importlib.util
import os
import shutil
import tempfile
from unittest import TestCase, mock

SCRIPT = os.path.join(
    os.path.dirname(__file__), '..', 'qubes-rpc', 'qubes.StartApp')

OVERRIDE_DATA_DIRS = '/usr/share/qubes/xdg-override'
QUBESDB_MAX_PATH = 63


def load_script():
    loader = importlib.machinery.SourceFileLoader('qubes_startapp', SCRIPT)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class TestStartApp(TestCase):
    def setUp(self):
        self.startapp = load_script()
        self.tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tempdir)
        environ = mock.patch.dict(os.environ, {
            'XDG_DATA_HOME': '/home/user/.local/share',
            'XDG_DATA_DIRS': '/usr/share',
        })
        environ.start()
        self.addCleanup(environ.stop)

    def start_app(self, app_id, entries):
        applications = os.path.join(self.tempdir, 'applications')
        os.mkdir(applications)
        with open(os.path.join(applications, app_id + '.desktop'), 'wb'):
            pass
        qdb = mock.Mock()
        qdb.read.side_effect = entries.get
        with mock.patch.object(self.startapp.qubesdb, 'QubesDB',
                               create=True, return_value=qdb), \
                mock.patch.object(self.startapp, 'xdg_data_dirs',
                                  [self.tempdir]), \
                mock.patch.object(self.startapp, 'launch') as launch:
            self.startapp.main(['qubes.StartApp', app_id])
        return qdb, launch

    def assert_dispvm_forced(self, launch):
        self.assertEqual(os.environ['XDG_DATA_DIRS'], OVERRIDE_DATA_DIRS)
        self.assertNotIn('XDG_DATA_HOME', os.environ)
        launch.assert_called_once_with(mock.ANY, dbus_activate=False)

    def assert_dispvm_not_forced(self, launch):
        self.assertEqual(os.environ['XDG_DATA_DIRS'], '/usr/share')
        self.assertEqual(
            os.environ['XDG_DATA_HOME'], '/home/user/.local/share')
        launch.assert_called_once_with(mock.ANY, dbus_activate=True)

    def test_00_hash_entry(self):
        # longer than 37 characters: there is no /qubes-service/ entry
        app_id = 'chrome-' + 'a' * 32 + '-Default'
        hash_path = ('/hash-app-dispvm/'
                     'eZmXFcyXKDJU3F5Pq3Stf8LQ4EW-SjbeKrLu8XdmP1A')
        _, launch = self.start_app(app_id, {hash_path: app_id.encode()})
        self.assert_dispvm_forced(launch)

    def test_01_service_entry_enabled(self):
        app_id = 'org.gnome.Nautilus'
        _, launch = self.start_app(
            app_id, {'/qubes-service/app-dispvm.' + app_id: b'1'})
        self.assert_dispvm_forced(launch)

    def test_02_service_entry_disabled(self):
        # "qvm-service ... off" stores 0
        app_id = 'org.gnome.Nautilus'
        _, launch = self.start_app(
            app_id, {'/qubes-service/app-dispvm.' + app_id: b'0'})
        self.assert_dispvm_not_forced(launch)

    def test_03_non_ascii_name(self):
        # 30 characters, but 60 bytes: too long for a /qubes-service/ entry
        qdb, launch = self.start_app('\u00e9' * 30, {})
        for (path,), _ in qdb.read.call_args_list:
            self.assertLessEqual(len(path.encode()), QUBESDB_MAX_PATH, path)
        self.assert_dispvm_not_forced(launch)
