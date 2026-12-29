from unittest import TestCase, mock
import tempfile
import shutil
import os

from qubesagent.xdg import find_dropins, load_desktop_entry_with_dropins, \
    ini_to_string, make_launcher, launch


class TestXdg(TestCase):
    def setUp(self):
        self.tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tempdir)

    def test_00_load_desktop_entry(self):
        filename = os.path.join(self.tempdir, 'firefox.desktop')
        dropins_dir = os.path.join(self.tempdir, 'dropins')
        dropin_filename = os.path.join(
            self.tempdir, 'dropins', 'firefox.desktop.d', '030_qubes.conf')

        with open(filename, 'w') as f:
            f.write('''\
[Desktop Entry]
Name=Firefox
Exec=firefox %u
''')

        os.makedirs(os.path.dirname(dropin_filename))
        with open(dropin_filename, 'w') as f:
            f.write('''\
[Desktop Entry]
Exec=my-firefox %u

[Other Group]
X-Key=yes
''')

        dropins = find_dropins(filename, dropins_dir)
        self.assertListEqual(
            dropins,
            [dropin_filename])

        desktop_entry = load_desktop_entry_with_dropins(filename, dropins)
        self.assertEqual(desktop_entry.content['Desktop Entry']['Name'],
                         'Firefox')
        self.assertEqual(desktop_entry.content['Desktop Entry']['Exec'],
                         'my-firefox %u')
        self.assertEqual(desktop_entry.content['Other Group']['X-Key'],
                         'yes')

    def test_01_init_to_string(self):
        filename = os.path.join(self.tempdir, 'firefox.desktop')
        content = '''\
[Desktop Entry]
Name=Firefox
Exec=firefox %u

[Other Group]
X-Key=yes
'''

        with open(filename, 'w') as f:
            f.write(content)

        desktop_entry = load_desktop_entry_with_dropins(filename, [])
        output = ini_to_string(desktop_entry)
        self.assertEqual(output.rstrip(), content.rstrip())

    def test_02_make_launcher_dbus_activation(self):
        filename = os.path.join(self.tempdir, 'org.example.App.desktop')
        dropins_dir = os.path.join(self.tempdir, 'dropins')

        with open(filename, 'w', encoding='utf-8') as f:
            f.write('''\
[Desktop Entry]
Type=Application
Name=App
Exec=true %U
DBusActivatable=true
''')

        # Gio D-Bus activates only a launcher that knows its file name
        launcher = make_launcher(filename, dropins_dir)
        self.assertEqual(launcher.get_filename(), filename)

        launcher = make_launcher(filename, dropins_dir, dbus_activate=False)
        self.assertIsNone(launcher.get_filename())
        self.assertEqual(launcher.get_string('Exec'), 'true %U')


class TestLaunch(TestCase):
    def launch_dbus_activatable(self, **kwargs):
        launcher = mock.Mock()
        launcher.get_boolean.return_value = True
        launcher.get_id.return_value = 'org.example.App.desktop'
        dbus = mock.Mock(DBusException=Exception)
        modules = {
            'dbus': dbus,
            'dbus.mainloop': mock.Mock(),
            'dbus.mainloop.glib': mock.Mock(),
        }
        # no real main loop, loop.run() would never return
        with mock.patch.dict('sys.modules', modules), \
                mock.patch('qubesagent.xdg.GLib'), \
                mock.patch('qubesagent.xdg.make_launcher',
                           return_value=launcher) as mock_make_launcher:
            launch('org.example.App.desktop', **kwargs)
        return dbus, mock_make_launcher, launcher

    def test_00_dbus_activation(self):
        dbus, _, launcher = self.launch_dbus_activatable()
        proxy = dbus.SessionBus.return_value.get_object.return_value
        proxy.Activate.assert_called_once_with(
            {}, dbus_interface='org.freedesktop.Application')
        launcher.launch_uris_as_manager.assert_not_called()

    def test_01_no_dbus_activation(self):
        dbus, mock_make_launcher, launcher = self.launch_dbus_activatable(
            dbus_activate=False)
        mock_make_launcher.assert_called_once_with(
            'org.example.App.desktop', dbus_activate=False)
        dbus.SessionBus.assert_not_called()
        launcher.launch_uris_as_manager.assert_called_once()
