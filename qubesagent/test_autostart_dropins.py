import importlib.machinery
import os
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from qubesagent.xdg import find_dropins, load_desktop_entry_with_dropins

TOPDIR = os.path.join(os.path.dirname(__file__), '..')

APPVM_SESSION_ENVIRONMENTS = [
    'QUBES', 'X-QUBES', 'X-AppVM', 'X-NonUpdateableVM']

CUPS_SERVICE_FLAG = '/run/qubes-service/cups'

PRINT_APPLET = '''\
[Desktop Entry]
Name=Print Queue Applet
Exec=system-config-printer-applet
Type=Application
NotShowIn=KDE;GNOME;Cinnamon;LXDE;Unity;
'''


def load_session_autostart():
    loader = importlib.machinery.SourceFileLoader(
        'qubes_session_autostart',
        os.path.join(TOPDIR, 'app-menu', 'qubes-session-autostart'))
    module = types.ModuleType(loader.name)
    loader.exec_module(module)
    return module


session_autostart = load_session_autostart()


class TestPrintAppletAutostart(unittest.TestCase):
    def setUp(self):
        tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmpdir)
        subprocess.run(['make', '-s', '-C',
                        os.path.join(TOPDIR, 'autostart-dropins'),
                        'install', 'DESTDIR=' + tmpdir], check=True)
        entry_path = os.path.join(tmpdir, 'print-applet.desktop')
        with open(entry_path, 'w') as f:
            f.write(PRINT_APPLET)
        dropins = find_dropins(
            entry_path, tmpdir + session_autostart.QUBES_XDG_CONFIG_DROPINS)
        self.entry = load_desktop_entry_with_dropins(entry_path, dropins)

    def is_started(self, *existing_paths):
        with mock.patch('os.path.exists',
                        side_effect=lambda path: path in existing_paths):
            return session_autostart.entry_should_be_started(
                self.entry, APPVM_SESSION_ENVIRONMENTS)

    def test_00_not_started_without_cups_service(self):
        self.assertFalse(self.is_started())

    def test_01_started_with_cups_service(self):
        self.assertTrue(self.is_started(CUPS_SERVICE_FLAG))
