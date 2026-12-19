import importlib.machinery
import os
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from qubesagent.xdg import find_dropins, load_desktop_entry_with_dropins

TOPDIR = os.path.join(os.path.dirname(__file__), '..')


class TestAutostartDropins(unittest.TestCase):
    def test_00_print_applet_needs_cups_service(self):
        loader = importlib.machinery.SourceFileLoader(
            'qubes_session_autostart',
            os.path.join(TOPDIR, 'app-menu', 'qubes-session-autostart'))
        session_autostart = types.ModuleType(loader.name)
        loader.exec_module(session_autostart)
        with tempfile.TemporaryDirectory() as tmpdir:
            subprocess.run(['make', '-s', '-C',
                            os.path.join(TOPDIR, 'autostart-dropins'),
                            'install', 'DESTDIR=' + tmpdir], check=True)
            path = os.path.join(tmpdir, 'print-applet.desktop')
            with open(path, 'w') as f:
                f.write('[Desktop Entry]\nType=Application\n'
                        'Name=Print Queue Applet\n'
                        'Exec=system-config-printer-applet\n')
            entry = load_desktop_entry_with_dropins(path, find_dropins(
                path, tmpdir + session_autostart.QUBES_XDG_CONFIG_DROPINS))
        for cups_enabled in (False, True):
            with mock.patch.object(session_autostart, 'check_file_existence',
                                   return_value=cups_enabled) as check:
                self.assertEqual(
                    session_autostart.entry_should_be_started(
                        entry, ['X-QUBES']),
                    cups_enabled)
            check.assert_called_once_with('/run/qubes-service/cups')
