#!/usr/bin/env python3
# The Qubes OS Project, https://www.qubes-os.org/
#
# Copyright (C) 2026 Jayant Saxena <jayantmcom@gmail.com>
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
"""Unit tests for qubes.GetImageRGBA script.

Tests the fix for QubesOS/qubes-issues#9145: SVG images without explicit
width/height attributes should be converted successfully.
"""

import glob
import gzip
import os
import shutil
import struct
import subprocess
import tempfile
import unittest

SCRIPT_PATH = os.path.join(
    os.path.dirname(__file__), '../qubes-rpc/qubes.GetImageRGBA')

# Minimal SVG with explicit width/height
SVG_WITH_DIMENSIONS = b'''\
<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10">
  <rect width="10" height="10" fill="#3366cc"/>
</svg>
'''

# SVG with only viewBox, no explicit width/height (reproduces issue #9145)
SVG_WITHOUT_DIMENSIONS = b'''\
<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">
  <rect width="10" height="10" fill="#3366cc"/>
</svg>
'''


def _run_script_input(stdin_data):
    """Run qubes.GetImageRGBA with given stdin, return (returncode, stdout, stderr)."""
    result = subprocess.run(
        [SCRIPT_PATH],
        input=stdin_data,
        capture_output=True,
        timeout=10,
        check=False,
    )
    return result.returncode, result.stdout, result.stderr


def _run_script(svg_content):
    """Run qubes.GetImageRGBA with given SVG content, return (returncode, stdout, stderr)."""
    with tempfile.NamedTemporaryFile(suffix='.svg', delete=False) as f:
        f.write(svg_content)
        svg_path = f.name
    try:
        return _run_script_input(svg_path.encode() + b'\n')
    finally:
        os.unlink(svg_path)


@unittest.skipUnless(
    os.path.exists(SCRIPT_PATH), 'qubes.GetImageRGBA script not found')
@unittest.skipUnless(
    shutil.which('gm'), 'GraphicsMagick (gm) not installed')
@unittest.skipUnless(
    shutil.which('rsvg-convert'), 'rsvg-convert not installed')
class TestGetImageRGBA(unittest.TestCase):
    """Tests for the qubes.GetImageRGBA coder allowlist and conversion."""

    def _assert_valid_rgba_output(self, stdout, stderr):
        """Assert stdout contains valid 'W H\\nRGBA_DATA' output."""
        self.assertEqual(b'', stderr, f'Unexpected stderr: {stderr.decode()}')
        lines = stdout.split(b'\n', 1)
        self.assertGreaterEqual(len(lines), 1)
        dims = lines[0].decode().split()
        self.assertEqual(len(dims), 2, f'Expected "W H" on first line, got: {lines[0]}')
        width, height = int(dims[0]), int(dims[1])
        self.assertGreater(width, 0)
        self.assertGreater(height, 0)
        if len(lines) > 1:
            expected = width * height * 4
            self.assertGreaterEqual(len(lines[1]), expected)
        return width, height

    def _make_image(self, path, *args):
        subprocess.run(['gm', 'convert', *args, path],
                       check=True, capture_output=True, timeout=10)
        return path

    def _stdin_ok(self, coder, data):
        rc, stdout, stderr = _run_script_input(coder + b':-\n' + data)
        self.assertEqual(rc, 0, stderr.decode())
        self._assert_valid_rgba_output(stdout, b'')

    def _make_ico(self, path):
        dib = struct.pack('<IiiHHIIiiII', 40, 16, 32, 1, 32, 0, 0, 0, 0, 0, 0)
        image = dib + bytes([0x00, 0x00, 0xff, 0xff]) * 256 + bytes(64)
        entry = struct.pack('<BBBBHHII', 16, 16, 0, 0, 1, 32, len(image), 22)
        with open(path, 'wb') as f:
            f.write(struct.pack('<HHH', 0, 1, 1) + entry + image)
        return path

    def test_svg_with_explicit_dimensions(self):
        """SVG with explicit width/height should convert successfully."""
        rc, stdout, stderr = _run_script(SVG_WITH_DIMENSIONS)
        self.assertEqual(rc, 0, f'Script failed: {stderr.decode()}')
        self._assert_valid_rgba_output(stdout, b'')

    def test_svg_without_dimensions(self):
        """SVG without explicit width/height (only viewBox) should convert successfully.

        Regression test for QubesOS/qubes-issues#9145.
        """
        rc, stdout, stderr = _run_script(SVG_WITHOUT_DIMENSIONS)
        self.assertEqual(rc, 0, f'Script failed: {stderr.decode()}')
        self._assert_valid_rgba_output(stdout, b'')

    def test_nonexistent_file(self):
        """Non-existent file should cause script to exit with non-zero code."""
        result = subprocess.run(
            [SCRIPT_PATH],
            input=b'/nonexistent/file.svg\n',
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)

    def test_unsupported_coder_rejected(self):
        """Coders outside the allowlist are refused."""
        for coder in (b'msl', b'gray', b'txt', b'mvg', b'vid', b'png:msl'):
            with self.subTest(coder=coder):
                rc, _stdout, stderr = _run_script_input(
                    coder + b':-\n' + SVG_WITH_DIMENSIONS)
                self.assertNotEqual(rc, 0)
                self.assertIn(b'Unsupported image format', stderr)

    def test_msl_cannot_write_file(self):
        """An msl:- stream cannot write a file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            source = os.path.join(tmpdir, 'source.bin')
            target = os.path.join(tmpdir, 'written.bin')
            with open(source, 'wb') as f:
                f.write(b'BENIGN_MARKER_12')
            msl = (f'<?xml version="1.0"?>\n<image>\n'
                   f'<read size="2x1" filename="rgba:{source}" />\n'
                   f'<write filename="rgba:{target}" />\n</image>\n').encode()
            rc, _stdout, _stderr = _run_script_input(b'msl:-\n' + msl)
            self.assertNotEqual(rc, 0)
            self.assertFalse(os.path.exists(target))

    def test_relative_path_rejected(self):
        """Relative paths are refused."""
        with tempfile.TemporaryDirectory() as tmpdir:
            self._make_image(
                os.path.join(tmpdir, 'icon.png'), '-size', '2x2', 'xc:red')
            old_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                for name in (b'icon.png', b'png:icon.png'):
                    with self.subTest(name=name):
                        rc, _stdout, _stderr = _run_script_input(name + b'\n')
                        self.assertNotEqual(rc, 0)
            finally:
                os.chdir(old_cwd)

    def test_stdin_raster_and_svg_formats(self):
        """Allowlisted raster and SVG streams still convert."""
        with tempfile.TemporaryDirectory() as tmpdir:
            streams = []
            for coder, name, args in [
                    (b'png', 'icon.png', ['-size', '2x2', 'xc:red']),
                    (b'jpg', 'icon.jpg', ['-size', '2x2', 'xc:red']),
                    (b'tif', 'icon.tif', ['-size', '2x2', 'xc:red']),
                    (b'xpm', 'icon.xpm', ['-size', '2x2', 'xc:red']),
                    (b'gif', 'anim.gif', ['-size', '8x8', 'xc:red', '-size', '8x8', 'xc:blue'])]:
                streams.append((coder, self._make_image(
                    os.path.join(tmpdir, name), *args)))
            streams.append((b'ico', self._make_ico(os.path.join(tmpdir, 'icon.ico'))))
            svg = os.path.join(tmpdir, 'icon.svg')
            svgz = os.path.join(tmpdir, 'icon.svgz')
            for path, opener in ((svg, open), (svgz, gzip.open)):
                with opener(path, 'wb') as f:
                    f.write(SVG_WITH_DIMENSIONS)
            streams += [(b'svg', svg), (b'svgz', svgz)]
            for coder, path in streams:
                with self.subTest(coder=coder):
                    with open(path, 'rb') as f:
                        self._stdin_ok(coder, f.read())
            for path in (svg, svgz):
                with self.subTest(path=path):
                    rc, stdout, stderr = _run_script_input(path.encode() + b'\n')
                    self.assertEqual(rc, 0, stderr.decode())
                    self._assert_valid_rgba_output(stdout, b'')

    def test_xbm_svg_polyglot_rejected(self):
        """An xbm:- stream that is also an SVG is refused, leaving no files."""
        payload = (
            b'<?xml version="1.0"?>\n<!--\n#define x_width 10\n#define x_height 10\n'
            b'static unsigned char x_bits[] = { 0x00 };\n-->\n' + SVG_WITH_DIMENSIONS
        )
        before = set(glob.glob('/tmp/qimg-*'))
        rc, stdout, _stderr = _run_script_input(b'xbm:-\n' + payload)
        self.assertNotEqual(rc, 0)
        self.assertNotIn(b'\n', stdout.split(b'\n', 1)[-1])
        self.assertEqual(before, set(glob.glob('/tmp/qimg-*')))

    def test_rsvg_sibling_files_isolated(self):
        """rsvg-convert cannot read sibling files in /tmp."""
        tag = os.getpid()
        secret_png = self._make_image(
            f'/tmp/qimg-secret-{tag}.png', '-size', '10x10', 'xc:#123456')
        secret_txt = f'/tmp/qimg-secret-{tag}.txt'
        with open(secret_txt, 'w', encoding='ascii') as f:
            f.write('SIBLING_SECRET_TEXT')
        self.addCleanup(lambda: [os.path.exists(p) and os.unlink(p)
                                 for p in (secret_png, secret_txt)])
        png_name = os.path.basename(secret_png)
        txt_name = os.path.basename(secret_txt)
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" '
            'xmlns:xlink="http://www.w3.org/1999/xlink" '
            'xmlns:xi="http://www.w3.org/2001/XInclude" width="10" height="10">'
            f'<image xlink:href="{png_name}" width="10" height="10"/>'
            '<text x="0" y="5">'
            f'<xi:include href="{txt_name}" parse="text"/></text>'
            '</svg>'
        ).encode('ascii')
        rc, stdout, stderr = _run_script_input(b'svg:-\n' + svg)
        self.assertEqual(rc, 0, stderr.decode())
        self._assert_valid_rgba_output(stdout, b'')
        rgba = stdout.split(b'\n', 1)[1]
        pixels = [rgba[i:i + 4] for i in range(0, len(rgba), 4)]
        self.assertEqual([], [p for p in pixels if p[:3] == b'\x12\x34\x56'])

    def test_delegate_not_spawned(self):
        """Rejected input does not start an external delegate."""
        with tempfile.TemporaryDirectory() as tmpdir:
            marker = os.path.join(tmpdir, 'gs-ran')
            fake = os.path.join(tmpdir, 'gs')
            with open(fake, 'w', encoding='ascii') as f:
                f.write(f'#!/bin/sh\necho ran > "{marker}"\nexit 1\n')
            os.chmod(fake, 0o755)
            env = dict(os.environ, PATH=tmpdir + ':' + os.environ['PATH'])
            result = subprocess.run(
                [SCRIPT_PATH], input=b'-\n%!PS-Adobe-3.0\nshowpage\n',
                capture_output=True, timeout=10, env=env, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(os.path.exists(marker))


if __name__ == '__main__':
    unittest.main()
