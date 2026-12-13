"""Exercise generated readers in disposable checkouts, independent of host dependencies."""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from atlas_re.cli.contributor import _snapshot
from atlas_re.cli.scaffold import create_reader


class ScaffoldTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'source tree'
        _snapshot(Path(__file__).resolve().parents[2], self.root)
        self.registry = self.root / 'atlas_re/decoders/__init__.py'
        self.before = self.registry.read_bytes()

    def run_cli(self, *args, isolated=True):
        cmd = [sys.executable]
        if isolated:
            cmd += ['-S']
        cmd += [self.root / 'run.py', *args]
        env = dict(os.environ, ATLAS_NATIVE='1', PYTHONPATH='')
        proc = subprocess.run(cmd, env=env, cwd=self.root.parent, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return json.loads(proc.stdout)

    def test_from_another_directory_and_extract(self):
        first = self.run_cli('new-decoder', 'demo_family1')
        second = self.run_cli('new-decoder', 'demo_payload', '--section', 'hynix_eksschep')
        third = self.run_cli('new-decoder', 'demo_map', '--raw')
        for result, kind in [(first, 'structural'), (second, 'section'), (third, 'raw')]:
            self.assertEqual((result['status'], result['kind']), ('CREATED', kind))
            self.assertEqual(len(result['files']), 3)
            for path in result['files']:
                self.assertTrue((self.root / path).is_file())
            self.assertEqual(result['check'], f"./run.py check --quick test_decoder_{result['id']}.py")
        checked = self.run_cli('check', '--quick', 'test_decoder_demo*.py', isolated=False)
        self.assertEqual(checked['passed'], ['profiles', 'unit'])
        src = self.root.parent / 'renamed'
        elf = (self.root / 'examples/fixture.elf').read_bytes()
        src.write_bytes(b'ATLAS_EXAMPLE_demo_family1\0' + struct.pack('<II', 2, len(elf))
                        + sha256(elf).digest() + elf)
        found = self.run_cli('inspect', src, isolated=False)
        self.assertEqual(found['candidates'], ['m001'])
        self.assertEqual(found['artifacts'][0]['container'], 'demo_family1')
        self.assertEqual(found['artifacts'][1]['method'], 'format_member')
        self.assertEqual(found['artifacts'][1]['sha256'], sha256(elf).hexdigest())
        src.write_bytes(src.read_bytes()[:-1] + bytes([elf[-1] ^ 1]))
        self.assertFalse(self.run_cli('inspect', src, isolated=False)['candidates'])

    def test_no_overwrites_or_invalid_names(self):
        reserved = self.root / 'tests/decoders/test_decoder_example.py'
        reserved.write_text('mine')
        for name in ('class', 'a' * 33, 'a/b', '../x', '43', 'demo\n', 'example', 'smi', 'smi_dual',
                     'labimage', 'cxm830'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                create_reader(name, root=self.root)
        with self.assertRaises(ValueError):
            create_reader('other', 'invalid-parent', root=self.root)
        self.assertEqual(reserved.read_text(), 'mine')
        self.assertEqual(self.registry.read_bytes(), self.before)

    def test_rollback_on_test_conflict_and_reject_redirected_paths(self):
        tests = self.root / 'tests/decoders'
        test = tests / 'test_decoder_reader1.py'
        test.symlink_to(self.root / 'absent')
        with self.assertRaises(FileExistsError):
            create_reader('reader1', root=self.root)
        self.assertFalse((self.registry.parent / 'reader1.py').exists())
        self.assertTrue(test.is_symlink())
        tests.rename(self.root / 'real')
        tests.symlink_to(self.root / 'real')
        with self.assertRaises(ValueError):
            create_reader('reader2', root=self.root)
        self.assertEqual(self.registry.read_bytes(), self.before)
