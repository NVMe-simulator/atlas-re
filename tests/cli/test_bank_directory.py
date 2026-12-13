from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZIP_STORED, ZipFile

from atlas_re.containers.bank_directory import snapshot
from atlas_re.common import digest, read_json
from atlas_re.flow import save_source
from atlas_re.cli.launcher import _destination
from atlas_re.scan import extract_member, extract_targets, inspect_source, scan
from support import validate_schema


class BankDirectory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.banks = self.root/'плата 1.2'
        self.banks.mkdir()
        self.content = {'b 2.bin': b'nonempty', 'банк.bin': b'data', 'a': b'a'}
        for name, body in self.content.items():
            (self.banks/name).write_bytes(body)

    def test_snapshot_is_order_permission_time_and_directory_independent(self):
        self.assertEqual(_destination(str(self.banks), None).name, 'плата 1.2')
        first = save_source(self.banks, self.root/'first')
        other = self.root/'flat'
        other.mkdir()
        for name in sorted(self.content):
            path = other/name
            path.write_bytes(self.content[name])
            path.chmod(0o600)
            os.utime(path, (0, 0))
        second = save_source(other, self.root/'second')
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with ZipFile(first) as z:
            self.assertEqual(z.namelist(), sorted(self.content))
            for info in z.infolist():
                self.assertEqual(info.compress_type, ZIP_STORED)
                self.assertEqual(z.read(info), self.content[info.filename])
        (other/'a').rename(other/'new')
        third = save_source(other, self.root/'third')
        self.assertNotEqual(first.read_bytes(), third.read_bytes())

    def test_source_controls_cover_the_full_folder_and_export_exact_member(self):
        inspect = inspect_source(self.banks, {})
        expected = inspect['source_sha256']
        root, *files = inspect['artifacts']
        self.assertEqual(root['name'], 'atlas-banks.zip')
        self.assertEqual({f['name'] for f in files}, set(self.content))
        archive = self.root/'saved.zip'
        extract_member(self.banks, 'm000', archive, expected_sha256=expected)
        self.assertEqual(digest(archive.read_bytes()), expected)
        for f in files:
            dest = self.root/f['id']
            extract_member(self.banks, f['id'], dest, expected_sha256=expected)
            self.assertEqual(dest.read_bytes(), self.content[f['name']])
        out = self.root/'out'
        result = scan(self.banks, out, {'expected_sha256': expected})
        self.assertTrue(result['detached']['ok'])
        index = read_json(out/'simulator.json')
        self.assertEqual(index['source_sha256'], expected)
        validate_schema('simulator', index)
        (self.banks/'a').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            inspect_source(self.banks, {'expected_sha256': expected})

    def test_input_must_remain_separate_from_output(self):
        dest = self.banks/'export'
        with self.assertRaisesRegex(ValueError, 'outside'):
            extract_member(self.banks, 'm000', dest)
        with self.assertRaisesRegex(ValueError, 'outside'):
            extract_targets(self.banks, dest)
        with self.assertRaisesRegex(ValueError, 'outside'):
            scan(self.banks, dest, {})
        self.assertFalse(dest.exists())

    def test_declines_links_special_files_and_unbounded_directories(self):
        folder = self.root/'empty'
        folder.mkdir()
        self.assertRaises(ValueError, snapshot, folder, self.root)
        for extra in ('nested', 'link', '.env', 'zero', 'x\\y', 'x\nz'):
            path = self.banks/extra
            if extra == 'nested':
                path.mkdir()
            elif extra == 'link':
                path.symlink_to(self.banks/'a')
            else:
                path.write_bytes(b'' if extra == 'zero' else b'a')
            with self.assertRaises(ValueError):
                snapshot(self.banks, self.root)
            if path.is_dir():
                path.rmdir()
            else:
                path.unlink()
        self.assertRaises(ValueError, snapshot, self.banks, self.root, 64)
        self.assertFalse((self.root/'atlas-banks.zip').exists())

    def test_detects_changes_in_flight(self):
        from atlas_re.containers.bank_directory import _members
        def changing(path, limit):
            members = _members(path, limit)
            if not (path/'extra').exists():
                (path/'extra').write_bytes(b'late')
            return members
        with patch('atlas_re.containers.bank_directory._members', side_effect=changing):
            with self.assertRaisesRegex(ValueError, 'changed'):
                snapshot(self.banks, self.root)
