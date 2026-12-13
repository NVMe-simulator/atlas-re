"""Private export of multiple unresolved sections and resuming with local representations."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from atlas_re.dossier.artifacts import verify_artifact_bytes
from atlas_re.common import read_json, sha
from atlas_re.run import main
from atlas_re.scan import extract_targets, inspect_source, scan
from atlas_re.triage import Extractor
from support import elf, validate_schema
from containers.test_hynix_bc import example
from containers.test_sector_tags import crc


class TargetWorkspaceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root/'firmware.zip'
        self.folder = self.root/'team work'
        self.first = self.folder/'decoded/m001.bin'
        self.second = self.folder/'decoded/m002.bin'
        with ZipFile(self.source, 'w') as archive:
            archive.writestr('../outside.bin', b'first'*1024)
            archive.writestr('/nested/other.bin', b'second'*512)
            archive.writestr('duplicate.bin', b'first'*1024)

    def export(self):
        return extract_targets(str(self.source), self.folder, expected_sha256=sha(self.source))

    def inspect(self):
        return inspect_source(str(self.source), dict(decoded_dir=self.folder))

    def test_partial_and_complete_work_keep_exact_parents_and_stable_order(self):
        report = self.export()
        self.assertEqual((report['status'], report['targets'], report['tag_tables']), ('EXTRACTED', 2, 0))
        self.assertEqual(sha(report['index']), report['index_sha256'])
        index = read_json(report['index'])
        self.assertEqual(index['source_sha256'], sha(self.source))
        self.assertEqual(index['schema_version'], 1)
        self.assertFalse((self.root/'outside.bin').exists())
        self.assertEqual([r['artifact'] for r in index['targets']], ['m001', 'm002'])
        self.assertEqual(index['targets'][0]['member_aliases'][0]['name'], 'duplicate.bin')
        for record in index['targets']:
            self.assertEqual(sha(self.folder/record['stored']), record['sha256'])
            self.assertEqual(record['parent_sha256'], sha(self.source))
            self.assertFalse((self.folder/record['decoded']).exists())
        self.assertRaises(ValueError, self.export)
        self.assertRaisesRegex(ValueError, 'no decoded files', self.inspect)
        self.second.write_bytes(elf()+b'B')
        partial = self.inspect()
        self.assertEqual(partial['external_payloads'], ['m003'])
        self.assertEqual(partial['artifacts'][3]['parent'], 'm002')
        self.assertEqual(partial['candidates'], ['m003'])
        self.first.write_bytes(elf()+b'A')
        complete = self.inspect()
        self.assertEqual(complete['external_payloads'], ['m003', 'm004'])
        self.assertEqual(complete['candidates'], ['m003', 'm004'])
        self.assertEqual([(r['parent'], r['sha256']) for r in complete['artifacts'][3:]],
                         [('m001', sha(self.first)), ('m002', sha(self.second))])
        triage = Extractor(self.root/'verify', {'decoded_dir': self.folder}).run(self.source)
        verify_artifact_bytes(triage, sha(self.source))

    def test_mismatched_sha_package_identity_and_tampering(self):
        self.assertRaises(ValueError, extract_targets, str(self.source), self.folder, expected_sha256='0'*64)
        self.assertFalse(self.folder.exists())
        report = self.export()
        self.first.write_bytes(elf())
        index = Path(report['index'])
        original = index.read_bytes()
        index.write_bytes(original.replace(b'm001.bin', b'm002.bin'))
        self.assertRaisesRegex(ValueError, 'targets.json', self.inspect)
        index.write_bytes(original)
        stored = self.folder/'stored/m001.bin'
        raw = stored.read_bytes()
        stored.write_bytes(raw[::-1])
        self.assertRaisesRegex(ValueError, 'target file', self.inspect)
        stored.write_bytes(raw)
        with ZipFile(self.source, 'a') as archive:
            archive.comment = b'other package with exactly the same members'
        self.assertRaisesRegex(ValueError, 'targets.json', self.inspect)

    def test_unknown_files_links_duplicates_and_budget(self):
        self.export()
        unknown = self.first.with_name('m999.bin')
        unknown.write_bytes(elf())
        self.assertRaisesRegex(ValueError, 'unknown or unsafe', self.inspect)
        unknown.unlink()
        self.first.symlink_to(self.source)
        self.assertRaisesRegex(ValueError, 'unknown or unsafe', self.inspect)
        self.first.unlink()
        self.first.write_bytes(b'first'*1024)
        self.assertRaisesRegex(ValueError, 'duplicate', self.inspect)
        self.first.write_bytes(elf())
        self.second.write_bytes(elf()+b'2')
        opts = dict(decoded_dir=self.folder, max_total_bytes=self.source.stat().st_size+8192+len(elf()))
        self.assertRaisesRegex(ValueError, 'too large', inspect_source, str(self.source), opts)
        self.second.unlink()
        self.first.unlink()
        folder = self.first.parent
        folder.rmdir()
        folder.symlink_to(self.root)
        self.assertRaisesRegex(ValueError, 'target directory', self.inspect)

    def test_sector_tags_and_portable_blocked_output(self):
        logical = b'abcd'*32
        tag = crc(logical.ljust(512, b'\x00'))
        self.source = self.root/'release.bin'
        self.source.write_bytes(example(b'EBINCEP2', tag=tag, padding=384))
        result = self.export()
        self.assertEqual(result['tag_tables'], 1)
        row, = read_json(result['index'])['targets']
        tags = self.folder/row['tags']['path']
        self.assertEqual(tags.read_bytes(), tag.to_bytes(4, 'little'))
        self.first.write_bytes(logical)
        report = self.inspect()
        self.assertEqual(report['artifacts'][-1]['sector_tag_comparison']['result'], 'match')
        out = self.root/'portable'
        self.assertEqual(scan(str(self.source), out, dict(decoded_dir=str(self.folder)))['status'], 'BLOCKED: package_format_unresolved')
        simulator = read_json(out/'simulator.json')
        validate_schema('simulator', simulator)
        self.assertNotIn(str(self.folder), json.dumps(simulator))
        self.assertFalse(any(out.rglob('*.bin')))
        tags.write_bytes(bytes(4))
        self.assertRaisesRegex(ValueError, 'target file', self.inspect)

    def test_cli_combinations(self):
        source, out = str(self.source), str(self.folder)
        with patch.dict(os.environ, ATLAS_NATIVE='1'), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            for args in (['--offset', '0'], ['--size', '2']):
                self.assertEqual(main(['extract', source, '--targets', '--out', out, *args]), 1)
            self.assertRaises(SystemExit, main, ['extract', source, '--targets', '--member', 'm001', '--out', out])
            self.assertEqual(main(['extract', source, '--targets', '--out', out]), 0)
            self.first.write_bytes(elf())
            self.assertEqual(main(['inspect', source, '--decoded-dir', out]), 0)
            self.assertEqual(main(['inspect', source, '--decoded-dir', out, '--member', 'm001']), 1)
            self.assertRaises(SystemExit, main, ['inspect', source, '--decoded-dir', out, '--decoded', str(self.first)])
            self.assertRaises(SystemExit, main, ['inspect', source, '--decoded-dir', out, '--decoder', 'no'])
