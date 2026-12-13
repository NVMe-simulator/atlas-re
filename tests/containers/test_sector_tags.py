"""CRC-16 is an optional hypothesis on the logical representation, never an import gate."""
import binascii
from dataclasses import replace
from pathlib import Path
import struct
import tempfile
import unittest

from atlas_re.dossier.artifacts import artifact_coverage, artifact_records, verify_artifact_bytes, verify_records
from atlas_re.common import digest
from atlas_re.cli.compare import compare_sources
from atlas_re.decoders import Section, compare_sector_tags
from atlas_re.decoders.sector_tags import verify_comparison
from atlas_re.containers.hynix_layout import _padding_evidence
from atlas_re.triage import Extractor
from containers.test_hynix_bc import example


def crc(data):
    reg = 0xffff
    for b in data:
        reg ^= b << 8
        for _ in range(8):
            reg = (reg << 1 ^ (0x1021 if reg & 0x8000 else 0)) & 0xffff
    return reg


class SectorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.vendor = self.root/'update.bin'
        self.logical = self.root/'candidate.bin'
        self.data = b'abcd'*32
        self.logical.write_bytes(self.data)
        self.vendor.write_bytes(example(b'EBINCEP2', tag=crc(self.data.ljust(512,b'\0')), padding=384))

    def test_compare_does_not_change_raw_equality(self):
        report = compare_sources(self.vendor, self.logical, left_member='m001')
        self.assertFalse(report['identical'])
        check = report['left_tags_against_right']
        self.assertEqual((check['status'], check['result'], check['matching_sectors'], check['zero_bytes_added']),
                         ('hypothesis', 'match', 1, 384))
        self.assertEqual(check['tags_sha256'], check['predicted_tags_sha256'])
        self.logical.write_bytes(self.data+bytes(383)+b'x')
        other = compare_sources(self.logical, self.vendor, right_member='m001')['right_tags_against_left']
        self.assertEqual((other['result'], other['first_mismatches'], other['zero_bytes_added']),
                         ('mismatch', [0], 0))
        self.logical.write_bytes(self.data[:-1])
        bad = compare_sources(self.vendor, self.logical, left_member='m001')['left_tags_against_right']
        self.assertEqual(bad['result'], 'size_mismatch')
        self.assertNotIn('matching_sectors', bad)

    def test_detached_result_retains_hypothesis_and_source_checks(self):
        source = digest(self.vendor.read_bytes())
        for size in (128, 512, 127):
            self.logical.write_bytes(self.data.ljust(512,b'y')[:size])
            result = Extractor(self.root/'work', dict(decoded=self.logical, decode_member='m001')).run(self.vendor)
            self.assertFalse(result['modules'])
            verify_artifact_bytes(result, source)
            rows = artifact_records(result, artifact_coverage(result, ()), ())
            verify_records(rows, {}, source)
            check = rows[-1]['sector_tag_comparison']
            self.assertEqual(check['result'], {128:'match', 512:'mismatch', 127:'size_mismatch'}[size])
            check['result'] = 'match' if size != 128 else 'mismatch'
            self.assertRaises(ValueError, verify_records, rows, {}, source)
            result['artifacts'][-1]['sector_tag_comparison'] = check
            self.assertRaises(ValueError, verify_artifact_bytes, result, source)

    def test_bad_table_and_truncation_of_diagnostics(self):
        self.assertEqual(crc(bytes(512)), 0x1634)
        self.assertEqual(binascii.crc_hqx(bytes(512), 0xffff), 0x1634)
        tags = struct.pack('<I', 0x1634)*23
        entry = dict(declared_length=512*23, tags_sha256=digest(tags), tag_max=0x1634, sector_count=23)
        sample = Section('hynix_eksschep', 'f'*64, 'hynix_sectors', 0, {}, entry, tags)
        data = bytes(512)+b'x'*(512*22)
        row = compare_sector_tags(data, sample)
        self.assertEqual(row['matching_sectors'], 1)
        self.assertEqual(row['first_mismatches'], list(range(1,9)))
        verify_comparison(row, dict(size=len(data)), entry)
        self.assertRaises(ValueError, compare_sector_tags, data, replace(sample,tags=tags[:-1]))
        self.assertIsNone(compare_sector_tags(data, replace(sample,descriptor=dict(entry, tag_max=65536))))

    def test_one_unrelated_tag_collision_does_not_hide_repeated_padding(self):
        ref = b''.join(bytes([n])*16 for n in range(32))
        rows, data = [], bytearray()
        for i in range(4):
            start = len(data)
            other = bytes([i+48])*512
            data += ref+other+other[:480]+ref[480:]+struct.pack('<3I', 100, 100 if i == 0 else 10+i, 20+i)
            rows.append(dict(offset=start, size=len(data)-start, data_offset=start, tags_offset=len(data)-12,
                             sector_count=3, tag_max=100, padding_bytes=32))
        observed = _padding_evidence(data, rows)
        self.assertEqual((observed['common_sector_copies'], observed['common_sector_tag_collisions']), (4,1))
        data[512:528] = ref[:16]
        self.assertEqual(_padding_evidence(data, rows), {})
