from copy import deepcopy
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from atlas_re.dossier.artifacts import verify_artifact_bytes, verify_records
from atlas_re.containers.cabinet import checksum, stored_cabinet
from atlas_re.common import IntegrityError, digest, read_json
from atlas_re.dossier.coordinates import locations, resolve
from atlas_re.scan import inspect_source, scan
from atlas_re.triage import Extractor
from support import validate_schema


def cabinet(members, length=17, *, checks=True):
    """Emit an uncompressed folder, with arbitrary splits inside files."""
    stream = bytearray()
    headers = bytearray()
    for name, body in members:
        headers.extend(struct.pack('<II4H', len(body), len(stream), 0, 0, 0, 128)+name.encode()+b'\0')
        stream.extend(body)
    records = bytearray()
    for at in range(0, len(stream), length):
        chunk = stream[at:at+length]
        raw = struct.pack('<HH', len(chunk), len(chunk))+chunk
        # The final bytes occupy the low lanes in reverse order.
        end = len(raw)//4*4
        acc = 0
        for offset in range(0, end, 4):
            acc ^= int.from_bytes(raw[offset:offset+4], 'little')
        for i, v in enumerate(reversed(raw[end:])):
            acc ^= v << (8*i)
        records.extend(struct.pack('<I', acc if checks else 0)+raw)
    first = 44+len(headers)
    header = struct.pack('<4s5I2B5HIHH', b'MSCF', 0, first+len(records), 0, 44, 0,
                         3, 1, 1, len(members), 0, 0, 0, first, (len(stream)+length-1)//length, 0)
    return bytes(header+headers+records)


class CabinetTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src = self.root/'update.cab'
        self.payload = bytes(range(57))
        self.raw = cabinet([('one.bin', self.payload), ('two.bin', self.payload),
                            ('пример.txt', b'abc'), ('three.bin', b'different')])
        self.src.write_bytes(self.raw)

    def test_uncompressed_files_need_no_archiver_and_appear_in_the_published_schema(self):
        with patch.object(Extractor, 'sevenzip', side_effect=AssertionError('unexpected archiver')):
            report = inspect_source(self.src, {})
            out = self.root/'detached'
            scan(self.src, out, {})
        index = read_json(out/'simulator.json')
        validate_schema('simulator', index)
        top = report['artifacts'][0]
        self.assertEqual(top['transport_metadata'], dict(cab_block_count=8, cab_checksum_count=8))
        self.assertEqual(top['container'], 'cab')
        self.assertEqual(top['member_aliases'][0]['method'], 'cab_stored')
        self.assertEqual(index['coverage']['artifacts'][1]['location'], report['artifacts'][1]['location'])
        cab = stored_cabinet(self.raw)
        self.assertEqual(cab.members[2].name, 'пример.txt')
        self.assertEqual(cab.members[2].read(self.raw), b'abc')
        self.assertEqual(cab.members[3].read(self.raw), b'different')

    def test_all_bytes_roundtrip_in_both_aliases_and_headers_have_no_logical_address(self):
        report = inspect_source(self.src, {})
        artifacts = report['artifacts']
        main = next(r for r in artifacts if r['name'] == 'one.bin')
        alias, = artifacts[0]['member_aliases']
        mid = main['id']
        index = dict(coverage=dict(artifacts=artifacts), modules={mid: dict(sha256=main['sha256'],
                     backed=[dict(va=0x1000, file_offset=0, size=len(self.payload))])})
        for row in (main, alias):
            loc = row['location']
            self.assertEqual(loc['kind'], 'parent_file_segments')
            for seg in loc['segments']:
                for delta in range(seg['size']):
                    logical = seg['file_offset']+delta
                    physical = seg['parent_file_offset']+delta
                    self.assertEqual(self.payload[logical], self.raw[physical])
                    members, vas = resolve(index, 'm000', physical)
                    self.assertEqual(vas, [(mid, 0x1000+logical)])
                    self.assertEqual(members[1]['alias'], row is alias)
                    if row is main:
                        self.assertEqual(locations(index, mid, 0x1000+logical)[-1]['file_offset'], physical)
        for seg in main['location']['segments'][1:]:
            for n in range(1, 9):
                self.assertEqual(resolve(index, 'm000', seg['parent_file_offset']-n)[1], [])

    def test_source_hash_and_segment_proofs_are_checked_separately(self):
        triage = Extractor(self.root/'work', {}).run(self.src)
        verify_artifact_bytes(triage, digest(self.raw))
        top = triage['artifacts'][0]
        alias, = top['member_aliases']
        alias['segments'] = triage['artifacts'][1]['segments']
        self.assertRaisesRegex(ValueError, 'CAB member', verify_artifact_bytes, triage, digest(self.raw))
        records = inspect_source(self.src, {})['artifacts']
        for field in ('file_offset', 'parent_file_offset', 'size'):
            rows = deepcopy(records)
            rows[1]['location']['segments'][1][field] += 1
            self.assertRaises(ValueError, verify_records, rows, {}, digest(self.raw))
        rows = deepcopy(records)
        rows[0]['transport_metadata']['cab_checksum_count'] += 1
        self.assertRaises(ValueError, verify_records, rows, {}, digest(self.raw))

    def test_rejects_bad_checksum_bad_spans_and_overlap_without_falling_back(self):
        bad = bytearray(self.raw)
        bad[-1] ^= 1
        self.assertRaises(IntegrityError, stored_cabinet, bad)
        self.src.write_bytes(bad)
        with patch.object(Extractor, 'sevenzip', side_effect=AssertionError('unexpected recovery')):
            report = inspect_source(self.src, {})
        self.assertFalse(report['candidates'])
        self.assertEqual(report['targets'][0]['needs'], 'integrity')
        for offset, value in ((36, 1), (44, len(self.raw)), (44+4, len(self.raw)), (44+16+8+4, 1)):
            data = bytearray(self.raw)
            struct.pack_into('<I', data, offset, value)
            self.assertRaises(ValueError, stored_cabinet, data)

    def test_zero_checksums_are_unverified_and_unsupported_compression_is_deferred(self):
        self.assertEqual(checksum(bytes.fromhex('aabbccdd010203')), 0xddccbbaa ^ 0x010203)
        raw = cabinet([('f', b'a'*50)], checks=False)
        self.assertEqual(stored_cabinet(raw).checksums, 0)
        compressed = bytearray(raw)
        compressed[42] = 1
        self.assertIsNone(stored_cabinet(compressed))
        self.assertRaises(ValueError, stored_cabinet, cabinet([('../escape', b'data')]))
