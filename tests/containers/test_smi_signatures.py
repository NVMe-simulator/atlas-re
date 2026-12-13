"""SM2267XT/SM2269XT discontiguous messages and SM2268XT signed directory variants."""
from copy import deepcopy
from pathlib import Path
import struct
import tempfile
import unittest

from atlas_re.dossier.artifacts import verify_artifact_bytes, verify_records
from atlas_re.common import digest, read_json
from atlas_re.scan import inspect_source, scan
from atlas_re.triage import Extractor
from smi_signed_fixtures import css, rsa3
from support import validate_schema
from decoders.test_envelopes import cl4
from decoders.test_smi_stored import entry


def sm2269():
    data = bytearray(0xc000)
    struct.pack_into('<5I', data, 0, 0, 0xa1, 0, 0, 0x126f)
    data[0x3f0:0x400] = b'SM2269XTCSSHEAD\0'
    data[0x800:0x810] = b'69AABOOTSVN00000'
    struct.pack_into('<I', data, 0x850, 0xbba0ffee)
    for i, row in enumerate(((3, 0x870, 0x4000), (5, 0x8000, 0x4000), (0x100, 0x400, 0x400))):
        entry(data, 0x290+48*i, *row)
    return css(data)


def sm2268(mirror=False):
    data = bytearray(0xc000)
    data[0xf4:0x100] = b'SM2268XTHEAD'
    data[0x1c0:0x4fc] = b'\xff'*0x33c
    for i, row in enumerate(((0x100, 0x800, 0x800), (3, 0x1000, 0x2000), (5, 0x8000, 0x4000))):
        entry(data, 0x100+64*i, *row, 'sha384')
    if mirror:
        data[:8] = b'nvm \0\x08\0\0'
        data[0x20:0x24] = b'RSA3'
        tag = b"Don't_Start_Now_SsdBinTagNVMe"
        data[0x40:0x40+len(tag)] = tag
        data[-8] = 4  # digest mismatch on stored main bank
        data.extend(data[:0x4fc]+bytes(0x18000-0x4fc))
        rsa3(data, 0xc000)
    return rsa3(data)


class SMISignatureTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.input = self.root/'update.bin'

    def inspect(self, data):
        self.input.write_bytes(data)
        return inspect_source(str(self.input), {})

    def assert_rejected(self, data, *positions):
        for pos in positions:
            bad = data.copy()
            bad[pos] ^= 1
            with self.subTest(offset=pos):
                doc = self.inspect(bad)
                self.assertFalse(doc['candidates'])
                self.assertNotIn('signed_ranges', doc)
                self.assertEqual(len(doc['artifacts']), 1)
                self.assertEqual(doc['artifacts'][0]['extraction_issues'][0]['reason'], 'integrity_failure')

    def test_sm2269_header_and_body_integrity_are_independent(self):
        data = sm2269()
        row, = self.inspect(data)['signed_ranges']
        self.assertEqual(row['span_sha256'], digest(data[:128]+data[0x284:1024]))
        self.assert_rejected(data, 0x1c, 0x80, 0x180, 0x184, 0x288, 0x2a0)
        data[-1] ^= 1
        doc = self.inspect(data)
        self.assertEqual(doc['signed_ranges'], [row])
        self.assertEqual(doc['artifacts'][0]['extraction_issues'], [{'reason':'reference_mismatch'}])
        self.assertFalse(doc['candidates'])

    def test_cl4_dual_signed_headers_and_excluded_field(self):
        data = cl4()+bytes(0xc000)+cl4()
        first, second = self.inspect(data)['signed_ranges']
        self.assertEqual(first['span_sha256'], second['span_sha256'])
        self.assertEqual(second['signature_offset'], 0x140184)
        for pos in (0x2c0, 0x2d3, 0x1402ca):
            data[pos] ^= 1
        self.assertEqual(self.inspect(data)['signed_ranges'], [first, second])
        self.assert_rejected(data, 0x184, 0x2bf, 0x2d4, 0x14003d, 0x140184, 0x1402d4)

    def test_portable_and_source_checks_use_the_full_segment_recipe(self):
        data = cl4()
        self.input.write_bytes(data)
        triage = Extractor(self.root/'verify', {}).run(self.input)
        verify_artifact_bytes(triage, digest(data))
        triage['artifacts'][0]['signed_ranges'][0]['segments'][2]['fill'] = 1
        self.assertRaises(ValueError, verify_artifact_bytes, triage, digest(data))
        out = self.root/'dossier'
        scan(str(self.input), out, {})
        doc = read_json(out/'simulator.json')
        validate_schema('simulator', doc)
        base = doc['coverage']['artifacts']
        self.assertEqual(base[1]['size'], 0x12ffe0)
        verify_records(base, {}, digest(data))
        for pos, key, value in ((0,'offset',False), (1,'size',64), (2,'fill',0), (3,'offset',0x2c0)):
            bad = deepcopy(base)
            bad[0]['signed_ranges'][0]['segments'][pos][key] = value
            self.assertRaisesRegex(ValueError, 'signature coordinates', verify_records, bad, {}, digest(data))

    def test_sm2268_independent_mirror_keys_and_unsigned_variant(self):
        data = sm2268(True)
        first, second = self.inspect(data)['signed_ranges']
        self.assertEqual(first['span_sha256'], digest(data[:0x4fc]))
        self.assertEqual(first['span_sha256'], second['span_sha256'])
        self.assertNotEqual(first['key_record_sha256'], second['key_record_sha256'])
        self.assert_rejected(data, 0x4fc, 0x680, 0xc67c, 0xc7ff)
        unsigned = sm2268()
        one, = self.inspect(unsigned)['signed_ranges']
        self.assertEqual(one['algorithm'], 'RSA-PKCS1v15-SHA384')
        self.assert_rejected(unsigned, 0x30, 0x67c, 0x680)
        unsigned[0x4fc:0x800] = b'\xff'*0x304
        report = self.inspect(unsigned)
        self.assertNotIn('signed_ranges', report)
        self.assertEqual(report['artifacts'][0]['container'], 'sha384_directory')

    def test_signature_does_not_authorize_an_edited_cached_directory(self):
        for data, field in ((sm2269(), 'reference_hash'), (sm2268(), 'sha384'), (cl4(), 'table_offset')):
            with self.subTest(field=field):
                self.input.write_bytes(data)
                triage = Extractor(self.root/field, {}).run(self.input)
                verify_artifact_bytes(triage, digest(data))
                row = triage['artifacts'][0]['directory'][0]
                row[field] = 8 if field == 'table_offset' else '0'*len(row[field])
                self.assertRaisesRegex(ValueError, 'directory differs', verify_artifact_bytes, triage, digest(data))
