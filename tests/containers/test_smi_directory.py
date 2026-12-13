"""Synthetic SMI transport tests. The table and an inferred bank layout are independent."""
from copy import deepcopy
import hashlib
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
from decoders.test_vendor_formats import sm2508


def artificial(table='css', *, empty=False, tags=(3, 4, 5, 6), trailer=b'', controller=False):
    if table == 'sm2508':
        image = bytearray(2048)
        struct.pack_into('<11I', image, 0, 0, 512, 131072, 0, 0x1344, 0x20220330, 0, 96, 96, 1, 0x2508)
        pos, stride, algorithm = 256, 64, hashlib.sha384
        image[512:1216] = b'\xff'*704
        tags = (256, 3, 4, 5)
    else:
        pos, stride, algorithm = 656, 48, hashlib.sha256
        image = bytearray(16384 if table == 'sm2263' else 1024)
        image[pos:] = b'\xff'*(len(image)-pos)
        struct.pack_into('<3I', image, 28, 64, 64, 1)
        if table == 'sm2263':
            struct.pack_into('<7I', image, 0, 0, 4096, 0, 0, 0x1cc1, 0x20190528, 4224)
            image[-16:] = b'SM2263XTCSSHEAD\x01'
            tags = (5,)
        else:
            struct.pack_into('<7I', image, 0, 6, 161, 65536, 0x10000000,
                             0x8086 if empty else 0x126f, 0x20141203, 256)
    for tag in tags:
        raw = sm2508() if controller and tag == 5 else bytearray([tag & 255])*512
        padding = 80 if table == 'sm2508' and tag == 3 else 0
        if padding:
            raw[-padding:] = bytes(padding)
        struct.pack_into('<4I', image, pos, tag, len(image), len(raw), 0xffffffff)
        image[pos+16:pos+stride] = algorithm(raw[:len(raw)-padding]).digest()
        image.extend(raw)
        pos += stride
    image.extend(trailer)
    return image if empty else (rsa3 if table == 'sm2508' else css)(image)


class SMIDirectoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root/'image.bin'

    def inspect(self, data):
        self.source.write_bytes(data)
        return inspect_source(str(self.source), {})

    def test_exact_verified_framing_keeps_bank_candidates(self):
        image = artificial('sm2508', controller=True)
        for prefix in (b'', b'outside', bytes(512)):
            doc = self.inspect(prefix+image+(b'unrelated' if prefix else b''))
            self.assertEqual(len(doc['candidates']), 2)
            member, = [r for r in doc['artifacts'] if r['sha256'] == digest(image)]
            self.assertEqual(member['container'], 'smi_paired_arm')
            self.assertEqual(member['transport_metadata']['payload_sha384_count'], 4)
            self.assertEqual(len(member['signed_ranges']), 1)
            boot = member['transport_regions'][2]
            self.assertEqual(boot['size'], 512)
            self.assertEqual(boot['checksum_size'], 432)
            if prefix:
                self.assertEqual(member['location']['parent_file_offset'], len(prefix))

    def test_corruption_rejects_the_whole_object_even_in_a_wrapper(self):
        image = artificial('sm2508', controller=True)
        for pos in (28, 0x100, 0x180, 0x1c4, 0x1c8, 0x1ca, 0x1d0, 0x500, 0x7ff, 2048, 3071, 3072, len(image)-28):
            damaged = image.copy()
            damaged[pos] ^= 1
            for prefix in (b'', b'outside'):
                with self.subTest(pos=pos, embedded=bool(prefix)):
                    doc = self.inspect(prefix+damaged)
                    self.assertFalse(doc['candidates'])
                    root, = doc['artifacts']
                    self.assertEqual(root['extraction_issues'][0]['reason'], 'integrity_failure')

    def test_empty_keys_are_distinct_from_missing_or_corrupted_signatures(self):
        for kind in ('sm2263', 'css'):
            unsigned = artificial(kind, empty=True)
            result = self.inspect(unsigned)['artifacts'][0]
            self.assertEqual(result['transport_metadata']['smi_key'], 'empty')
            self.assertNotIn('signed_ranges', result)
            unsigned[0x280] = 4
            self.assertIn('extraction_issues', self.inspect(unsigned)['artifacts'][0])
            signed = artificial(kind)
            self.assertEqual(len(self.inspect(signed)['signed_ranges']), 1)
            signed[0x100] ^= 1
            self.assertIn('extraction_issues', self.inspect(signed)['artifacts'][0])
        signed = artificial()
        signed[0x80:0x284] = bytes(516)
        self.assertIn('extraction_issues', self.inspect(signed)['artifacts'][0])

    def test_optional_trailer_must_match_the_observed_shape(self):
        for tags, tail in (((3, 4, 5, 6), bytes(range(32))+bytes(992)),
                           ((256, 3, 4, 5, 11, 12), bytes(0x9000)+b'\xff'*0xf000)):
            data = artificial(tags=tags, trailer=tail)
            doc = self.inspect(b'prefix'+data+b'outside')
            item, = (r for r in doc['artifacts'] if r['sha256'] == digest(data))
            self.assertEqual(item['transport_regions'][-1]['size'], len(tail))
            self.assertEqual(item['transport_regions'][-1]['kind'], 'trailer')
            data[-1] ^= 1
            self.assertIn('extraction_issues', self.inspect(data)['artifacts'][0])

    def test_literal_inside_controller_program_is_not_a_second_directory(self):
        image = artificial('sm2263')
        image[-16:] = image[0x3ff0:0x4000]
        image[0x2a0:0x2c0] = hashlib.sha256(image[0x4000:]).digest()
        css(image)
        doc = self.inspect(b'prefix'+image+b'outside')
        item, = (r for r in doc['artifacts'] if r['sha256'] == digest(image))
        self.assertEqual(item['location']['parent_file_offset'], 6)

    def test_invalid_length_flags_or_order_even_if_signed(self):
        for pos, value in ((0x294, 1028), (0x298, 256), (0x29c, 1), (0x2c0, 3), (0x3fc, 0)):
            image = artificial()
            struct.pack_into('<I', image, pos, value)
            self.assertIn('extraction_issues', self.inspect(css(image))['artifacts'][0])

    def test_portable_and_source_checks(self):
        image = artificial('sm2508')
        self.source.write_bytes(image)
        triage = Extractor(self.root/'verify', {}).run(self.source)
        verify_artifact_bytes(triage, digest(image))
        triage['artifacts'][0]['transport_regions'][2]['checksum'] = 'sha384:'+96*'0'
        self.assertRaises(ValueError, verify_artifact_bytes, triage, digest(image))
        out = self.root/'dossier'
        scan(str(self.source), out, {})
        doc = read_json(out/'simulator.json')
        validate_schema('simulator', doc)
        base = doc['coverage']['artifacts']
        verify_records(base, {}, digest(image))
        for key, value in (('checksum_size', 512), ('checksum', 'sha256:'+64*'0'),
                           ('member', 'tag_4'), ('table_offset', 512)):
            bad = deepcopy(base)
            bad[0]['transport_regions'][2][key] = value
            self.assertRaises(ValueError, verify_records, bad, {}, digest(image))
        for key, value in (('smi_table', 'css'), ('smi_key', 'empty'), ('payload_sha384_count', 3)):
            bad = deepcopy(base)
            bad[0]['transport_metadata'][key] = value
            self.assertRaises(ValueError, verify_records, bad, {}, digest(image))
