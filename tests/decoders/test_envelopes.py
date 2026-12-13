"""Synthetic directories for opaque transports. Recognition is separate from loading."""
from pathlib import Path
import random
import struct
import tempfile
import unittest

from atlas_re.dossier.artifacts import verify_artifact_bytes
from atlas_re.common import digest
from atlas_re.decoders import Bank, Format, Framing, Layout, Registry
from atlas_re.decoders.envelopes import CL4, OPAQUE_FOOTER, PS13
from atlas_re.triage import Extractor
from smi_signed_fixtures import css


def ps13():
    raw = bytearray(32*512)
    raw[:7] = b'PS\x13\x95K0D'
    raw[120:124] = (len(raw)//256).to_bytes(4, 'big')
    raw[510:514] = b'\x55\xaaID'
    struct.pack_into('<256H', raw, 0x600, *range(256))
    for at, tag, size, start in ((0x80, 0x81, 8, 1), (0xa0, 0x10, 4, 9), (0xc0, 0x21, 7, 13)):
        name = b'EDBK0D0A0001' if at == 0xa0 else b'EDFK0D0A0001'
        struct.pack_into('>16sII', raw, at, name, tag << 24 | size, start)
    raw[20*512:] = b'\xff'*(12*512)
    return raw


def cl4():
    raw = bytearray(0x134000)
    struct.pack_into('<7I', raw, 0, 0, 4096, 0, 0x20344c43, 0x1e95, 0x20200827, len(raw)//4)
    struct.pack_into('<4I', raw, 0x290, 5, 0x4000, 0x12ffe0, 0xffffffff)
    raw[0x2c0:0x2d4] = bytes(range(20))
    raw[0x360:0x36d] = b'SsdBinTagNVMe'
    raw[0x400:0x3ff0] = b'\xff'*0x3bf0
    raw[0x3ff0:0x4000] = b'SM2267XTCSSHEAD\x01'
    return css(raw, cl4=True)


def footer_image():
    rng = random.Random(7)
    return rng.randbytes(16*4096 + 256) + bytes(256) + rng.randbytes(16) + bytes(4096-528)


class EnvelopeTests(unittest.TestCase):
    def test_sparse_footer_offsets_and_rejection(self):
        image = footer_image()
        layout = OPAQUE_FOOTER.parse(image)
        end = len(image) - 4096
        self.assertEqual([(b.offset, b.size) for b in layout.banks], [(0, end), (end, 256), (end+512, 16)])
        self.assertFalse(layout.directory)
        for invalid in [image[1:], image[4096:], image[:-1]+b'!', image[:end]+bytes(4096),
                        bytes(4096)+image[4096:], image[:end+256]+b'!'+image[end+257:],
                        image[:end+512]+bytes(16)+image[end+528:],
                        (bytes(range(256))*16)+image[4096:]]:
            self.assertIsNone(OPAQUE_FOOTER.parse(invalid))

    def test_fallback_is_last_and_only_supports_file_coordinates(self):
        image = footer_image()
        basic = Layout('basic', (Bank(0, 256, 'record.bin'),))
        normal = Format('normal', lambda b: basic if b == image else None)
        registry = Registry(formats=(OPAQUE_FOOTER, normal))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'input'
            path.write_bytes(image)
            ext = Extractor(Path(tmp)/'run', {}, decoders=registry)
            ext.extract(path)
            self.assertEqual(ext.records[0]['container'], 'basic')
            self.assertEqual(len(ext.records), 2)
        with self.assertRaises(ValueError):
            Registry(formats=(Format('weak', bytes, (Framing(b'TEST', 0, len),), fallback=True),))
        for hint in (dict(autodetect=True), dict(transport_address=0), dict(candidate={'isa':'ARM'})):
            layout = Layout('test', (Bank(0, 256, 'record.bin', **hint),))
            reader = Format('weak', lambda b: layout, fallback=True)
            with self.assertRaisesRegex(ValueError, 'unplaced'):
                Registry(formats=(reader,)).identify(image, fallback=True)

    def assert_rejects(self, fmt, image, offsets):
        self.assertIsNone(fmt.parse(bytes(1024)))
        for pos in offsets:
            with self.subTest(pos=pos, fmt=fmt.id), self.assertRaises(ValueError):
                bad = image.copy()
                bad[pos] ^= 1
                fmt.parse(bad)
        self.assertRaises(ValueError, fmt.parse, image[:-1])

    def test_ps13_checks_names_and_adjacent_sector_extents(self):
        image = ps13()
        layout = PS13.parse(image)
        self.assertEqual([(b.offset//512, b.size//512) for b in layout.banks], [(1, 8), (9, 4), (13, 7)])
        self.assert_rejects(PS13, image, [120, 0x80, 0x93, 0xa2, 0xb7, 0xd0, 0xd7, 0xdb, 510, 513, 0x600, -1])

    def test_cl4_dual_header_and_alignment_gap(self):
        first = cl4()
        self.assertEqual(CL4.parse(first).banks[0].size, 0x12ffe0)
        double = first + bytes(0xc000) + first
        self.assertEqual([b.offset for b in CL4.parse(double).banks], [0x4000, 0x144000])
        self.assert_rejects(CL4, double, [4, 24, 0x290, 0x298, 0x360, 0x500, 0x3ff0, 0x133fff,
                                         0x134001, 0x14000c, 0x140018, 0x143fff, 0x273fe0])

    def test_recognized_envelopes_remain_unmapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for image, fmt in ((ps13(), PS13), (cl4(), CL4), (footer_image(), OPAQUE_FOOTER)):
                source = directory/(fmt.id+'.bin')
                source.write_bytes(image)
                triage = Extractor(directory/fmt.id, {}).run(source)
                expected = 'representation_unresolved' if fmt.fallback else 'package_format_unresolved'
                self.assertEqual(triage['status'], expected)
                self.assertFalse(triage['modules'])
                self.assertEqual(triage['artifacts'][0]['container'], fmt.id)
                self.assertEqual({a['method'] for a in triage['artifacts'][1:]}, {'untested_span'})
                verify_artifact_bytes(triage, digest(image))
