"""Known quantities are transport units and offsets. These samples contain no code."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from atlas_re.decoders.samsung_meta import _size, parse
from atlas_re.scan import inspect_source


def example(version):
    data = bytearray(0x20000)
    header = 0x800 if version == 1 else 0x3000
    data[header:header+40] = b'FW_IMAGE_META_SIGNATURE_________TEST0102'
    if version == 1:
        data[header+40] = 0x31
    else:
        struct.pack_into('<II', data, header+40, 0x4021, version)
    table = header + (44 if version == 1 else 48)
    first, second = ((0x3800, 0x400) if version == 4 else (28, 2))
    rows = [(0x20, 0), (0x20, 0x18000), (first, 0x4000), (second, 0x7800 if version == 4 else 0x8000)]
    for i, (n, offset) in enumerate(rows):
        address = 0x100000 + (i*0x8000)
        if version == 1:
            struct.pack_into('<4I', data, table+16*i, address, n, 1, offset//0x4000)
        else:
            struct.pack_into('<5I', data, table+20*i, address, n, 4 if i < 2 else 1,
                             offset//0x4000+3 if i else 0, offset)
        if offset:
            data[offset] = i
    return data, table


def secondary():
    data, table = example(3)
    data.extend(bytes(0x240000-len(data)))
    # Two pairs of pages and one extra page end at the last descriptor.
    struct.pack_into('<2I', data, table+20+12, 11, 0x20000)
    for pos, slot in ((0x3200, 6), (0x3300, 8)):
        struct.pack_into('<4I3H', data, pos, 0x4000, 0, (slot-3)*0x4000, 32, 2, slot, slot+1)
    struct.pack_into('<5I', data, 0x31c0, 0, 32, 1, 10, 0x1c000)
    return data


class MetaTests(unittest.TestCase):
    def test_secondary_preserves_each_slot_and_its_source_position(self):
        data = secondary()
        layout = parse(data)
        layout.check(len(data))
        first, second, extra = layout.banks[-4:-1]
        self.assertEqual([(b.offset, b.size) for b in (first, second, extra)],
                         [(0xc000, 0x8000), (0x14000, 0x8000), (0x1c000, 0x4000)])
        self.assertEqual([p.tag for p in first.parts+second.parts], [6, 7, 8, 9])
        self.assertEqual(first.directory_entry(data)['parts'][0]['table_offset'], 0x3212)
        self.assertEqual(extra.table_offset, 0x31c0)
        self.assertTrue(all(b.transport_address is None and not b.candidate for b in (first, second, extra)))
        for pos in (0x31c0, 0x31c4, 0x31c8, 0x31cc, 0x31d0,
                    0x3200, 0x3208, 0x3210, 0x3212, 0x3214, 0x330c, 0x3310, 0x3314, 0x3316):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                bad = data.copy()
                bad[pos] ^= 1
                parse(bad)

    def test_only_a_complete_shared_trailer_extends_the_embedded_boundary(self):
        data = secondary()
        marker = hashlib.sha256(data[0x204000:]).hexdigest()
        with patch('atlas_re.decoders.samsung_meta._V3_TRAILER', marker):
            self.assertEqual(_size(b'abc'+data+b'tail', 3), len(data))
            self.assertEqual(_size(data[:-1], 0), 0x24000)
            data[-1] ^= 1
            self.assertEqual(_size(data, 0), 0x24000)

    def test_header_units_and_mixed_directory(self):
        for version in (1, 2, 3, 4):
            data, at = example(version)
            layout = parse(data)
            layout.check(len(data))
            self.assertEqual(layout.container, f'samsung_meta_v{version}')
            self.assertEqual([(b.offset, b.size) for b in layout.banks],
                             [(0x4000, 0x3800), (0x7800 if version == 4 else 0x8000, 0x400), (0x18000, 0x4000)])
            self.assertEqual(layout.banks[-1].table_offset, at+(16 if version == 1 else 20))
            self.assertEqual(layout.banks[0].transport_address, 0x110000)
            self.assertFalse(any(b.candidate for b in layout.banks))
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)/'opaque.bin'
            path.write_bytes(data)
            report = inspect_source(path, {})
            self.assertFalse(report['candidates'])
            self.assertEqual(report['artifacts'][0]['directory'][0]['offset'], 0x4000)
            self.assertEqual(len(report['targets']), 3)

    def test_row_units_alignment_and_bounds_are_independent(self):
        self.assertIsNone(parse(b'not a package'))
        for version in (1, 2, 3, 4):
            data, at = example(version)
            step = 16 if version == 1 else 20
            positions = [at-1 if version != 1 else at-4, at+4, at+2*step+8, at+3*step+12]
            if version != 1:
                positions.extend([at+step+16, at+3*step+16])
            if version < 3:
                positions.append(0x7fff)
            for pos in positions:
                bad = data.copy()
                bad[pos] ^= 1
                with self.subTest(version=version, pos=pos), self.assertRaises(ValueError):
                    parse(bad)
            with self.assertRaises(ValueError):
                parse(data[:0x10000])
            with self.assertRaises(ValueError):
                parse(data[:-1])
            bad = data.copy()
            bad[at+3*step:at+4*step] = bad[at+2*step:at+3*step]
            with self.assertRaises(ValueError):
                parse(bad)
