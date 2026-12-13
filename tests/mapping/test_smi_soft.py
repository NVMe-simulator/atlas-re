"""Synthetic soft-decode placements, including a different pair of VAs."""
import struct
import unittest

from atlas_re.mapping.smi_soft import error_pages, library, linked_reset, paired_pages
from atlas_re.mapping.standalone_arm import linked_banks
from decoders.test_micron_program import lit
from mapping.test_smi_tagged import direct_calls, word

BASE = 0x10320000
PUSH_RETURN = bytes.fromhex('10b510bd')


def jump(data, pos, addr):
    struct.pack_into('<II', data, pos, 0xf000f8df, addr+1)


def lib(base, size):
    body = bytearray(size)
    jump(body, 0, 0x100)
    jump(body, 8, 0x120)
    body[16:20] = PUSH_RETURN
    direct_calls(body, base, 8)
    body[0x900:0x910] = b'SDflowAPIF1234H9'
    for i, delta in enumerate([0, 16, 20, 36]):
        lit(body, 0x100+i*4, 0x200+i*4, base+0x900+delta)
    return body


def bank(peer, size, base, count=32):
    data = bytearray(size)
    for i in range(count):
        jump(data, 8*i, 0x200+i*4)
        peer[0x200+i*4:0x204+i*4] = PUSH_RETURN
    for pos in (0x300, 0x320, 0x340):
        data[pos:pos+4] = PUSH_RETURN
    direct_calls(data, base, 8)
    return data


class SoftDecode(unittest.TestCase):
    def test_numeric_pointer_to_one_string_alone_is_insufficient(self):
        data = lib(BASE, 0x1fec)
        self.assertEqual(library(data)['base'], BASE)
        for pos in (0x900, 0x100, 0x204, 0x208, 0x20c, 0, 17):
            changed = data.copy()
            changed[pos] ^= 0x42
            self.assertIsNone(library(changed), hex(pos))

    def test_adjacent_reset_requires_dispatch_and_veneer_targets(self):
        resident, boot = bytearray(4096), bytearray(4096)
        body = bank(resident, 0x1ff0, BASE)
        overlay = bytearray(8192)
        word(overlay, 8, BASE+0x301)
        jump(overlay, 0x200, BASE+0x320)
        jump(overlay, 0x208, BASE+0x340)
        jump(boot, 0x80, BASE+0x2010)
        self.assertEqual(linked_banks(overlay, body)['base'], BASE)
        data = overlay+body+b' Reset code Tag '+lib(BASE+0x2000, 0x1fec)+b' Soft Decode Lib Tag'
        def pages():
            return [c['base'] for _, _, c in paired_pages(data, len(overlay), boot, resident, [(0, len(overlay), {})])]
        self.assertEqual(pages(), [BASE, BASE+0x2000])
        data[8] ^= 0x10
        self.assertEqual(pages(), [BASE+0x2000])
        data[8] ^= 0x10
        data[0x208] ^= 4
        self.assertIsNone(linked_reset(data[:8192], body))
        self.assertEqual(pages(), [BASE+0x2000])
        data[-1] ^= 1
        self.assertFalse(pages())

    def test_two_error_regions_require_separate_peers(self):
        resident, boot = bytearray(4096), bytearray(4096)
        first = bank(resident, 0x2000, BASE+0x2c00, 16)
        second = bank(boot, 0x2000, BASE+0x4c00, 16)
        for i in range(2):
            jump(boot, i*8, BASE+0x800+4*i)
            jump(boot, 24+i*8, BASE+0x4f00+32*i)
            jump(resident, i*8, BASE+0x2f00+32*i)
        table = bytes.fromhex('00000000004000000000004000000000004000000000b400')
        second[0x900:0x900+len(table)] = table
        lit(second, 0x180, 0x200, BASE+0x5500)
        word(boot, 0x80, BASE+0x5500)
        data = (lib(BASE, 0x20f0)+b'Soft Dec Lib Tag'+bytes(0xaf0)+b'Soft Dec Glo Tag'
                +first+second+b'ErrHdlCore1Tag  ')
        def pages():
            return [c['base'] for _, _, c in error_pages(data, 0, boot, resident)]
        self.assertEqual(pages(), [BASE, BASE+0x2c00, BASE+0x4c00])
        resident[0] = 0
        self.assertEqual(pages(), [BASE, BASE+0x4c00])
        boot[0x80] ^= 1
        self.assertEqual(pages(), [BASE])
