"""A small synthetic loader with two independent copies of its descriptor."""
import struct
import unittest

from atlas_re.decoders.pm9b1 import parse


def header(tag, *values):
    return struct.pack('<8I', tag, *values, (tag+sum(values)) & 0xffffffff)


def image():
    base = 0x100000
    result = bytearray(0x8000)
    result[:32] = header(0x2005a, len(result)-32, 0x6fff, 32, 0, 0, 0x6f00)
    result[32:36] = b'[\0\0\0'
    result[44:48] = b'\x4d\x14\0\0'
    result[0x6f20:0x6f24] = b'GISD'
    loader = header(0x101005a, 0x400, 0x100, 256, base, base+0x20, 0)
    result[88:120] = result[0x4000:0x4020] = loader
    result[0x4020:0x4100] = b'\xff' * 224
    struct.pack_into('<4I', result, 0x4120, 0xe321f0d3, 0xe59fd000, 0xea000034, base+0x800)
    for i in range(8):
        struct.pack_into('<I', result, 0x4140+4*i, 0xeb00002e+i)
        struct.pack_into('<2I', result, 0x4200+8*i, 0xe92d4010, 0xe8bd8010)
    for i in range(4):
        struct.pack_into('<I', result, 0x41c0+4*i, base+0x200+8*i)
        struct.pack_into('<8s', result, 0x4300+8*i, b'example\0')
    return result


class LoaderTests(unittest.TestCase):
    def test_va_from_mirror_and_independent_instructions(self):
        layout = parse(bytes(image()))
        self.assertEqual(layout.code_scope, 'boot_loader')
        bank, = layout.banks
        self.assertEqual((bank.offset, bank.size), (0x4100, 0x400))
        self.assertEqual((bank.candidate['base'], bank.candidate['entry']), (0x100000, 0x100020))
        self.assertIn(0x100100, bank.candidate['seeds'])

    def test_damage_is_not_a_raw_candidate(self):
        for off in (4, 28, 96, 0x4004, 0x401c, 0x4080, 0x6f20):
            changed = image()
            changed[off] ^= 1
            with self.subTest(off=off), self.assertRaises(ValueError):
                parse(bytes(changed))
        changed = image()
        changed[0x4120] = 0
        self.assertIsNone(parse(bytes(changed)).banks[0].candidate)
        changed = image()
        changed[0x4300] = 0
        self.assertIsNone(parse(bytes(changed)).banks[0].candidate)

    def test_different_5a_format_does_not_match(self):
        self.assertIsNone(parse(b'\x5a\x00\x02\x00' + bytes(65536)))
