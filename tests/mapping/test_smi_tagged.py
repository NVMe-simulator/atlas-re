"""Synthetic, independently assembled dispatch tables with and without a container."""
import struct
import unittest

from atlas_re.containers.package_layout import arm_banks
from atlas_re.mapping.smi_pages import isolated_page, local_page, tagged, trap_page
from atlas_re.mapping.smi_tagged import _distant, tagged_banks
from mapping.test_smi_overlay import arm_branch, thumb_call, word


def table(body, addresses):
    for i, pointer in enumerate(addresses):
        word(body, 4*i, pointer | 1)


def entry(data, off, target, base):
    data[off:off+8] = b'\x10\xb5' + thumb_call(base+off+2, target) + b'\x10\xbd'


def direct_calls(data, base, n=12):
    for index in range(n):
        pos = 0x600+index*8
        target = 0x800+index*4
        entry(data, pos, base+target, base)
        data[target:target+4] = b'\x10\xb5\x10\xbd'


def reset():
    body = bytearray(0x28000)
    for i, dest in enumerate((0x80, 36, 44, 44, 52, 20, 0x400, 40)):
        word(body, 4*i, arm_branch(4*i, dest))
    word(body, 36, 0x400)
    word(body, 0x80, 0xe51ff004)
    word(body, 0x84, 0x501)
    for i, dest in enumerate((0x500, 0x540, 0x580)):
        word(body, 0x120+4*i, dest+1)
        body[dest:dest+6] = b'\x10\x48\x10\xb5\x10\xbd'
    return body


def wide():
    image = bytearray(0x6c000)
    image[:0x28000] = reset()
    image[0x28000-64:0x28000] = b'Z1234A    BOOT' + bytes(50)
    image[0x30000:0x58000] = reset()
    image[0x30000+0x100:0x30000+0x104] = bytes.fromhex('00bf7047')
    image[0x44000-16:0x44000] = b'Z1234A    ABCD\0\0'
    for pos, role in ((0x44000, b'BOOT1'), (0x58000, b'BOOT2')):
        body = bytearray(0x14000)
        table(body, [0x100]*126 + [0x14200, 0x14240])
        entry(body, 0x200, 0x500, 0x14000)
        entry(body, 0x240, 0x540, 0x14000)
        body[-64:] = b'Z1234A   ' + role + bytes(50)
        image[pos:pos+len(body)] = body
    return image


class TaggedTests(unittest.TestCase):
    def test_padding_is_not_a_bank_and_second_slot_reuses_address(self):
        image = wide()
        banks = arm_banks(image)
        self.assertEqual(len(banks), 2)
        result = tagged_banks(image, banks)
        self.assertEqual([(a, n, c['base']) for a, n, c in result],
                         [(0, 0x28000, 0), (0x30000, 0x28000, 0), (0x58000, 0x248, 0x14000)])
        self.assertIn(0x14200, result[-1][2]['seeds'])
        for _, n, c in result:
            self.assertTrue(all(c['base'] <= seed < c['base']+n for seed in c['seeds']))
        for off in (0x28000, 0x44000-16, 0x58000-64, 0x6c000-64, 0x30100, 0x58201):
            with self.subTest(off=off):
                damaged = image.copy()
                damaged[off] ^= 0x40
                changed = tagged_banks(damaged, arm_banks(damaged))
                self.assertEqual([n for _, n, _ in changed], [0x28000, 0x28000])

    def test_absolute_veneers_and_callback_must_correspond(self):
        base = 0x10100000
        body = bytearray(4096)
        resident = bytearray(512)
        resident[64:68] = bytes.fromhex('00bf7047')
        table(body, [64]*30+[base+0x600, base+0x608])
        direct_calls(body, base, 3)
        for i in range(8):
            resident[0x100+i*4:0x104+i*4] = bytes.fromhex('10b510bd')
            struct.pack_into('<II', body, 0x200+i*8, 0xf000f8df, 0x101+4*i)
        self.assertEqual(_distant(body, resident)['base'], base)
        word(body, 0x204, 0x100)
        self.assertIsNone(_distant(body, resident))

    def test_local_stubs_and_literal_agreement(self):
        base = 0x24000
        body = bytearray(0x4000)
        table(body, [base+0x400]*16+[base+0x406]*15+[base+0x600])
        body[0x400:0x40c] = bytes.fromhex('1049122001e00f4913200880')
        direct_calls(body, base, 2)
        body[-64:] = b'Z1234A    NVME'+bytes(50)
        self.assertEqual(local_page(body)['base'], base)
        self.assertEqual(len(tagged(body, 0, b'Z1234A', 64, base=base)), 1)
        self.assertFalse(tagged(body, 0, b'Z1234B', 64, base=base))
        self.assertFalse(tagged(body, 0, b'Z1234A', 64, base=base+4096))
        body[0x406] += 1
        self.assertIsNone(local_page(body))

    def test_sparse_placement_needs_calls_and_matching_defaults(self):
        base = 0x1c000
        body = bytearray(4096)
        boot = bytearray(4096)
        boot[0x100:0x10a] = b'\xfe\xe7'*5
        table(body, [0x100]*16+[0x102]*12+[0x104, 0x106, 0x108, base+0x400])
        for off in (0x200, 0x240):
            boot[off:off+4] = bytes.fromhex('10b510bd')
        entry(body, 0x80, 0x200, base)
        entry(body, 0x400, 0x200, base)
        body[0x406:0x40c] = thumb_call(base+0x406, 0x240) + bytes.fromhex('10bd')
        direct_calls(body, base, 6)
        self.assertEqual(trap_page(body, base, boot)['base'], base)
        self.assertIsNone(trap_page(body, base, bytes(4096)))
        self.assertIsNone(isolated_page(body))
        for i in range(6):
            entry(body, 0x500+8*i, 0x300+8*i, base)
        self.assertEqual(isolated_page(body)['base'], base)
        stride = 0x4000
        image = bytearray(3*stride)
        for i in range(3):
            image[i*stride:i*stride+len(body)] = body
        image[stride-48:stride-32] = b'XM2026 SMIVU'.ljust(16)
        image[-48:-32] = b'XM2026 ERRHDL'.ljust(16)
        def offsets():
            return [pos for pos, _, _ in tagged(image, 0, b'XM2026', 48, base=base, boot=boot)]
        self.assertEqual(offsets(), [0, stride, 2*stride])
        image[stride-48] ^= 1
        self.assertEqual(offsets(), [2*stride])
        image[stride-48] ^= 1
        image[2*stride-48] = 9
        self.assertEqual(offsets(), [0, 2*stride])
        image[2*stride-48] = 0
        word(image, stride+31*4, 0x109)
        self.assertEqual(offsets(), [0, 2*stride])
        word(body, 31*4, base+0x2001)
        self.assertIsNone(isolated_page(body))
