import struct
import unittest

from atlas_re.decoders.smi_multi import banks, parse
from decoders.test_smi_extension import put
from mapping.test_smi_overlay import arm_branch, thumb_call, word
from decoders.test_smi_service import push


def main(thumb):
    b = bytearray(0x20000)
    base = 0x30000000
    struct.pack_into('<4I', b, 0, 7, 6, base, base+0xf000)
    put(b, 16, b'@(#)0000multi-hd')
    put(b, 0x30, b'@(#)SecAPI ')
    put(b, 0xf000, b'OPALH')
    for i in range(40):
        fn = 0x400 + 32*i
        site = 0x1800 + 8*i
        word(b, 0x54+4*i, base+fn+thumb)
        if thumb:
            push(b, fn)
            put(b, site, thumb_call(site, fn))
        else:
            word(b, fn, 0xe92d4010)
            word(b, site, arm_branch(site, fn) | 0x1000000)
    word(b, len(b)-52, 1)
    b[-48:] = b'SM1234AA20260824' + (b'\x55'*5+bytes(11))*2
    return b


def page():
    b = bytearray(0x4000)
    put(b, 0, b'ECH1234TCGBASEFW')
    b[-32:] = (b'\x11'*5+bytes(11))*2
    word(b, 16, 0xf000f8df)
    push(b, 24)
    for i in range(4):
        fn = 0x100 + 16*i
        push(b, fn)
        put(b, 0x200+4*i, thumb_call(0x200+4*i, fn))
        word(b, 0x500+4*i, 0x40008001+fn)
        word(b, 0x300+4*i, 0xbf00487f)
    return b


class Multi(unittest.TestCase):
    def test_isolate_code_and_require_the_data_pointer(self):
        for thumb in (True, False):
            b = main(thumb)
            c = parse(b).banks[0].candidate
            self.assertEqual(c['thumb'], thumb)
            span, = c['regions']
            self.assertEqual(span['va'], 0x30000400)
            self.assertEqual(span['file_size'], 0xec00)
            for site in (4, 8, 12, 0x54, 0x90, 0xf000, -10):
                bad = b.copy()
                bad[site] ^= 1
                self.assertIsNone(parse(bad))
            b[0x1800:0x1a00] = bytes(512)
            self.assertIsNone(parse(b))

    def test_page_requires_actual_loads_and_calls(self):
        p = page()
        c = parse(p).banks[0].candidate
        self.assertEqual(c['base'], 0x40008000)
        self.assertEqual(c['regions'][0]['file_offset'], 16)
        for site in (0x100, 0x200, 0x300, 0x500):
            bad = p.copy()
            bad[site:site+12] = bytes(12)
            self.assertIsNone(parse(bad))

    def test_erased_page_is_skipped(self):
        a = page()
        a[16:-32] = b'\xff'*(len(a)-48)
        b = b'prefix' + main(True) + a + page() + bytes(0x4000) + page()
        self.assertEqual([bank.offset for bank in banks(b)], [6, 0x24006])
        self.assertEqual(banks(b, 7), [])
