"""Synthetic cross-piece Thumb maps. No release hashes or boot binaries."""
import struct
import unittest

from atlas_re.decoders import Section, builtins
from atlas_re.decoders.framing import embedded_updates
from atlas_re.decoders.smi_extension import parse, prefix
from atlas_re.mapping.load_map import normalize

BASE = 0x30000000


def put(data, at, block):
    data[at:at+len(block)] = block


def literal(data, src, dest, value, reg=0):
    distance = dest-((src+4) & ~3)
    assert 0 <= distance <= 1020 and distance % 4 == 0
    struct.pack_into('<H', data, src, 0x4800 | reg << 8 | distance//4)
    struct.pack_into('<I', data, dest, value)


def call(data, src, dst):
    dist = (dst-src-4)//2
    struct.pack_into('<HH', data, src, 0xf000 | ((dist >> 11) & 2047), 0xf800 | (dist & 2047))


def local(data, start, at=0x200, count=18):
    put(data, start, bytes.fromhex('10b5'))
    for i in range(count):
        caller, target = at+4*i, at+0x200+8*i
        call(data, caller, target)
        put(data, target, bytes.fromhex('10b5002010bd'))


def triple():
    data = bytearray(0x4000)
    put(data, 0, b'SM2263AABTA1')
    put(data, 16, b'BOOTISP:')
    put(data, 0x17f0, b'SM2263AABOOTTailSM2263AABTRT')
    put(data, 0x2ff0, b'SM2263AAISPRetrySM2263BoExt\0')
    put(data, 0x3ff0, b'SM2263AAExtTail\0')
    for pos in (0, 0x1800, 0x3000):
        struct.pack_into('<I', data, pos+12, BASE+pos)
    local(data, 32)
    literal(data, 0x40, 0x100, BASE+0x17e0)
    put(data, 0x1810, bytes.fromhex('10b5'))
    put(data, 0x3010, bytes.fromhex('10b5'))
    for pos, target in ((0x300, 0x1810), (0x1900, 0x400), (0x1904, 0x3010), (0x3100, 0x1810)):
        call(data, pos, target)
    return data


def dual():
    data = bytearray(0x2000)
    put(data, 0, b'65AABTP000000000')
    put(data, 0x80, b'SM2265AABTDS')
    put(data, 0xff0, b'SM2265AABTDSTail')
    put(data, 0x1ff0, b'SM2265AAExtTail\0')
    local(data, 0x90)
    local(data, 0x1000, 0x1200)
    literal(data, 0xa0, 0x100, BASE)
    literal(data, 0xb0, 0x104, BASE+0x1000)
    call(data, 0xa2, 0x400)
    call(data, 0xb2, 0x400)
    literal(data, 0x1020, 0x1100, BASE+0x5d)
    literal(data, 0x1024, 0x1104, BASE+0x90)
    return data


def retry():
    data = bytearray(0x1800)
    put(data, 0, b'67AABTP0EXAMPLE1')
    put(data, 0x17f0, b'SM2267AAExtTail\0')
    local(data, 0x70)
    for i in range(2):
        pos = 0x90+i*6
        target = 0x800+i*32
        literal(data, pos, 0x100+i*8, BASE+target+1)
        literal(data, pos+2, 0x104+i*8, BASE+0x8000+i*4, reg=1)
        put(data, pos+4, b'\x08\x60')
        put(data, target, bytes.fromhex('dff8000001787047'))
    put(data, 0x900, b'SMISSDRetryTable\0SM2267AADRAM\0')
    put(data, 0x940, b'SM2267AA_ISPTAG_')
    for i, site in enumerate((0x900, 0x911, 0x940)):
        literal(data, 0xa0+4*i, 0x120+4*i, BASE+site)
    return data


def table(old):
    data = bytearray(0x1800)
    local(data, 0x70)
    put(data, 0x600, bytes.fromhex('01480168416070470c010031'))
    if old:
        put(data, 0, b'69AABOOT20230101')
        put(data, 0x17f0, b'SM2269STExtTail\0')
        put(data, 0x900, b'SM2269AA20230101'+bytes.fromhex('0d08070403060100'))
        fields = (0x8f8, 0x900, 0x910, 0x918)
    else:
        put(data, 0, b'08ACBOOTSVN12345')
        put(data, 0x17f0, b'SM2508STExtTail\0')
        struct.pack_into('<12H', data, 0x900-56, *range(0x1c4, 0x351, 36))
        struct.pack_into('<16H', data, 0x900-32, *(1 << i for i in range(16)))
        put(data, 0x900, b'SM2508AC CIDPAGE\0')
        fields = (0x8c8, 0x900, 0x911)
    for i, site in enumerate((0x601, *fields)):
        literal(data, 0x90+4*i, 0x100+4*i, BASE+site)
    return data


class ExtensionTests(unittest.TestCase):
    def test_auxiliary_slot_agrees_with_boot_header_and_absolute_pointers(self):
        boot = table(False)
        struct.pack_into('<I', boot, 0x18, BASE)
        struct.pack_into('<I', boot, 0x44, BASE+0x8000)
        body = bytearray(0x8000)
        put(body, 0, b'SM2508_DICE_')
        struct.pack_into('<I', body, 12, BASE)
        local(body, 0x10, count=35)
        for i, site in enumerate((0x11, 0x401, 0xa00, 0xb00, 0xc00)):
            literal(body, 0x20+i*4, 0x120+i*4, BASE+site)
            if site >= 0xa00:
                put(body, site, f'local table {i}\0'.encode())
        solo = parse(bytes(body))
        self.assertEqual(solo.code_scope, 'boot_loader')
        candidate = solo.banks[0].candidate
        self.assertEqual(candidate['base'], BASE+16)
        self.assertEqual(candidate['regions'][0]['file_size'], 0x7ff0)
        first, second = prefix(bytes(boot+body), len(boot+body))
        self.assertEqual((first.offset, second.offset), (0, len(boot)))
        self.assertEqual(candidate, second.candidate)
        for pos in (0x18, 0x44):
            bad = boot.copy()
            bad[pos] ^= 1
            self.assertLess(len(prefix(bytes(bad+body), len(boot+body))), 2)
        for pos in (12, 0x120, 0x124, 0x128, 0xa00):
            bad = body.copy()
            bad[pos] = 0xff
            self.assertIsNone(parse(bytes(bad)), hex(pos))

    def check_layout(self, buf, starts, corrupt):
        data = bytes(buf)
        layout = builtins().identify(data)
        self.assertEqual(layout.code_scope, 'boot_loader')
        bank, = layout.banks
        candidate = normalize(bank.candidate, len(data))
        self.assertEqual(candidate['entry'], BASE + starts[0])
        self.assertTrue(candidate['thumb'])
        self.assertEqual([(r['file_offset'], r['va']) for r in candidate['regions']],
                         [(i, BASE+i) for i in starts])
        self.assertIsNone(parse(data[:-16]))
        self.assertIsNone(parse(data + bytes(16)))
        for pos in corrupt:
            bad = bytearray(data)
            bad[pos] ^= 0x40
            with self.subTest(pos=pos):
                self.assertIsNone(parse(bytes(bad)))

    def test_three_pieces_must_link_in_both_directions(self):
        self.check_layout(triple(), [32, 0x1810, 0x3010],
                          [12, 0x180c, 0x300c, 0x100, 0x1904, 0x3100, 0x17f0, -2])

    def test_two_pieces_must_share_a_checker(self):
        self.check_layout(dual(), [0x90, 0x1000], [0xb2, 0x104, 0x1104, 0x1001, 0xff0])

    def test_retry_literals_and_callback_publication(self):
        self.check_layout(retry(), [0x70], [0x100, 0x104, 0x10c, 0x95, 0x824, 0x128, 0x914])

    def test_byte_and_bit_tables(self):
        for old in (True, False):
            self.check_layout(table(old), [0x70], [0x100, 0x104, 0x106, 0x600, 0x910])

    def test_direct_and_nested_views_agree(self):
        data = bytes(triple())
        wrapped = b'pre' + data + b'post'
        self.assertEqual(embedded_updates(wrapped, builtins()), [(3, len(data)+3)])
        context = Section('vector_banks', 'a'*64, 'untested_span', 4096, {}, {})
        layout = builtins().identify(wrapped, section=context)
        self.assertEqual(list(layout.banks), prefix(wrapped, len(wrapped)))
        bank, = layout.banks
        self.assertTrue(bank.autodetect)
        self.assertEqual((bank.offset, bank.size), (3, len(data)))
        self.assertEqual(builtins().identify(data, section=context), parse(data))
        self.assertIsNone(builtins().identify(wrapped))
