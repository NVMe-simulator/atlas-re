"""Synthetic code, callback tables, explicit gaps and two images with the same address."""
import struct
import unittest

from atlas_re.common import digest
from atlas_re.decoders.smi_service import banks, linked, parse
from atlas_re.mapping.load_map import normalize
from mapping.test_smi_overlay import arm_branch, thumb_call, word
from decoders.test_smi_extension import put


def push(buf, pos):
    put(buf, pos, b'\x10\xb5\x10\xbd')


def veneers(buf, pos):
    struct.pack_into('<4I', buf, pos, 0xf000f8df, 0x1001, 0xf000f8df, 0x1801)


def callbacks(buf, base, start, table):
    for i in range(20):
        site = start+0x100+16*i
        push(buf, site)
        word(buf, table+4*i, base+site+1)


def service(base=0x10038000):
    buf = bytearray(0x6000)
    put(buf, 0, b'SMSECPCIEA1111AB')
    callbacks(buf, base, 0x400, 16)
    for i in range(40):
        target = 0x2000+16*i
        site = 0x1400+4*i
        push(buf, target)
        put(buf, site, thumb_call(site, target))
    put(buf, len(buf)-16, bytes.fromhex('f7fffffafdffffeafeffffea0ef0b0e1'))
    return buf


def slot(size=0x8000, tag=b'SECBASE 1'):
    base = 0x10030000
    buf = bytearray(size)
    high = size-0x4000
    for start in (0, high):
        veneers(buf, start)
    callbacks(buf, base, high, high+0x1200)
    for i in range(10):
        target = 0x200+16*i
        site = high+0x800+4*i
        push(buf, target)
        put(buf, site, thumb_call(site, target))
    put(buf, size-16 if size == 0x8000 else high+0x1800, b'R1234B '+tag)
    return buf


def short():
    buf = bytearray(0x8000)
    buf[0x1000:] = b'\xff'*0x7000
    veneers(buf, 0)
    callbacks(buf, 0x80080000, 0, 0x600)
    lower = bytearray(0x30000)
    for i in range(16):
        target = 0x2000+16*i
        site = 0x300+4*i
        put(buf, site, thumb_call(site+0x80000, target))
        push(lower, target)
    return lower, buf


def split_service(thumb):
    base, start = 0x10000000, 0x6400
    buf = bytearray(0xc000)
    put(buf, 0, b'NCSECU1234AA' + bytes(4) + b'e11f00ffDEBUGXXX')
    buf[1024:start] = b'\xff'*(start-1024)
    for i in range(40):
        target = start+0x200+16*i
        site = start+0x1000+4*i
        if i < 16:
            word(buf, 32+4*i, base+target+thumb)
        if thumb:
            push(buf, target)
            put(buf, site, thumb_call(site, target))
        else:
            word(buf, target, 0xe92d4010)
            word(buf, site, arm_branch(site, target) | 0x01000000)
    put(buf, len(buf)-8, bytes.fromhex('feffffea0ef0b0e1'))
    return buf


def tagged():
    buf = bytearray(0x8000)
    peer = bytearray(0x20000-16)
    word(buf, 0, 0xe51ff004)
    word(buf, 4, 0x500)
    for i in range(28):
        target = 0x400+8*i
        word(buf, target, 0xe92d4010)
        word(peer, target, 0xe92d4010)
        word(buf, 0x1000+4*i, 0x60020000+target)
        for start, offset in ((0x600, 0), (0x700, 0x20000)):
            site = start+4*i
            word(buf, site, arm_branch(site+offset, target) | 0x01000000)
    put(buf, 0x1800, b'2'*32)
    buf[0x1820:-16] = b'\xff'*(len(buf)-16-0x1820)
    buf[-16:] = b'SM2508SecBaseTag'
    return buf, peer


class ServiceTests(unittest.TestCase):
    def test_split_service_uses_table_before_erased_gap(self):
        for thumb in (True, False):
            raw = split_service(thumb)
            c = parse(raw).banks[0].candidate
            self.assertEqual((c['thumb'], c['regions'][0]['va']), (thumb, 0x10006400))
            self.assertEqual(c['regions'][0]['file_offset'], 0x6400)
            self.assertEqual(len(banks(raw + b'\xff'*4096)), 1)
            for site in (32, 0x1534, -1):
                bad = raw.copy()
                bad[site] ^= 1
                self.assertIsNone(parse(bad))
            raw[0x7400:0x7500] = bytes(256)
            self.assertIsNone(parse(raw))

    def test_wide_with_prefix_requires_valid_start_and_two_linked_parts(self):
        raw = slot(0x10000)
        raw[:36] = bytes(36)
        word(raw, 0, 0x20082040)
        veneers(raw, 36)
        self.assertEqual(parse(raw).banks[0].candidate['regions'][0]['file_offset'], 36)
        raw[33] = 9
        self.assertIsNone(parse(raw))

    def test_tagged_bank_matches_only_the_right_resident(self):
        raw, peer = tagged()
        self.assertEqual(parse(raw).banks[0].candidate['base'], 0x60020000)
        self.assertEqual(linked(peer, raw)['linked_bank'], dict(base=0x60000000, sha256=digest(peer)))
        self.assertIsNone(linked(bytes(len(peer)), raw))
        self.assertIsNone(linked(peer[:-4], raw))
        for at in (0x100c, 0x180d, -1):
            bad = raw.copy()
            bad[at] ^= 1
            self.assertIsNone(parse(bad))

    def test_header_and_entry_table_are_not_executable(self):
        raw = service()
        candidate = normalize(parse(raw).banks[0].candidate, len(raw))
        self.assertEqual(candidate['base'], 0x10038400)
        self.assertEqual(candidate['regions'][0]['file_offset'], 0x400)
        self.assertEqual(candidate['seeds'][0], 0x10038500)
        for pos in (0, 16, -2):
            bad = raw.copy()
            bad[pos] ^= 1
            self.assertIsNone(parse(bad))
        raw[0x1400:0x1600] = bytes(512)
        self.assertIsNone(parse(raw))

    def test_slot_crossings_and_coordinate_systems(self):
        for size in (0x8000, 0x10000):
            raw = slot(size)
            candidate = normalize(parse(raw).banks[0].candidate, size)
            low, high = candidate['regions']
            self.assertEqual(low['va'], 0x10030000)
            self.assertEqual(high['va'], 0x10030000+size-0x4000)
            self.assertLess(low['file_size'], size-0x4000)
            self.assertLess(high['file_size'], 0x1800)
            for pos in (0, size-0x4000, size-0x3800, size-0x2e00):
                bad = raw.copy()
                bad[pos:pos+128] = bytes(128)
                self.assertIsNone(parse(bad))
        self.assertEqual(parse(slot(tag=b'SEC BOOT ')).code_scope, 'boot_loader')

    def test_short_slot_requires_external_calls_and_a_matching_peer(self):
        peer, raw = short()
        self.assertEqual(parse(raw).banks[0].candidate['regions'][0]['file_size'], 4096)
        pair = linked(peer, raw)
        self.assertEqual(pair['linked_bank'], dict(base=0x80000000, sha256=digest(peer)))
        self.assertIsNone(linked(bytes(len(peer)), raw))
        self.assertIsNone(linked(peer[:1024], raw))
        raw[0x300:0x340] = bytes(64)
        self.assertIsNone(parse(raw))

    def test_do_not_collapse_alternative_slots_or_assume_an_unbounded_program(self):
        raw = slot(tag=b'SECBASE 0') + slot() + service()
        self.assertEqual(banks(raw), [])
        raw += b'\xff'*4096
        found = banks(raw)
        self.assertEqual([b.offset for b in found], [0, 0x8000, 0x10000])
        self.assertEqual([b.candidate['base'] for b in found[:2]], [0x10030000]*2)
        self.assertEqual([b.offset for b in banks(raw, 0x4000)], [0x8000, 0x10000])
        raw[-4096] = 0
        self.assertEqual(banks(raw), [])
