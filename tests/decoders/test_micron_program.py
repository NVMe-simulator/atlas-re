"""Synthetic reset copies and nested Micron word-sum directories."""
import struct
import unittest

from atlas_re.common import IntegrityError
from atlas_re.decoders.micron import _thumb_slot, parse
from atlas_re.decoders.micron_program import compact, program, reset_copies
from atlas_re.mapping.load_map import normalize
from atlas_re.mapping.standalone_arm import linked_banks
from atlas_re.triage import raw_candidates
from mapping.test_smi_overlay import thumb_call, word
from decoders.test_vendor_formats import vectors


def instructions(buf, at, raw):
    data = bytes.fromhex(raw)
    buf[at:at+len(data)] = data


def lit(buf, at, pos, value, reg=0):
    distance = pos-((at+4) & ~3)
    assert 0 <= distance < 1024 and distance % 4 == 0
    buf[at:at+2] = bytes([distance//4, 0x48+reg])
    word(buf, pos, value)


def resume(stub, at, pc, helper):
    instructions(stub, at, 'bff34f8fbff36f8f')
    stub[at+8:at+12] = thumb_call(at+8, pc)
    stub[at+11] &= ~0x40
    instructions(stub, helper, '2de9f80703e0b1e8f807a0e8f807083af9d2bde8f8077047')


def code(va):
    buf = bytearray(0x800)
    for i in range(20):
        site, callee = 64+4*i, 0x180+i*8
        buf[site:site+4] = thumb_call(site, callee)
        word(buf, callee, 0xbd10b510)
        struct.pack_into('<2I', buf, 0x500+i*8, 0xf000f8df, va+callee+1)
    struct.pack_into('<2I', buf, 0x600, 0xf000f8df, va+1)
    return buf


def reset_pair(split=True):
    stub = vectors()
    first, second = 0x140, 0x162 if split else 0x160
    base = len(stub)
    start = 0x80000000 if split else 0x80000000+base
    instructions(stub, 0x110, 'a468022c01d11846' if split else 'ad6b022d01d10146')
    for pos in (first-10, second-12, second+8):
        instructions(stub, pos, '073030f00702')
    for pos in (first, second):
        stub[pos:pos+4] = thumb_call(pos, 0x3e8)
    lit(stub, first-(16 if split else 20), 0x200, 0x803)
    lit(stub, first-4, 0x204, base)
    lit(stub, first+6, 0x208, start, 1)
    lit(stub, second-16, 0x20c, 0x43)
    lit(stub, second-6, 0x210, start+0x800)
    lit(stub, second-2, 0x214, 0x40000)
    lit(stub, second+14, 0x218, 0x40040)
    resume(stub, 0x240, base+0x180, 0x3e8)
    low = code(0x20000000)
    instructions(low, 0, '406b0168012904d1' if split else '000040f20001caf2')
    image = low + b'\x11'*0x40
    if split:
        high = code(base)
        instructions(high, 0, '08b400b5034610461a4601a9')
        image += b'\xee'*0x40 + high
    return bytes(stub), bytes(image)


def compact_pair():
    stub = vectors()[:0x210]
    top = 0x18000
    struct.pack_into('<7I', stub, 32, 0x3d, 0xd7, 0xd9, top+800, top+804, top+808, 0xdb)
    stub[0xd6:0xdc] = b'\xfe\xe7'*3
    word(stub, 0x100, 0x4602b530)
    instructions(stub, 0x130, '0221')
    stub[0x132:0x136] = thumb_call(0x132, 0x100)
    for pos in (0x148, 0x16a, 0x17e):
        instructions(stub, pos, '073030f00702')
    for pos in (0x152, 0x176):
        stub[pos:pos+4] = thumb_call(pos, 0x1f8)
    lit(stub, 0x142, 0x198, 0x803)
    lit(stub, 0x14e, 0x19c, top)
    lit(stub, 0x158, 0x1a0, len(stub), 1)
    lit(stub, 0x166, 0x1a8, 0x43)
    lit(stub, 0x170, 0x1ac, len(stub)+0x800)
    lit(stub, 0x174, 0x1b0, 0x40000)
    lit(stub, 0x184, 0x1b8, 0x40040)
    resume(stub, 0x1bc, top+0x180, 0x1f8)
    body = code(top)
    struct.pack_into('<3I', body, 800, *[0xeafffffe]*3)
    return stub, body + b'\x99'*64


def directory(start, parts):
    data = bytearray(start)
    word(data, 16, len(parts))
    word(data, 20, sum(1 << tag for tag, _ in parts))
    word(data, 24, 0x16)
    for j, (tag, body) in enumerate(parts):
        check = -sum(w for w, in struct.iter_unpack('<I', body)) & 0xffffffff
        struct.pack_into('<8I', data, 48+32*j, len(data), len(body), tag, 0, 0, 0, 0, check)
        data += body
    word(data, 12, len(data))
    return bytes(data)


def slot():
    data = bytearray(256)
    base = 0x800004a0
    instructions(data, 76, '00a0a0f104000e49a1f10101a0eb01000c4a00eb02000047')
    word(data, 4, base+77)
    for k in range(8):
        word(data, 8+4*k, base+101+4*k)
        instructions(data, 100+4*k, '01be7047')
    struct.pack_into('<2I', data, 0x8c, base+77, base+0x95)
    word(data, 0x94, 0xbd70b570)
    return bytes(data)


class MicronProgramTests(unittest.TestCase):
    def test_detached_internal_ranges_and_local_data_labels(self):
        _, raw = reset_pair()
        # Increase the initialized interval for a synthetic range table.
        dw = bytearray(0x100)
        dw[8:16] = b'EXITPS3\r'
        struct.pack_into('<12I', dw, 24, 0x400, 0x800, 0, 0x1000, 0x400, 0,
                         0x40000, len(dw), 0, 0x40100, 0x1000, 0)
        for i in range(3):
            word(dw, 0x60+4*i, 0x40080+8*i)
            dw[0x80+8*i:0x84+8*i] = f'LAB{i}'.encode()
        body = raw[:0x800]+dw+raw[0x880:]
        candidate, = raw_candidates(body)
        self.assertEqual([r['va'] for r in candidate['regions']], [0x400, 0x40000, 0x20000000])
        self.assertEqual([r['file_offset'] for r in candidate['regions']], [0, 0x800, 0x900])
        for pos in (8, 24, 28, 56, 60, 0x64, 0x80):
            changed = bytearray(body)
            changed[0x800+pos] = 0xff
            self.assertFalse(raw_candidates(bytes(changed)), hex(pos))

    def test_reset_copies_keep_file_offsets_independent_of_virtual_addresses(self):
        for split in (False, True):
            stub, body = reset_pair(split)
            self.assertEqual(reset_copies(stub).split, split)
            self.assertEqual(raw_candidates(body), [])
            candidate = linked_banks(stub, body)
            expected = [(0, 0x800, 0x400), (0x800, 0x40, 0x40000)]
            if split:
                expected.append((0x880, 0x800, 0x20000000))
            regions = normalize(candidate, len(body))['regions']
            self.assertEqual([(r['file_offset'], r['file_size'], r['va']) for r in regions], expected)
            self.assertEqual(regions[1]['permissions'], 'rw')
            layout = parse(directory(0x570, [(5, bytes(32)), (2, body), (1, stub)]))
            self.assertEqual(layout.banks[1].candidate, candidate)

    def test_corrupt_copies_entry_or_one_call_direction_do_not_place_bank(self):
        stub, body = reset_pair()
        for at in (0x110, 0x140, 0x162, 0x204, 0x210, 0x218, 0x240, 0x3e8):
            changed = bytearray(stub)
            changed[at] ^= 1
            with self.subTest(stub=at):
                self.assertIsNone(program(bytes(changed), body))
        for at in (0x180, 0x880, 0x500, 0xd80):
            changed = bytearray(body)
            changed[at:at+96] = bytes(96)
            with self.subTest(body=at):
                self.assertIsNone(program(stub, bytes(changed)))

    def test_nested_reset_connects_three_external_traps(self):
        one, two = compact_pair()
        image = bytes(one+two)
        candidate = compact(image)
        regions = normalize(candidate, len(image))['regions']
        self.assertEqual([r['va'] for r in regions], [0, 0x18000, 0x40000])
        self.assertEqual(raw_candidates(image)[0], candidate)
        inner = directory(0x530, [(1, one), (2, two), (3, slot())])
        middle = directory(0x70, [(1, slot()), (2, inner)])
        outer = directory(0x570, [(5, vectors()), (10, middle)])
        self.assertTrue(parse(outer).banks[1].autodetect)
        self.assertTrue(parse(middle).banks[1].autodetect)
        self.assertEqual(parse(inner).banks[0].candidate, candidate)
        self.assertEqual(_thumb_slot(slot())['base'], 0x800004a0)
        two[800] ^= 1
        self.assertIsNone(compact(bytes(one+two)))
        for at in (20, 0x530, len(inner)-1):
            damaged = bytearray(inner)
            damaged[at] ^= 1
            with self.assertRaises(IntegrityError):
                parse(bytes(damaged))
