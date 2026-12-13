"""ECH placement requires matching table handlers and reciprocal Thumb veneers."""
import struct
import unittest

from atlas_re.decoders import Section, builtins
from atlas_re.decoders.smi_ech import extent, standalone
from atlas_re.mapping.load_map import normalize
from atlas_re.mapping.standalone_arm import linked_banks, required_peer
from decoders.test_smi_extension import call, local, put

SLOT = 65536
BASE = 0x40120000


def label(body, name):
    put(body, SLOT-48, (b'ECH '+name).ljust(16) + (b'\x11'*5 + bytes(11))*2)


def overlay(name=b'Test', targets=(0x80, 0x100)):
    body = bytearray(SLOT)
    struct.pack_into('<20I', body, 0, *([SLOT+0x201]*16), *[SLOT+0x701+8*i for i in range(4)])
    put(body, 0x200, b'\x1f\xb5')
    call(body, 0x202, targets[0]-SLOT)
    call(body, 0x206, targets[1]-SLOT)
    put(body, 0x20a, b'\x1f\xbd')
    local(body, 0x350, at=0x500)
    label(body, name)
    return bytes(body)


def jump(body, at, target):
    struct.pack_into('<II', body, at, 0xf000f8df, target+1)


def linked():
    low, high = bytearray(SLOT), bytearray(SLOT)
    label(low, b'MAIN')
    local(high, 0)
    for p in (0x80, 0x100):
        put(low, p, b'\x10\xb5')
    for i in range(16):
        pos = 0x1400+8*i
        put(low, pos, b'\x10\xb5')
        jump(high, 0x800+8*i, pos)
        jump(low, 0x800+8*i, BASE+0x400+8*i)
    return bytes(low)+overlay(b'INIT'), bytes(high)


def parse(prefix, data):
    whole = prefix+data
    section = Section('vector_banks', 'a'*64, 'untested_span', len(prefix), {}, {},
                      parent_size=len(whole), read_parent=lambda pos, size: whole[pos:pos+size])
    return builtins().identify(data, section=section)


class EchTests(unittest.TestCase):
    def test_isolated_slot(self):
        data = overlay()
        bank, = builtins().identify(data).banks
        candidate = normalize(bank.candidate, len(data))
        self.assertEqual(candidate['base'], SLOT)
        self.assertEqual(candidate['entry'], SLOT+0x200)
        self.assertTrue(candidate['thumb'])
        self.assertEqual(candidate['regions'][0]['file_size'], SLOT-48)
        self.assertIsNone(standalone(data[:-1]))
        self.assertIsNone(standalone(data+bytes(1)))
        self.assertIsNone(standalone(overlay(targets=(0x80, 0x80))))
        for pos in (0, 0x200, 0x20a, SLOT-48, SLOT-1):
            bad = bytearray(data)
            bad[pos] ^= 1
            with self.subTest(pos=pos):
                self.assertIsNone(standalone(bytes(bad)))
        bad = bytearray(data)
        put(bad, 0x500, bytes(4*3))
        self.assertIsNone(standalone(bytes(bad)))

    def test_both_call_directions_and_unambiguous_base_required(self):
        main, high = linked()
        self.assertEqual(required_peer(high), 'ech_main')
        self.assertEqual(linked_banks(main, high)['base'], BASE)
        other = bytearray(main)
        put(other, 0x800, bytes(16*8))
        self.assertIsNone(linked_banks(bytes(other), high))
        for i in range(16):
            jump(other, 0x800+8*i, BASE+(i%2)*SLOT+0x400+8*i)
        self.assertIsNone(linked_banks(bytes(other), high))
        bad = bytearray(high)
        put(bad, 0x800, bytes(8))
        self.assertIsNone(linked_banks(main, bytes(bad)))
        self.assertIsNone(linked_banks(main[:-1], high))

    def test_parent_matches_calls_and_tracks_each_overlay_separately(self):
        main, high = linked()
        prefix = main+bytes(SLOT)+overlay(b'Second')
        tail = high+overlay()+overlay(b'Other')
        layout = parse(prefix, tail)
        self.assertEqual([b.offset for b in layout.banks], [0, SLOT, 2*SLOT])
        self.assertEqual([b.candidate['base'] for b in layout.banks], [BASE, SLOT, SLOT])
        self.assertEqual(extent(b'xx'+prefix+tail+b'post', 2), 7*SLOT)
        self.assertEqual(extent(prefix+tail[:-1], 0), 6*SLOT)
        self.assertEqual(extent(prefix+tail[:SLOT], 0), 4*SLOT)
        self.assertIsNone(parse(prefix[1:], tail))
        damaged = bytearray(prefix)
        put(damaged, 0x100, bytes(2))
        self.assertIsNone(parse(damaged, tail))
        # Two different, otherwise valid callbacks into MAIN do not match INIT.
        altered = overlay(targets=(0x100, 0x80))
        self.assertIsNotNone(standalone(altered))
        self.assertIsNone(parse(prefix, bytes(SLOT)+altered))
        self.assertEqual([b.offset for b in parse(prefix, high+altered+overlay()).banks], [0, 2*SLOT])
