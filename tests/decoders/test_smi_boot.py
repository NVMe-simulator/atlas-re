"""Synthetic Thumb calls and independent absolute pointer checks, with no vendor instructions."""
import struct
import unittest

from atlas_re.decoders.smi_boot import parse
from atlas_re.mapping.load_map import normalize


def write(blob, pos, payload):
    blob[pos:pos+len(payload)] = payload


def stub(blob, start):
    # A short Thumb entry and sixteen BLs to independent PUSH instructions.
    write(blob, start, bytes.fromhex('10b5'))
    for i in range(16):
        src, dst = 0x200+4*i, 0x400+8*i
        struct.pack_into('<HH', blob, src, 0xf000, 0xf800 | ((dst-src-4) >> 1))
        write(blob, dst, bytes.fromhex('10b5002010bd'))


def literal(blob, src, pos, value):
    struct.pack_into('<H', blob, src, 0x4800 | ((pos-src-4)//4))
    struct.pack_into('<I', blob, pos, value)


def small(header):
    data = bytearray(0x1800)
    start = 0x70 if header else 0
    base = 0x10280070-start
    stub(data, start)
    write(data, 0x500, bytes.fromhex('01480168416070470c010031'))
    literal(data, start+4, 0x100, base+0x501)
    if header:
        write(data, 0, b'68ABBOOTSVN12345')
        data[-16:] = b'SM2268STExtTail\0'
        positions = struct.pack('<12H', *(0x1cc+36*i for i in range(12)))
        marker = b'SM2268AB CIDPAGE\0'
        sequence = bytes.fromhex('0504030201000f0e0d0c0b0a')
    else:
        data[-80:-64] = b'SM2269STExtTail\0'
        positions = bytes.fromhex('320156017a01c201e6010a0252027602')
        marker = b'SM2269AA CIDPAGE\0'
        sequence = bytes.fromhex('0d080704030601')
    write(data, 0x700-len(positions), positions)
    write(data, 0x700, marker+b'SMISSDRetryTable\0')
    write(data, 0x732, sequence)
    literal(data, 0xa0, 0x104, base+0x700-len(positions))
    literal(data, 0xa4, 0x108, base+0x732)
    return data


def large():
    data = bytearray(0x3000)
    write(data, 0, b'68ABBOOTSVN12345')
    data[-16:] = b'SM2268STExtTail\0'
    stub(data, 0x70)
    write(data, 0x600, b'SM2268XT2MutTail')
    base = 0x10000
    first = 0x700
    cursor = first+12*96
    for i in range(96):
        if i%3 < 2:
            words, ptr = 12, base+cursor
            cursor += 48
        else:
            words, ptr = (1, base+first+12*96+64*48) if i == 2 else (0,0)
        struct.pack_into('<3I', data, first+i*12, 1, words, ptr)
    literal(data, 0x74, 0x100, base+cursor)
    for i in range(3):
        at = 0x2100+32*i
        write(data, at, f'parameter {i}\0'.encode())
        literal(data, 0x78+4*i, 0x104+4*i, base+at)
    write(data, 0x2700, bytes.fromhex('10b5'))
    literal(data, 0x84, 0x110, base+0x2701)
    return data


class SMIBoot(unittest.TestCase):
    def test_separate_mutable_boot_still_requires_the_callback_and_both_tables(self):
        body = small(True)
        body[-16:] = b'SM2268XT2MutTail'
        layout = parse(bytes(body))
        bank, = layout.banks
        self.assertEqual(layout.code_scope, 'boot_loader')
        self.assertEqual(bank.candidate['base'], 0x10280070)
        self.assertEqual(bank.candidate['regions'][0]['file_size'], len(body)-0x80)
        for at in (0x100, 0x104, 0x108, 0x500, 0x732):
            bad = body.copy()
            bad[at] ^= 0x40
            self.assertIsNone(parse(bytes(bad)))

    def test_thumb_entry_after_header_or_in_subrange(self):
        for header in (True, False):
            data = small(header)
            layout = parse(bytes(data))
            self.assertEqual(layout.code_scope, 'boot_loader')
            bank = layout.banks[0]
            m = normalize(bank.candidate, len(data))
            self.assertEqual(m['entry'], 0x10280070)
            self.assertTrue(m['thumb'])
            self.assertEqual(m['regions'][0]['file_offset'], 0x70 if header else 0)
            for pos in (0x100, 0x104, 0x108, 0x400, 0x500, 0x6ff, 0x732):
                bad = data.copy()
                bad[pos] ^= 0x40 if pos != 0x400 else 0x10
                with self.subTest(header=header, pos=pos):
                    self.assertIsNone(parse(bytes(bad)))

    def test_large_table_strings_and_callback_must_agree(self):
        data = large()
        layout = parse(bytes(data))
        m = normalize(layout.banks[0].candidate, len(data))
        self.assertEqual(m['entry'], 0x10070)
        for pos in (0x100, 0x104, 0x110, 0x708, 0x710, 0x2100, 0x2701):
            bad = data.copy()
            bad[pos] ^= 0x80
            with self.subTest(pos=pos):
                self.assertIsNone(parse(bytes(bad)))
