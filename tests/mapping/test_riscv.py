"""Freestanding RV32 / RV64 fixtures assembled from short instructions."""
import random
import struct
import unittest

from atlas_re.mapping.load_map import normalize
from atlas_re.mapping.standalone_riscv import riscv_bank
from atlas_re.triage import raw_candidates


def jal(delta, register=1):
    word = (0x6f | register << 7 | ((delta >> 20) & 1) << 31 | ((delta >> 1) & 1023) << 21
            | ((delta >> 11) & 1) << 20 | ((delta >> 12) & 255) << 12)
    return struct.pack('<I', word)


def image(bits, base, *, compressed=False, outlined=False):
    data = bytearray(768)
    if compressed:
        prologue, restore, ret = ('4111 06c6' if bits == 32 else '4111 06e4',
                                  'b240 4101' if bits == 32 else 'a260 4101', '8280')
    else:
        prologue, restore, ret = ('130101ff 23261100' if bits == 32 else '130101ff 23341100',
                                  '8320c100 13010101' if bits == 32 else '83308100 13010101', '67800000')
    prologue, restore, ret = map(bytes.fromhex, (prologue, restore, ret))
    sites = (64,128,192,256,320,384)
    prefix = bytearray(prologue)
    for pos in sites:
        prefix += jal(pos-len(prefix))
    prefix += restore+ret
    data[:len(prefix)] = prefix
    # Leaf routine increments a0. Optional load/save helpers return via t0.
    data[448:456] = bytes.fromhex('13051500 67800000')
    for addr, code in ((480,prologue), (512,restore)):
        body = code+bytes.fromhex('67800200')
        data[addr:addr+len(body)] = body
    for i, site in enumerate(sites):
        body = bytearray(jal(480-site, 5) if outlined else prologue)
        body += struct.pack('<I', 0x50513 | i << 20)
        body += jal(448-site-len(body))
        body += struct.pack('<I', 0x54513 | (i+1) << 20)
        body += jal(512-site-len(body), 5) if outlined else restore
        body += ret
        data[site:site+len(body)] = body
    struct.pack_into('<6I' if bits == 32 else '<6Q', data, 576, *(base+s for s in reversed(sites)))
    return data


class RiscvTests(unittest.TestCase):
    def test_width_modes_and_relative_calls(self):
        for bits, base in ((32,0xc004000), (64,0x120003000)):
            for mode in ({}, {'compressed':True}, {'outlined':True}):
                with self.subTest(bits=bits, mode=mode):
                    data = image(bits, base, **mode)
                    proposal, = raw_candidates(bytes(data))
                    candidate = normalize(proposal, len(data))
                    self.assertEqual(candidate['language'], f'RISCV:LE:{bits}:default')
                    self.assertEqual(candidate['base'], base)
                    self.assertEqual(candidate['entry'], base)
                    self.assertEqual(candidate['pointer_targets'], list(range(base+64,base+448,64)))
                    self.assertEqual(raw_candidates(bytes(data), 0), [])

    def test_ambiguous_tables_bad_restore_and_missing_callers(self):
        for bits in (32,64):
            data = image(bits, 0x80000000)
            self.assertIsNone(riscv_bank(data[:576]))
            other = image(bits, 0x81234000)
            data[640:688] = other[576:624]
            self.assertIsNone(riscv_bank(data))
            for offset in (0, 20, 576):
                data = image(bits, 0x80000000)
                if offset == 0:
                    data[:64] = bytes(64)
                elif offset == 20:
                    for at in range(64,448,64):
                        data[at+20:at+24] = bytes(4)
                else:
                    data[576:] = bytes(len(data)-576)
                self.assertIsNone(riscv_bank(data))

    def test_random_and_repetitive_bytes(self):
        for data in (random.Random(311).randbytes(1 << 20), bytes.fromhex('4111 06c6')*4096):
            self.assertIsNone(riscv_bank(data))
