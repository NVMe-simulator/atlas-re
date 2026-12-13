"""Synthetic 8051 vectors with CODE and data in different address spaces."""
import struct
import unittest
from unittest.mock import Mock

from atlas_re.common import IntegrityError
from atlas_re.decoders import Section, builtins
from atlas_re.decoders.mcs51 import parse
from atlas_re.ghidra_worker import instruction_references


def image(tail=False):
    b = bytearray(0x8000)
    b[:3] = bytes.fromhex('020030')
    b[0x30:0x42] = bytes.fromhex('c2af 75d000 7801 02003a 7600 08 b800fa 7581')
    b[0x67:0x6a] = bytes.fromhex('020080')
    b[0x80:0x89] = bytes.fromhex('7580ff7590ff75a0ff')
    save = [0xe0, 0xf0, 0x83, 0x82, 0xd0, *range(8)]
    handler = b''.join(bytes([0xc0, r]) for r in save[:5]) + bytes.fromhex('75d000')
    handler += b''.join(bytes([0xc0, r]) for r in save[5:])
    handler += b''.join(bytes([0xd0, r]) for r in reversed(save)) + b'\x32'
    for i, t in enumerate([0x200, 0x300, 0x400]):
        struct.pack_into('>BH', b, 6+8*i, 2, t)
        b[t:t+len(handler)] = handler
    b[0x520] = 0x22
    if tail:
        b[0x90:0x96] = bytes.fromhex('128000128004')
        b.extend(bytes.fromhex('43d9042222000000'))
    return seal(b)


def seal(b):
    struct.pack_into('<I', b, 0x7ffc, 0)
    value = sum(struct.unpack(f'<{len(b)//4}I', b))
    struct.pack_into('<I', b, 0x7ffc, value & 0xffffffff)
    return b


class Mcs51(unittest.TestCase):
    def test_detached_and_embedded_program_keep_code_addresses(self):
        context = Section('vector_banks', 'a'*64, 'untested_span', 4096, {}, {})
        for extended in (False, True):
            image_bytes = bytes(image(extended))
            bank, = builtins().identify(image_bytes).banks
            wrapped = bytes(13) + image_bytes + b'end'
            nested, = builtins().identify(wrapped, section=context).banks
            self.assertEqual((nested.offset, nested.size), (13, len(image_bytes)))
            self.assertEqual(nested.candidate, bank.candidate)
            c = bank.candidate
            self.assertEqual(c['language'], '8051:BE:16:default')
            self.assertEqual(set(c['pointer_targets']), {0x30, 0x80, 0x200, 0x300, 0x400})
            self.assertEqual([(r['va'], r['file_size']) for r in c['regions']],
                             [(0, 0x521)] + ([(0x8000, 5)] if extended else []))

    def test_corruption_or_resealed_invalid_vector_is_not_mapped(self):
        for offset in (0x380, 0x7ffe, 0x8000):
            b = image(True)
            b[offset] ^= 0x20
            with self.assertRaises(IntegrityError):
                parse(bytes(b))
        for offset in (0x33, 0x0e, 0x200, 0x330, 0x81, 0x92):
            b = image(True)
            b[offset] ^= 1
            self.assertIsNone(parse(bytes(seal(b))))
        self.assertIsNone(parse(bytes(image(True)[:0x7000])))

    def test_distinct_8051_spaces_do_not_prove_a_code_reference(self):
        def address(space):
            return Mock(getOffset=lambda: 0x80, getAddressSpace=lambda: space, isMemoryAddress=lambda: True)

        kind = Mock(isData=lambda: True)
        ref = Mock(getReferenceType=lambda: kind, getToAddress=lambda: address('SFR'))
        ins = Mock(getAddress=lambda: address('CODE'), getReferencesFrom=lambda: [ref])
        self.assertEqual(list(instruction_references(None, ins)), [])
