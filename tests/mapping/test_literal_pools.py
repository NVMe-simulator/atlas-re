import struct
import unittest

from atlas_re.mapping.literal_pools import literal_bank
from atlas_re.mapping.standalone_arm import reset_bank
from mapping.test_smi_overlay import word
from mapping.test_standalone_arm import BASE, callbacks


def mixed_vectors():
    image = bytearray(4096)
    struct.pack_into('<8I', image, 0, *[0xe59ff018]*8)
    struct.pack_into('<8I', image, 32, 256, *(BASE+8*n for n in range(7)))
    struct.pack_into('<6I', image, 256, 0xee110f10, 0xe3c00005, 0xe3c00a01, 0xf57ff04f, 0xee010f10, 0xf57ff06f)
    for i in range(3):
        at = 512+32*i
        struct.pack_into('<2I', image, 128+8*i, 0xe51ff004, at+1)
        image[at:at+6] = bytes.fromhex('4df804ed83b0')
        image[at+20:at+26] = bytes.fromhex('03b05df804fb')
    return image


def diagnostics():
    image = callbacks(pointers=0)
    word(image, 0, 0xbd10b510)
    for i in range(6):
        at = 1600+32*i
        path = f'core/unit/worker{i}.c'.encode() + b'\0'
        image[at:at+len(path)] = path
        struct.pack_into('<H', image, 64+i*4, 0x491f)
        word(image, 192+i*4, BASE+at)
    return image


def assertion_calls():
    image = callbacks(pointers=0)
    word(image, 0, 0xbd10b510)
    path = b'driver/logging/sample.c\0'
    image[2048:2048+len(path)+6] = path+b'FALSE\0'
    struct.pack_into('<2I', image, 32, 0xe51ff004, 0x12345)
    for i in range(3):
        at = 128+32*i
        # LDR r1 / MOVW r2,#line / LDR r3,[sp] / ADD.W r0,r1,#24 / BLX 32
        image[at:at+12] = bytes.fromhex('3f4941f23c02259b01f11800')
        image[at+4] += i
        struct.pack_into('<HH', image, at+12, 0xf7ff, 0xe800 | (((32-at-16) >> 1) & 0x7fe))
        word(image, at+256, BASE+2048)
    return image


class LiteralPoolTests(unittest.TestCase):
    def test_external_vectors_require_local_reset_and_veneer_targets(self):
        image = mixed_vectors()
        candidate = reset_bank(bytes(image))
        self.assertEqual(candidate['base'], 0)
        self.assertTrue(candidate['seed_modes']['512'])
        self.assertFalse(candidate['seed_modes']['256'])
        for off in (32, 36, 256, 128, 512, 532):
            damaged = image.copy()
            damaged[off] ^= 1
            self.assertIsNone(reset_bank(bytes(damaged)))

    def test_source_pointers_come_from_literal_loads(self):
        image = diagnostics()
        self.assertEqual(literal_bank(bytes(image))['base'], BASE)
        image[64:88] = bytes(24)
        self.assertIsNone(literal_bank(bytes(image)))

    def test_identical_source_path_or_too_few_calls(self):
        image = diagnostics()
        for i in range(1, 6):
            pos = 1600+32*i
            image[pos:pos+24] = image[1600:1624]
        self.assertIsNone(literal_bank(bytes(image)))
        image = diagnostics()
        word(image, 512, 0)
        self.assertIsNone(literal_bank(bytes(image)))

    def test_assertions_match_line_numbers_expression_and_shared_target(self):
        image = assertion_calls()
        self.assertEqual(literal_bank(bytes(image))['base'], BASE)
        for off in (32, 128, 138, 384, 2048+24):
            damaged = image.copy()
            damaged[off] ^= 1
            self.assertIsNone(literal_bank(bytes(damaged)))
        for i in range(3):
            image[132+32*i] = 60
        self.assertIsNone(literal_bank(bytes(image)))
