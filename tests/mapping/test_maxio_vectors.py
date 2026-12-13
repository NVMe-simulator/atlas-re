import struct
import unittest

from atlas_re.mapping.maxio_vectors import split_vector_banks


class SplitVectors(unittest.TestCase):
    def test_requires_unique_handlers_and_different_local_irq_calls(self):
        base = 0x4010000
        boot, handlers = bytearray(512), bytearray(512)
        sites = list(range(32, 144, 16))
        boot[:32] = bytes.fromhex('18f09fe5') * 8
        struct.pack_into('<8I', boot, 32, 128, *(base+s for s in sites))
        struct.pack_into('<3I', boot, 128, 0xee110f10, 0xe3c00005, 0xe3c00a01)
        for i, site in enumerate(sites):
            dest = 288 + 4*i
            struct.pack_into('<4I', handlers, site, 0xe92d500f, 0xeb000000 | ((dest-site-12)//4),
                             0xe8bd500f, 0xe25ef004)
            struct.pack_into('<I', handlers, dest, 0xe92d0060)
        rows = [dict(offset=i*512, size=512, transport_address=addr) for i, addr in enumerate((0x2000000, base, base))]
        for extra, expected in [(bytes(512), {0, 512}), (handlers, set())]:
            image = boot + handlers + extra
            self.assertEqual(set(split_vector_banks(image, rows)), expected)
        for off in (128, 512+sites[-1]+12, 512+sites[0]+4+3):
            image = boot + handlers + bytes(512)
            image[off] ^= 1
            self.assertFalse(split_vector_banks(image, rows))
