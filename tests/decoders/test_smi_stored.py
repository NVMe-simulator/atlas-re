"""Unmatched SMI reference fields are not proof of readable instructions."""
import hashlib
import struct
import unittest

from atlas_re.decoders import builtins
from atlas_re.containers.package_layout import digest_directory


def entry(data, pos, tag, start, size, algorithm='sha256'):
    struct.pack_into('<4I', data, pos, tag, start, size, 0)
    value = hashlib.new(algorithm, data[start:start+size]).digest()
    data[pos+16:pos+16+len(value)] = value


class StoredExtents(unittest.TestCase):
    def test_css_field_and_extents(self):
        blob = bytearray(0xc000)
        struct.pack_into('<5I', blob, 0, 0, 0xa1, 0, 0, 0x126f)
        blob[0x3f0:0x400] = b'SM2269XTCSSHEAD\0'
        blob[0x800:0x810] = b'69AABOOTSVN00000'
        struct.pack_into('<I', blob, 0x850, 0xbba0ffee)
        entry(blob, 0x290, 3, 0x870, 0x4000)
        entry(blob, 0x2c0, 5, 0x8000, 0x4000)
        entry(blob, 0x2f0, 0x100, 0x400, 0x400)
        blob[-1] = 4
        layout = builtins().identify(bytes(blob))
        self.assertEqual(layout.container, 'smi_css')
        self.assertEqual([b.offset for b in layout.banks], [0x400, 0x870, 0x8000])
        self.assertEqual(layout.banks[-1].checksum, 'sha256:' + hashlib.sha256(bytes(0x4000)).hexdigest())
        self.assertFalse(any(b.candidate for b in layout.banks))
        self.assertEqual([b.autodetect for b in layout.banks], [False, False, True])
        for pos in (0x294, 0x29c, 0x5000, 0x800, 0x850):
            bad = blob.copy()
            bad[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                builtins().identify(bytes(bad))

        # A later revision stores the entries in file order, sometimes
        # appending 1 KiB outside the final section.
        blob[-1] = 0
        struct.pack_into('<I', blob, 0x850, 0xbba0fff2)
        blob[0x290:0x320] = blob[0x2f0:0x320] + blob[0x290:0x2f0]
        blob[0x80b:0x810] = b'V419A'
        blob += bytes([0x60])*32 + bytes(0x400-32)
        later = builtins().identify(bytes(blob))
        self.assertEqual([b.table_offset for b in later.banks], [0x290, 0x2c0, 0x2f0])
        self.assertTrue(later.banks[-1].autodetect)
        self.assertRaises(ValueError, builtins().identify, bytes(blob[:-1]))

    def test_mirrored_header_preserves_strict_digest_path(self):
        mirror = 0xc000
        blob = bytearray(mirror + 0x18000)
        blob[:8] = b'nvm \0\x08\0\0'
        blob[0x20:0x24] = b'RSA3'
        tag = b"Don't_Start_Now_SsdBinTagNVMe"
        blob[0x40:0x40+len(tag)] = tag
        blob[0xf4:0x100] = b'SM2268XTHEAD'
        entry(blob, 0x100, 0x100, 0x800, 0x800, 'sha384')
        entry(blob, 0x140, 3, 0x1000, 0x2000, 'sha384')
        entry(blob, 0x180, 5, 0x8000, 0x4000, 'sha384')
        blob[0x1c0:0x4c0] = b'\xff' * 0x300
        blob[mirror:mirror+0x4c0] = blob[:0x4c0]
        self.assertIsNone(builtins().identify(bytes(blob)))
        self.assertEqual(len(digest_directory(bytes(blob))), 3)
        blob[0x8000] = 1
        self.assertRaises(ValueError, digest_directory, bytes(blob))
        layout = builtins().identify(bytes(blob))
        self.assertEqual(layout.container, 'smi_rsa3_stored')
        self.assertTrue(all(b.checksum.startswith('sha384:') for b in layout.banks))
        for pos in (mirror+0x110, mirror+0x800, 0x1c0, 0x8000-1):
            bad = blob.copy()
            bad[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                builtins().identify(bytes(bad))
