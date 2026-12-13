import struct
import unittest

from atlas_re.mapping.smi_overlay import smi_overlay_banks


BOOT_END = 0x4000
SLOT = 0x2000
OVERLAY = BOOT_END + SLOT


def word(image, site, value):
    struct.pack_into('<I', image, site, value)


def arm_branch(site, dest):
    return 0xea000000 | ((dest - site - 8) // 4 & 0xffffff)


def thumb_call(site, dest):
    delta = dest - site - 4
    sign = (delta >> 24) & 1
    j1 = 1 ^ sign ^ ((delta >> 23) & 1)
    j2 = 1 ^ sign ^ ((delta >> 22) & 1)
    first = 0xf000 | sign << 10 | (delta >> 12 & 0x3ff)
    second = 0xd000 | j1 << 13 | j2 << 11 | (delta >> 1 & 0x7ff)
    return struct.pack('<HH', first, second)


def sample():
    image = bytearray(OVERLAY + SLOT)
    for i in range(16):
        target = 0x500 if i == 0 else (20 if i == 5 else 0x700 + 4 * i)
        word(image, 4 * i, arm_branch(4 * i, target))
    image[0x100:0x100 + 16] = b'SM2410XT-RrTable'
    for base in (0, BOOT_END):
        for reg in range(4):
            word(image, base + 0x500 + reg * 4, 0xe3a00000 | reg << 12)
        word(image, base + 0x510, arm_branch(0x510, 0x600))
        word(image, base + 0x600, 0xe51ff004)
        word(image, base + 0x604, 0x801)
        for i in range(12):
            addr = 0x800 + i * 0x10
            image[base + addr:base + addr + 4] = bytes.fromhex('10b510bd')
            if base == 0:
                word(image, 0x180 + 4 * i, addr + 1)
    for i in (0, 1, 2, 3, 4, 7):
        site, literal = 4 * i, 0x100 + 4 * min(i, 6)
        target = 0x500 if i == 0 else 0x700 + site
        word(image, BOOT_END + site, 0xe59ff000 | (literal - site - 8))
        word(image, BOOT_END + literal, target)
    word(image, BOOT_END + 20, arm_branch(20, 20))
    word(image, BOOT_END + 24, arm_branch(24, 0x740))
    word(image, BOOT_END + 0x114, 0x740)
    for i in range(8, 24):
        word(image, BOOT_END + i * 4, arm_branch(i * 4, 0x720 + i * 4))
    for i in range(8):
        addr = 0x400 + 32 * i
        word(image, OVERLAY + i * 4, SLOT + addr + 1)
        image[OVERLAY + addr:OVERLAY + addr + 8] = (
            b'\x10\xb5' + thumb_call(SLOT + addr + 2, 0x810 + 16 * (i % 2)) + b'\x10\xbd')
    for end, tag in [(BOOT_END, b'A1234B BOOT     '), (OVERLAY, b'A1234B7 00 BiCS4'),
                     (len(image), b'A1234B NVME     ')]:
        image[end - 16:end] = tag
    return image


class SmiOverlayTests(unittest.TestCase):
    def test_two_resident_images_and_a_separate_dispatch_overlay(self):
        banks = smi_overlay_banks(sample())
        self.assertEqual([(off, size, c['base']) for off, size, c in banks],
                         [(0, 0x8b4, 0), (BOOT_END, 0x8b4, 0), (OVERLAY, 0x4e8, SLOT)])
        for _, _, c in banks[:2]:
            self.assertFalse(c['seed_modes']['0'])
            self.assertTrue(c['seed_modes'][str(0x800)])
        self.assertTrue(banks[2][2]['thumb'])
        self.assertEqual(banks[2][2]['pointer_targets'], list(range(SLOT + 0x400, SLOT + 0x500, 32)))

    def test_tag_and_vector_without_thumb_evidence_do_not_place_code(self):
        image = sample()
        for site in (0x100, BOOT_END - 16, 20):
            with self.subTest(site=site):
                bad = image.copy()
                bad[site] ^= 0x40
                self.assertEqual(smi_overlay_banks(bad), [])
        bad = image.copy()
        word(bad, 0x604, 0x800)
        self.assertEqual(smi_overlay_banks(bad), [])
        bad = image.copy()
        for i in range(12):
            word(bad, 0x180 + 4 * i, 0x801)
        self.assertEqual(smi_overlay_banks(bad), [])
        # Unreachable literal after an early return must not anchor reset.
        word(image, 0x510, 0xe12fff1e)
        self.assertEqual(smi_overlay_banks(image), [])

    def test_disagreeing_irq_mirror_preserves_only_first_resident(self):
        image = sample()
        word(image, BOOT_END + 0x114, 0x744)
        self.assertEqual([o for o, _, _ in smi_overlay_banks(image)], [0])

    def test_rejects_bad_footer_size_local_alignment_and_external_calls(self):
        image = sample()
        for kind in ('wrong_revision', 'truncated', 'shift_table', 'same_callee'):
            with self.subTest(kind=kind):
                bad = image.copy()
                if kind == 'wrong_revision':
                    bad[-16] ^= 1
                elif kind == 'truncated':
                    bad.pop()
                elif kind == 'shift_table':
                    for i in range(8):
                        word(bad, OVERLAY + i * 4, SLOT + 0x403 + i * 32)
                else:
                    for i in range(8):
                        site = 0x402 + 32 * i
                        bad[OVERLAY + site:OVERLAY + site + 4] = thumb_call(SLOT + site, 0x810)
                self.assertEqual([o for o, _, _ in smi_overlay_banks(bad)], [0, BOOT_END])
