"""Independent address support must survive without any package name or length hints."""
from pathlib import Path
import random
import struct
import tempfile
import unittest
from unittest.mock import patch

from atlas_re.mapping.callbacks import callback_bank
from atlas_re.mapping.load_map import normalize
from atlas_re.mapping.standalone_arm import reset_bank, vector_bank
from atlas_re.triage import Extractor, raw_candidates
from decoders.test_pm9b1 import image as boot_package
from mapping.test_smi_overlay import arm_branch, thumb_call, word
from decoders.test_vendor_formats import hiur, vectors


BASE = 0x41200000


def callbacks(*, thumb=True, count=12, pointers=5):
    image = bytearray(3072)
    for i in range(max(count, pointers)):
        start = 1024 + i*16
        site = 512 + i*4
        word(image, start, 0xbd10b510 if thumb else 0xe92d4030)
        if i < pointers:
            word(image, 64+i*4, BASE+start+thumb)
        if i < count:
            if thumb:
                image[site:site+4] = thumb_call(site, start)
            else:
                word(image, site, arm_branch(site, start) | 0x1000000)
    return image


def irq_bank(size):
    body = bytearray(size)
    for i, t in enumerate([256, 96, 100, 104, 108, 20, 320, 112]):
        word(body, 4*i, arm_branch(4*i, t))
    word(body, 36, BASE+320)
    word(body, 256, 0xe51ff004)
    word(body, 260, BASE+0x901)
    for i in range(18):
        entry = 0x900 + 8*i
        site = 512 + 4*i
        word(body, entry, 0xbd10b510)
        word(body, 1024+4*i, BASE+entry+1)
        body[site:site+4] = thumb_call(site, entry)
    return bytes(body)


def extract(data):
    with tempfile.TemporaryDirectory() as name:
        path = Path(name)/'unknown.bin'
        path.write_bytes(data)
        return Extractor(Path(name)/'out', {}).run(path)


class StandaloneTest(unittest.TestCase):
    def test_literal_handler_modes_at_nonzero_base(self):
        for nvm in (False, True):
            with self.subTest(nvm=nvm):
                data = vectors(BASE, nvm=nvm)
                placement = reset_bank(bytes(data))
                self.assertEqual(normalize(placement, len(data))['base'], BASE)
                self.assertTrue(placement['seed_modes'][str(BASE+100)])
                self.assertFalse(placement['seed_modes'][str(BASE+60)])
                word(data, 32, BASE+64)
                self.assertIsNone(reset_bank(bytes(data)))

    def test_full_bank_is_never_discarded_as_a_duplicate(self):
        module, = extract(irq_bank(4096))['modules']
        self.assertIsNone(module['parent'])
        self.assertEqual(module['size'], 4096)
        self.assertEqual(module['analysis']['candidates'][0]['base'], BASE)

    def test_extend_initial_island_only_with_pointer_and_call_support(self):
        data = irq_bank(6144)
        self.assertEqual(vector_bank(data)['base'], BASE)
        module, = extract(data)['modules']
        self.assertEqual(module['size'], len(data))
        for at, extent in ((36, 4), (256, 4), (1024, 72), (512, 72)):
            damaged = bytearray(data)
            damaged[at:at+extent] = bytes(extent)
            self.assertIsNone(vector_bank(bytes(damaged)))

    def test_tiny_loader_requires_in_range_reset_branch_and_local_pointers(self):
        data = bytearray(1024)
        struct.pack_into('<5I', data, 0, 0xe51ff004, BASE+8, 0xe321f0d3, 0xe59fd000, 0xea000000)
        for i in range(4):
            word(data, 128+i*4, BASE+321+i*8)
            word(data, 320+i*8, 0xbd10b510)
        self.assertEqual(reset_bank(bytes(data))['code_scope'], 'boot_loader')
        word(data, 16, 0xea00ffff)
        self.assertIsNone(reset_bank(bytes(data)))

    def test_loader_without_a_descriptor_still_requires_multiple_pointers(self):
        data = boot_package()[0x4100:0x4500]
        self.assertEqual(reset_bank(bytes(data))['code_scope'], 'boot_loader')
        module, = extract(bytes(data))['modules']
        self.assertEqual(module['transport_metadata']['code_scope'], 'boot_loader')
        self.assertNotIn('descriptor', module['analysis']['candidates'][0]['reason'].lower())
        word(data, 0xc0, 0)
        self.assertIsNone(reset_bank(bytes(data)))

    def test_erom_stops_at_version_reference(self):
        body = hiur()[1]
        candidate = reset_bank(bytes(body))
        self.assertEqual(candidate['base'], 0x14000)
        self.assertLess(candidate['regions'][0]['file_size'], len(body))
        word(body, 0x100, 0)
        self.assertIsNone(reset_bank(bytes(body)))

    def test_independent_arm_and_thumb_entries(self):
        for thumb in (True, False):
            with self.subTest(thumb=thumb):
                image = bytes(callbacks(thumb=thumb))
                selected, = raw_candidates(image)
                self.assertEqual((selected['base'], selected['thumb']), (BASE, thumb))
                self.assertEqual(selected['anchors'], 5)
                self.assertEqual(sorted(selected['seeds']), selected['pointer_targets'])
                self.assertEqual(set(selected['seed_modes'].values()), {thumb})
                self.assertEqual(normalize(selected, len(image))['base'], BASE)
                self.assertEqual(raw_candidates(image, 0), [])

    def test_calls_and_callbacks_must_both_be_distinct(self):
        self.assertIsNone(callback_bank(bytes(callbacks(count=11))))
        self.assertIsNone(callback_bank(bytes(callbacks(pointers=3))))
        image = callbacks()
        for i in range(5):
            word(image, 64+4*i, BASE+1025)
        self.assertIsNone(callback_bank(bytes(image)))
        image = callbacks()
        for i in range(12):
            site = 512+4*i
            image[site:site+4] = thumb_call(site, 1024)
        self.assertIsNone(callback_bank(bytes(image)))

    def test_mixed_maps_and_invalid_modes_do_not_choose_a_base(self):
        data = callbacks()
        for i in range(5):
            word(data, 128+4*i, BASE+0x100000+1025+i*16)
        self.assertIsNone(callback_bank(bytes(data)))
        data = callbacks()
        for i in range(5):
            word(data, 64+4*i, BASE+1024+i*16)
        self.assertIsNone(callback_bank(bytes(data)))

    def test_bounded_vote_count_never_returns_partial_winner(self):
        with patch('atlas_re.mapping.callbacks._BUDGET', 4):
            self.assertIsNone(callback_bank(bytes(callbacks())))
        for data in (b'\xb5'*66000, b'\xff'*4096, random.Random(42).randbytes(65537)):
            self.assertIsNone(callback_bank(data))
            self.assertIsNone(reset_bank(data))
