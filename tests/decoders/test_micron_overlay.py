"""Cross-check an overlay through the resident slot, dispatcher and reciprocal calls."""
from hashlib import sha256
from pathlib import Path
import struct
import tempfile
import unittest
from zipfile import ZipFile

from atlas_re.dossier.artifacts import verify_artifact_bytes
from atlas_re.decoders.micron import parse
from atlas_re.decoders.micron_dispatch import arm_callbacks
from atlas_re.decoders.micron_overlay import linked
from atlas_re.decoders.micron_program import program
from atlas_re.mapping.standalone_arm import required_peer
from atlas_re.triage import Extractor, raw_candidates
from decoders.test_micron_program import directory, instructions, lit, reset_pair
from mapping.test_smi_overlay import thumb_call, word


def sample(base=0x8800):
    stub, body = reset_pair(split=False)
    low, high = bytearray(body), bytearray(2048)
    struct.pack_into('<5I', low, 0x810, base, 1024, 0x24, 0x38, 0xffffffff)
    for i in range(10):
        row, func = 0x302+16*i, 64+32*i
        instructions(low, row, '01e0')
        instructions(low, row+6, '0fb402490020')
        low[row+12:row+16] = thumb_call(row+12, 0x240)
        low[row+15] &= ~0x40
        word(low, row+18, base+func+1)
        instructions(high, func, '10b5')
        high[func+2:func+6] = thumb_call(base+func+2, len(stub)+row)
        instructions(high, func+6, '10bd')
    for j in range(3):
        struct.pack_into('<2I', high, 768+j*8, 0xf000f8df, len(stub)+0x241+8*j)
    return stub, low, high


def detached_image(base, va):
    _, low, _ = sample()
    low = low[:0x800]
    init = bytearray(0x400)
    struct.pack_into('<4I', init, 0, 1, 0x901, 0xe1, 0)
    struct.pack_into('<3I', init, 0x60, va+0x6c, va+0x8c, va+0x9c)
    struct.pack_into('<7I', init, len(init)-28, 0x8800, 1024, 0x24, 0x38, 0xffffffff, 0, 0)
    for i, (site, obj, func) in enumerate([(0x400, 0xa0, 0x440), (0x46a, 0xe0, 0x490)]):
        struct.pack_into('<9I', init, obj, *(0x20100000+j*4 for j in range(9)))
        word(init, obj+(2+i)*4, base+func+1)
        instructions(low, func, '70b5')
        lit(low, site, 0x4c0+i*4, va+obj, 1)
        instructions(low, site+2, '627c51f8222021462846904770bd')
        struct.pack_into('<2I', low, 0x7f0+i*8, 0xf000f8df, 0x20000000+i*4)
    return low+init


class OverlayTests(unittest.TestCase):
    def test_interworking_requires_both_directions_and_every_target(self):
        base, va = 0x20100000, 0x40000
        resident = detached_image(0x1300, va)
        bank = bytearray(1024)
        for at in (0x80, 0xa0):
            instructions(bank, at, '08309fe51120d1e5022193e712ff2fe1')
            word(bank, at+16, va+0xe0)
        for j in range(6):
            instructions(bank, 0x100+8*j, '10402de91080bde8')
        offsets = [0x80, 0xa0, *range(0x100, 0x130, 8)]
        for i, pos in enumerate((0x8a0, 0x8e0)):
            targets = [base+o for o in offsets]
            targets.insert(i+2, (0x1741, 0x1791)[i])
            struct.pack_into('<9I', resident, pos, *targets)
        self.assertEqual(arm_callbacks(resident, bank, base), {base+o for o in offsets})
        self.assertFalse(arm_callbacks(resident, bank, base-0x1000))
        for target in (0x90, 0xb0, 0x84, 0x120):
            damaged = bytearray(bank)
            word(damaged, target, 0)
            self.assertFalse(arm_callbacks(resident, damaged, base))
        word(resident, 0x8e4, base+len(bank))
        self.assertFalse(arm_callbacks(resident, bank, base))

    def test_detached_program_has_two_independent_absolute_dispatches(self):
        for base, va in ((0x1300, 0x48000), (0x1680, 0x50000)):
            data = detached_image(base, va)
            layout, = raw_candidates(bytes(data))
            self.assertEqual(layout['entry'], base+0x440)
            self.assertEqual([(r['file_offset'], r['file_size'], r['va']) for r in layout['regions']],
                             [(0, 2048, base), (2048, 1024, va)])
            for site in [0x338, 0x40c, 0x440, 0x46f, 0x491, 0x4c0, 0x7f8, 0x864, 0x8a8, 0x8ec, 0xbec]:
                damaged = data.copy()
                damaged[site] ^= 1
                with self.subTest(site=hex(site)):
                    self.assertEqual(raw_candidates(bytes(damaged)), [])

    def test_extract_from_directory_and_no_guess_in_isolation(self):
        for base in (0x8800, 0x1af00):
            reset, low, high = sample(base)
            image = directory(0x570, [(5, bytes(256)), (1, reset), (2, low), (15, high)])
            owner, page = [b.candidate for b in parse(image).banks[-2:]]
            self.assertIn(len(reset)+0x302, owner['seeds'])
            self.assertEqual(page['base'], base)
            self.assertEqual(page['pointer_targets'], list(range(base+64, base+384, 32)))
            self.assertEqual(page['regions'][0]['file_size'], 1024)
            self.assertEqual(page['linked_bank'], dict(base=len(reset), sha256=sha256(low).hexdigest()))
            self.assertEqual(required_peer(bytes(high)), 'micron_program')
            self.assertEqual(raw_candidates(bytes(high)), [])

    def test_reversed_archive_order_and_missing_reset(self):
        stub, low, high = sample()
        for reset in (True, False):
            with tempfile.TemporaryDirectory() as name:
                path = Path(name)/'data.zip'
                with ZipFile(path, 'w') as archive:
                    archive.writestr('1', high)
                    archive.writestr('2', low)
                    if reset:
                        archive.writestr('3', stub)
                triage = Extractor(Path(name)/'work', {}).run(path)
                verify_artifact_bytes(triage, sha256(path.read_bytes()).hexdigest())
                page = triage['artifacts'][1]
                meta = page['transport_metadata']
                if reset:
                    self.assertEqual(meta['address_peer'], 'm002')
                    self.assertEqual(page['analysis']['candidates'][0]['base'], 0x8800)
                else:
                    self.assertEqual(meta['required_peer'], 'micron_program')

    def test_require_matching_size_pointers_dispatcher_and_return_calls(self):
        for off in (0x810, 0x814, 0x818, 0x302+12, 0x302+18, 0x342+8):
            reset, low, high = sample()
            layout = program(reset, low)
            low[off] ^= 1
            with self.subTest(off=off):
                self.assertIsNone(linked(low, high, layout))
        reset, low, high = sample()
        layout = program(reset, low)
        for i in range(10):
            off = 66+32*i
            high[off:off+4] = thumb_call(0x8800+off, len(reset)+0x304+16*i)
        self.assertIsNone(linked(low, high, layout))
        high = sample()[2]
        high[-1] = 1
        self.assertIsNone(linked(low, high, layout))
        struct.pack_into('<5I', low, 0x828, 0x8800, 1024, 0x24, 0x38, 0xffffffff)
        self.assertIsNone(linked(low, sample()[2], layout))
