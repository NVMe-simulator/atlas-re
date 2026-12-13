"""Construct code witnesses with different addresses and no vendor bytes."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import struct
import tempfile
import unittest

from atlas_re.dossier.artifacts import verify_artifact_bytes
from atlas_re.decoders.api import Part
from atlas_re.decoders.micron import parse
from atlas_re.decoders.micron_service import service
from atlas_re.triage import Extractor, raw_candidates
from decoders.test_micron_program import directory, instructions, lit
from mapping.test_smi_overlay import thumb_call


def copies(lo, hi, base, start):
    pcs = []
    for i in range(6):
        mask = (0xc << i) | 0xc
        pc = start+24*i
        struct.pack_into('<5I', lo, pc, 0xe92d0000 | mask, 0xe8900000 | mask, 0xe8810000 | mask,
                         0xe8bd0000 | mask, 0xe12fff1e)
        pcs.append(pc+base)
    struct.pack_into('<7I', hi, len(hi)-32, 0xabcd1234, *reversed(pcs))


def local_calls(buf, count):
    for i in range(count):
        dest = 0x80+8*i
        at = 0x28+4*i
        buf[at:at+4] = thumb_call(at, dest)
        instructions(buf, dest, '30b530bd')


def pair():
    base, high = 0x32000, 0x50000
    lo = bytearray(0x600)
    hi = bytearray(0x300)
    instructions(lo, 0, '19ee110f')
    lit(lo, 4, 0x74, high, reg=1)
    instructions(lo, 62, 'bff36f8fbff34f8f')
    lit(lo, 0x52, 0x78, base+0x101)
    instructions(lo, 0x54, '0047')
    instructions(hi, 8, '10b510bd')
    instructions(hi, 16, '30b530bd')
    local_calls(hi, 8)
    struct.pack_into('<II', lo, 0x180, len(hi)-4, high)
    for i in range(2):
        off = 0x100+16*i
        instructions(lo, off, '10b5')
        lo[off+2:off+6] = thumb_call(base+off+2, high+8+8*i)
        hi[0x110+4*i:0x114+4*i] = thumb_call(high+0x110+4*i, base+off)
    copies(lo, hi, base, 0x200)
    return lo, hi


class ServiceTests(unittest.TestCase):
    def test_join_retains_the_original_directory_rows_and_hashes(self):
        lo, hi = pair()
        image = directory(0x570, [(5, bytes(256)), (11, lo), (12, hi)])
        layout = parse(image)
        layout.check(len(image))
        bank = layout.banks[-1]
        a, b = bank.parts
        for parts in ((a,), (a, a), (b, a), (a, replace(b, size=b.size-8)),
                      (a, Part(len(image), b.size, b.tag))):
            with self.assertRaisesRegex(ValueError, 'bank parts'):
                replace(layout, banks=(replace(bank, parts=parts),)).check(len(image))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'image'
            path.write_bytes(image)
            triage = Extractor(Path(tmp)/'work', {}).run(path)
            verify_artifact_bytes(triage, sha256(image).hexdigest())
            entry = triage['artifacts'][0]['directory'][-1]
            self.assertEqual([p['tag'] for p in entry['parts']], [11, 12])
            self.assertEqual([p['sha256'] for p in entry['parts']], [sha256(d).hexdigest() for d in (lo, hi)])
            entry['parts'][0]['sha256'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'source extent'):
                verify_artifact_bytes(triage, sha256(image).hexdigest())

    def test_same_layout_with_or_without_directory(self):
        lo, hi = pair()
        image = directory(0x570, [(5, bytes(256)), (11, lo), (12, hi)])
        banks = parse(image).banks
        self.assertEqual(len(banks), 2)
        candidate, = raw_candidates(bytes(lo+hi))
        self.assertEqual(candidate, banks[-1].candidate)
        self.assertEqual([r['va'] for r in candidate['regions']], [0x32000, 0x50000])
        self.assertEqual(candidate['regions'][1]['file_offset'], len(lo))
        self.assertTrue(candidate['seed_modes'][str(0x32100)])
        self.assertFalse(candidate['seed_modes'][str(0x32200)])

    def test_checks_split_copies_modes_and_both_directions(self):
        lo, hi = pair()
        self.assertIsNone(service(lo+hi, boundary=len(lo)+8))
        for i in (4, 82, 0x102, 0x180, 0x205, len(lo)+0x110, len(lo)-24+len(hi)):
            body = lo+hi
            body[i] ^= 4
            self.assertIsNone(service(body), hex(i))

    def test_small_image_does_not_absorb_the_parameter_section(self):
        lo = bytearray(512)
        hi = bytearray(224)
        instructions(lo, 0, '0048004709e0000000b5')
        local_calls(lo, 4)
        copies(lo, hi, 0xe000, 0x100)
        image = directory(0x570, [(5, bytes(256)), (11, lo), (12, hi)])
        _, stub, table = parse(image).banks
        self.assertEqual((stub.candidate['base'], stub.size), (0xe000, 512))
        self.assertIsNone(table.candidate)
        self.assertEqual(service(lo), stub.candidate)
        hi[-8] ^= 1
        self.assertIsNone(service(lo, other=hi))
