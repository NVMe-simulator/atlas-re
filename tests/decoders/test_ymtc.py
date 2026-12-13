"""Synthetic, redistributable fixtures for packed Maxio/YMTC V001 banks."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
from zipfile import ZipFile

from atlas_re.dossier.artifacts import verify_artifact_bytes
from atlas_re.common import digest
from atlas_re.decoders.maxio import archived_vectors
from atlas_re.mapping.maxio_vectors import split_vector_banks
from atlas_re.containers.package_layout import mas_directory
from atlas_re.triage import Extractor


def package():
    image = bytearray(0x9000)
    image[:16] = b'MAS09_FWTAG_V001'
    image[0x400:0x410] = b'YMTC_AUTH_VER001'
    image[0x1000:0x1010] = b'LOADER_CERT_TAG1'
    struct.pack_into('<HH', image, 18, 2, 1)
    for i, (off, size, va) in enumerate(((0x2000, 0x2000, 0), (0x4000, 4096, 0x4000000), (0x5000, 16384, 0x4000000))):
        struct.pack_into('<HHIII', image, 0x70+16*i, i+4, i+4, size, va, 0xffff00a1 if i < 2 else 0xffff0000)
        struct.pack_into('<I', image, 0x290+4*i, off)
        image[off] = i+1
    image[0x270:0x290] = hashlib.sha256(image[0x2000:0x5000]).digest()
    return image


def vectors(local_irq):
    base = 0x4000000
    boot, handlers = bytearray(4096), bytearray(4096)
    boot[:32] = bytes.fromhex('18f09fe5') * 8
    irq = (512, 640)
    literals = [128, *range(base+32, base+72, 8), *(off if local_irq else base+off for off in irq)]
    struct.pack_into('<8I', boot, 32, *literals)
    struct.pack_into('<3I', boot, 128, 0xee110f10, 0xe3c00005, 0xe3c00a01)
    for i in range(5):
        struct.pack_into('<II', handlers, 32+i*8, 0xe3a00000 | (1 << i), 0xea000006-i*2)
    struct.pack_into('<I', handlers, 68, 0xe92d0060)
    struct.pack_into('<II', handlers, 84, 0xe8bd0060, 0xea000008)
    struct.pack_into('<I', handlers, 128, 0xe51ff004)
    irqs = boot if local_irq else handlers
    for i, off in enumerate(irq):
        dest = 1024 + i*16
        struct.pack_into('<I', irqs, off, 0xe92d503f)
        struct.pack_into('<I', irqs, off+32, 0xeb000000 | ((dest - off - 40)//4))
        struct.pack_into('<II', irqs, off+56, 0xe8bd503f, 0xe25ef004)
        struct.pack_into('<I', irqs, dest, 0xe92d4010)
    rows = [dict(offset=4096*i, size=4096, transport_address=va) for i, va in enumerate((0x2800000, base))]
    return boot + handlers, rows


class Ymtc(unittest.TestCase):
    def test_external_exception_entries_on_a_separately_identified_archive_member(self):
        image, rows = vectors(True)
        boot, resident = image[:4096], image[4096:]
        base = rows[1]['transport_address']
        struct.pack_into('<3I', boot, 140, 0xf57ff04f, 0xee010f10, 0xf57ff06f)
        self.assertIsNone(archived_vectors(bytes(boot), bytes(resident)))
        # A local callback table and separate BLs determine the resident's origin.
        for i in range(12):
            entry, call = 1536 + i*16, 1024 + i*4
            struct.pack_into('<I', resident, entry, 0xe92d4030)
            struct.pack_into('<I', resident, call, 0xeb000000 | ((entry-call-8)//4))
            struct.pack_into('<I', resident, 256+4*i, base+entry)
        self.assertEqual(archived_vectors(bytes(boot), bytes(resident))['entry'], base+32)
        for offset in (32, 68, 128):
            damaged = resident.copy()
            damaged[offset] ^= 16
            self.assertIsNone(archived_vectors(bytes(boot), bytes(damaged)))
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/'anonymous.zip'
            for ambiguous in (False, True):
                with ZipFile(path, 'w') as archive:
                    archive.writestr('1.bin', resident)
                    archive.writestr('2.bin', boot)
                    if ambiguous:
                        archive.writestr('3.bin', boot[:-1]+b'!')
                triage = Extractor(Path(work)/str(ambiguous), {}).run(path)
                verify_artifact_bytes(triage, digest(path.read_bytes()))
                first = triage['artifacts'][1]
                self.assertEqual(first['analysis']['candidates'][0]['entry'], base+(1536 if ambiguous else 32))
                self.assertEqual('address_peer' in first.get('transport_metadata', {}), not ambiguous)
                second = triage['artifacts'][2]
                self.assertEqual('address_peer' in second.get('transport_metadata', {}), not ambiguous)
                if not ambiguous:
                    self.assertIn(4, second['analysis']['candidates'][0]['seeds'])

    def test_all_local_reset_needs_the_exception_join_and_two_irq_returns(self):
        from atlas_re.mapping.standalone_arm import reset_bank
        image, rows = vectors(True)
        boot, resident = image[:4096], image[4096:]
        for i in range(5):
            struct.pack_into('<I', boot, 36+i*4, 256+8*i)
        boot[256:316] = resident[32:92]
        struct.pack_into('<3I', boot, 140, 0xf57ff04f, 0xee010f10, 0xf57ff06f)
        for i in range(8):
            struct.pack_into('<I', boot, 1500+4*i, 2000+8*i)
            struct.pack_into('<I', boot, 2000+8*i, 0xe92d4030)
        result = reset_bank(bytes(boot))
        self.assertEqual((result['base'], result['entry']), (0, 0))
        self.assertTrue(set(range(0, 32, 4)).issubset(result['seeds']))
        for off in (32, 44, 140, 256, 268, 292, 308, 512+60, 640+32):
            changed = boot.copy()
            changed[off] ^= 16
            self.assertIsNone(reset_bank(bytes(changed)), hex(off))

    def test_packed_length_mirror_and_primary_hash(self):
        image = package()
        rows = mas_directory(image)
        self.assertEqual([r['offset'] for r in rows], [0x2000, 0x4000, 0x5000])
        self.assertEqual(rows[1]['transport_address'], rows[2]['transport_address'])
        for at in (18, 20, 0x70, 0x82, 0x84, 0x9c, 0x270, 0x294, 0x1000, 0x4fff):
            bad = image.copy()
            bad[at] ^= 1
            with self.subTest(at=at), self.assertRaises(ValueError):
                mas_directory(bad)
        with self.assertRaises(ValueError):
            mas_directory(image[:-1])
        image[0x5000] ^= 1
        self.assertEqual(mas_directory(image), rows)  # Auxiliary data outside the primary hash.
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)/'input.bin'
            src.write_bytes(image)
            result = Extractor(Path(tmp)/'work', {}).run(src)
            self.assertFalse(result['modules'])
            self.assertEqual(len(result['unplaced']), 3)
            self.assertEqual(result['artifacts'][0]['transport_metadata']['primary_sections'], 2)

    def test_bare_reset_bank_with_local_irqs_requires_both_calls_and_returns(self):
        from atlas_re.mapping.standalone_arm import reset_bank
        image, _ = vectors(True)
        boot = image[:4096]
        struct.pack_into('<3I', boot, 140, 0xf57ff04f, 0xee010f10, 0xf57ff06f)
        candidate = reset_bank(boot)
        self.assertEqual(candidate['base'], 0)
        self.assertEqual(candidate['pointer_targets'], [128, 512, 640])
        self.assertEqual(set(candidate['seeds']), {0, 128, 512, 640, 1024, 1040})
        for at in (36, 56, 128, 144, 512+32, 640+56, 512+60, 640+60):
            bad = boot.copy()
            bad[at] ^= 1
            with self.subTest(at=at):
                self.assertIsNone(reset_bank(bad))

    def test_multiple_pairs_and_irq_location(self):
        for local in (True, False):
            image, rows = vectors(local)
            pair = split_vector_banks(image, rows)
            self.assertEqual(set(pair), {0, 4096})
            self.assertEqual(512 in pair[0]['seeds'], local)
            self.assertEqual(0x4000200 in pair[4096]['seeds'], not local)
            for off in (128, 4096+36, 4096+64, 4096+128, (0 if local else 4096)+512+60):
                bad = image.copy()
                bad[off] ^= 1
                with self.subTest(at=off):
                    self.assertFalse(split_vector_banks(bad, rows))
        image2, rows2 = vectors(True)
        for i in range(1, 6):
            struct.pack_into('<I', image2, 32+i*4, 0x4100020+(i-1)*8)
        rows2[1]['transport_address'] = 0x4100000
        both = rows + [dict(r, offset=r['offset']+8192) for r in rows2]
        self.assertEqual(len(split_vector_banks(image+image2, both)), 4)
