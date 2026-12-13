"""No name-based pairing. Both banks must call into the other in one archive."""
import io
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

from atlas_re.dossier.artifacts import artifact_coverage, artifact_records, verify_artifact_bytes, verify_records
from atlas_re.common import digest
from atlas_re.representation import targets
from atlas_re.mapping.standalone_arm import reset_bank, unplaced_calls
from atlas_re.triage import Extractor
from mapping.test_smi_overlay import arm_branch, word

BASE = 0x81060000


def vector_pair():
    low, high = bytearray(8192), bytearray(8192)
    for i in range(40):
        target = 256 if i == 0 else (20 if i == 5 else 512+32*i)
        word(low, 4*i, arm_branch(4*i, target))
        if i >= 8:
            struct.pack_into('<6I', low, target, 0xe92d0003, 0, 0, 0, 0xe8bd0003, 0xe25ef004)
    struct.pack_into('<14I', low, 256, *(0xe3a00000 | i<<12 for i in range(13)), 0xee110f10)
    low[4096:4104] = bytes(1<<n for n in range(8))
    struct.pack_into('<16H', low, 4104, *(1<<n for n in range(16)))
    for i in range(2):
        at = 2048+32*i
        struct.pack_into('<3I', low, at, 0xe59f1000, 0xe7d10002, 4096)
    for i in range(16):
        lo, hi = 5000+8*i, 6000+8*i
        word(low, lo, 0xe92d4010)
        word(high, hi, 0xe92d4010)
        struct.pack_into('<2I', high, 8*i, 0xe51ff004, lo)
        for bank, target in ((low, lo), (high, hi)):
            site = 3072+4*i
            word(bank, site, arm_branch(site, target) | 0x01000000)
        if i < 3:
            struct.pack_into('<2I', low, 6400+i*8, 0xe51ff004, BASE+hi)
    return bytes(low), bytes(high)


def pack(*pieces):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, 'w') as stream:
        for i, data in enumerate(pieces):
            stream.writestr(f'{i}.bin', data)
    return archive.getvalue()


def extract(root, data):
    path = root/'image.bin'
    path.write_bytes(data)
    return Extractor(root/'out', {}).run(path)


class SiblingTest(unittest.TestCase):
    def test_isolated_bank_needs_a_peer(self):
        low, high = vector_pair()
        self.assertEqual(reset_bank(low)['base'], 0)
        self.assertTrue(unplaced_calls(high))
        with tempfile.TemporaryDirectory() as name:
            r = extract(Path(name), high)
            self.assertEqual(r['modules'], [])
            records = artifact_records(r, artifact_coverage(r, ()), ())
            self.assertEqual(targets(records)[0]['needs'], 'companion')

    def test_two_independent_mask_lookups_are_needed(self):
        low, _ = vector_pair()
        for pos in (4096, 2048, 2052, 2056, 2080, 2084, 2088, 256):
            with self.subTest(offset=pos):
                bad = bytearray(low)
                bad[pos] ^= 0x20 if pos in (2052, 2084) else 1
                self.assertIsNone(reset_bank(bytes(bad)))

    def test_reversed_zip_order_and_peer_provenance(self):
        low, high = vector_pair()
        for blobs in ((high, low), (low, high)):
            with self.subTest(order=blobs[0] == high), tempfile.TemporaryDirectory() as name:
                data = pack(*blobs)
                triage = extract(Path(name), data)
                modules = {r['sha256']: r for r in triage['modules']}
                peer, other = modules[digest(low)], modules[digest(high)]
                self.assertEqual(other['analysis']['candidates'][0]['base'], BASE)
                self.assertEqual(other['transport_metadata']['address_peer'], peer['id'])
                verify_artifact_bytes(triage, digest(data))
                records = artifact_records(triage, artifact_coverage(triage, ()), ())
                verify_records(records, {}, digest(data))
                child = next(r for r in records if r['sha256'] == digest(high))
                child['transport_metadata']['address_peer_sha256'] = '0'*64
                self.assertRaises(ValueError, verify_records, records, {}, digest(data))

    def test_no_pair_across_archives_or_on_competing_or_missing_links(self):
        low, high = vector_pair()
        damaged = bytearray(low)
        word(damaged, 6404, 0)
        twin = bytearray(low)
        twin[-1] = 15
        bad_high = bytearray(high)
        for pos in range(0, 128, 8):
            word(bad_high, pos+4, 5200+pos)
        for data in (pack(high, damaged), pack(high, pack(low)), pack(high, low, twin), pack(bad_high, low)):
            with self.subTest(size=len(data)), tempfile.TemporaryDirectory() as name:
                triage = extract(Path(name), data)
                self.assertFalse(any('address_peer' in r.get('transport_metadata', {}) for r in triage['artifacts']))
                self.assertNotIn(digest(high), {r['sha256'] for r in triage['modules']})
