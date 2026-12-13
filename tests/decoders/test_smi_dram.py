"""The RAM initialization slot needs an independent boot load address."""
from pathlib import Path
import struct
import tempfile
import unittest

from atlas_re.dossier.artifacts import verify_artifact_bytes
from atlas_re.common import digest
from atlas_re.decoders import builtins
from atlas_re.decoders.framing import embedded_updates
from atlas_re.decoders.smi_extension import linked_dram
from atlas_re.mapping.load_map import normalize
from atlas_re.mapping.standalone_arm import required_peer
from atlas_re.triage import raw_candidates
from mapping.test_sibling_banks import extract, pack
from decoders.test_smi_extension import call, dual, literal, local, put, retry

BASE = 0x41008000


def images(tagged=True):
    boot = retry() if tagged else dual()
    body = bytearray(b'\xff'*32768)
    if tagged:
        put(body, 0, b'SM2267AADRAM')
        put(body, len(body)-16, b'SM2267AADRAMTail')
    put(body, 16, bytes.fromhex('10b5554c2078000613d40020'))
    local(body, 0x280, at=0x500)
    put(body, 0x1200, bytes.fromhex('00207047')*5+(b'\x70\x47' if tagged else b''))
    for i in range(4):
        literal(boot, 0xb00+2*i, 0xb20+4*i, 0x30400+4*i)
        literal(body, 0x70+2*i, 0x100+4*i, 0x30400+4*i)
    put(boot, 0x780, bytes.fromhex('4ff40043004a28684ff4c03101440020'))
    literal(boot, 0x784, 0x860, BASE, reg=2)
    call(boot, 0x790, 0x840)
    struct.pack_into('<2I', boot, 0x840, 0xf000f8df, 0x3e1)
    pos = 0x794
    if not tagged:
        put(boot, pos, bytes.fromhex('002028706b48877080f80380'))
        pos += 12
    put(boot, pos, bytes.fromhex('002000498847'))
    literal(boot, pos+2, 0x864, BASE+17, reg=1)
    return bytes(boot), bytes(body)


class DramTests(unittest.TestCase):
    def test_read_direct_and_wrapped_pairs(self):
        for tagged in (True, False):
            boot, body = images(tagged)
            self.assertEqual(raw_candidates(body), [])
            self.assertEqual(required_peer(body), 'smi_boot_extension')
            pair = boot+body
            layout = builtins().identify(pair)
            self.assertEqual(layout.code_scope, 'boot_loader')
            first, second = layout.banks
            self.assertTrue(first.autodetect)
            self.assertEqual((second.offset, second.size), (len(boot), len(body)))
            c = normalize(second.candidate, len(body))
            self.assertEqual(c['entry'], BASE+16)
            self.assertEqual(c['regions'][0]['file_size'], 0x1200+20+2*tagged-16)
            self.assertEqual(embedded_updates(b'abc'+pair+b'end', builtins()), [(3, len(pair)+3)])

    def test_reject_unlinked_callsites_and_mixed_peers(self):
        boot, body = images()
        other_boot, other_body = images(False)
        self.assertIsNone(linked_dram(boot, other_body))
        self.assertIsNone(linked_dram(other_boot, body))
        for pos in (0x780, 0x785, 0x78a, 0x790, 0x798, 0x860, 0x864, 0x840, 0xb20):
            with self.subTest(boot=pos):
                bad = bytearray(boot)
                bad[pos] ^= 0x10
                self.assertIsNone(linked_dram(bytes(bad), body))
        self.assertIsNone(linked_dram(boot, body[:-1]))
        for pos in (0, 16, 0x100, 0x1210, -1):
            with self.subTest(dram=pos):
                bad = bytearray(body)
                bad[pos] ^= 1
                self.assertIsNone(linked_dram(boot, bytes(bad)))

    def test_archive_keeps_loader_scope_and_source_peer(self):
        boot, body = images()
        for data in (pack(boot, body), pack(body, boot)):
            with tempfile.TemporaryDirectory() as name:
                triage = extract(Path(name), data)
                modules = {r['sha256']: r for r in triage['modules']}
                peer, other = modules[digest(boot)], modules[digest(body)]
                self.assertEqual(other['transport_metadata']['address_peer'], peer['id'])
                self.assertEqual(other['transport_metadata']['code_scope'], 'boot_loader')
                self.assertEqual(other['analysis']['candidates'][0]['base'], BASE+16)
                verify_artifact_bytes(triage, digest(data))
