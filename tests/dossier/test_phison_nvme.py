"""Observations remain hypotheses. A mask alone never supplies a power scale."""
import copy
from pathlib import Path
import struct
import tempfile
import unittest

from atlas_re.dossier.artifacts import verify_artifact_bytes
from atlas_re.common import digest, read_json
from atlas_re.observations import collect, observations
from atlas_re.scan import scan
from atlas_re.triage import Extractor
from examples.power import evaluate, scenario
from support import validate_schema
from containers.test_phison_layout import members, parts, seal
from containers.test_transport_data import descriptors


def settings():
    name = b'EPFM4342'
    child = parts(b'P003', name, b'IC', [64])
    child[512:] = bytes(32768)
    child[512:518] = b'PhIsOn'
    child[512+0x600:512+0x6a0] = descriptors()
    start = 512+0x520
    struct.pack_into('<II', child, start, 300000, 4000000)
    struct.pack_into('<BHH', child, start+0x13, 4, 356, 361)
    struct.pack_into('<HH', child, start+0x26, 273, 356)
    return bytes(members(b'P003', b'UPDATE', b'CZ', [(name, b'IC', seal(child))]))


def paired(include_base=True):
    blob = bytearray(3*8192)
    spans = [dict(kind='payload', offset=8192, member='ETBC-test', size=16384)]
    if include_base:
        blob[:6] = b'PhIsOn'
        blob[0x600:0x6a0] = descriptors()
        spans.insert(0, dict(kind='payload', offset=0, member='ETBV-test', size=8192))
    start = 8192+0x600
    for i, power in enumerate((700, 300, 150, 300, 20)):
        offset = start+32*i
        struct.pack_into('<H', blob, offset, power)
        struct.pack_into('<H', blob, offset+8192, 65535)
        if i >= 3:
            struct.pack_into('<II', blob, offset+4, 3000, 10000)
            blob[offset+8196:offset+8204] = b'\xff'*8
    record = dict(id='m005', container='phison_code_blocks', sha256=digest(blob),
                  transport_regions=spans, transport_metadata=dict(controller='PS5029'))
    return blob, record


class SettingsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_partial_dossier_and_verified_evidence(self):
        source = self.root/'update'
        source.write_bytes(settings())
        options = {}
        triage = Extractor(self.root/'verify', options).run(source)
        verify_artifact_bytes(triage, digest(settings()))
        row, = triage['artifacts'][0]['phison_nvme']
        self.assertEqual(row['offsets'], [1024+0x520])
        row['hex'] = '00'*64
        row['sha256'] = digest(bytes(64))
        with self.assertRaisesRegex(ValueError, 'recorded tables'):
            verify_artifact_bytes(triage, digest(settings()))
        scan(str(source), self.root/'out', options)
        index = read_json(self.root/'out/simulator.json')
        validate_schema('simulator', index)
        self.assertEqual(index['mode'], 'blocked')
        base, item = index['observations']
        self.assertEqual(item['scope'], 'configuration_words')
        self.assertEqual(item['psd_sha256'], base['span_sha256'])
        self.assertEqual(item['status'], 'hypothesis')
        self.assertEqual(item['fields'][0], dict(field='RTD3R', offset=0, width=4, value=300000, unit='us'))
        self.assertNotIn('HMPRE', {f['field'] for f in item['fields']})
        report = evaluate(self.root/'out', [1000, 15000], 1000)
        profile, = report['profiles']
        self.assertEqual(profile['scenarios'][2], dict(state=3, idle_us=15000, arrival_phase='asleep',
                                                     resident_us=12000, extra_wait_us=3000,
                                                     resident_energy_at_max_pj=300000000))
        (self.root/'out/provenance.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'provenance hash mismatch'):
            evaluate(self.root/'out', [1], 0)

    def test_arrival_during_entry_and_at_boundaries(self):
        state = dict(id=3, operational=False, entry_latency_us=2000, exit_latency_us=4000, max_power_uw=1000)
        for idle, phase, delay, resident in [(100, 'awake', 0, 0), (101, 'entering', 5999, 0),
                                             (2100, 'asleep', 4000, 0), (2101, 'asleep', 4000, 1)]:
            row = scenario(state, idle, 100)
            self.assertEqual((row['arrival_phase'], row['extra_wait_us'], row['resident_us']), (phase, delay, resident))
            self.assertEqual(row['resident_energy_at_max_pj'], resident*1000)

    def test_temperatures_and_hmb_have_joint_sanity_checks(self):
        data = bytearray(8192)
        data[:6] = b'PhIsOn'
        data[0x800:0x8a0] = descriptors()
        data[0x706] = data[0x714] = 4
        struct.pack_into('<HH', data, 0x716, 356, 358)
        struct.pack_into('<HHBII', data, 0x71d, 273, 356, 1, 32768, 4096)
        struct.pack_into('<II', data, 0x734, 500000, 5000000)
        record = dict(container='phison_code_blocks', transport_metadata=dict(controller='PS5027'),
                      transport_regions=[dict(kind='payload', member='ERBV-test', size=len(data), offset=0)])
        self.assertIn('phison_nvme', collect(data, record))
        for site in [0x716, 0x71d, 0x722, 0x729, 0x737, 0x800]:
            bad = bytearray(data)
            bad[site] ^= 255
            if site == 0x800:
                bad[site:site+2] = bytes(2)
            self.assertNotIn('phison_nvme', collect(bad, record), hex(site))

    def test_paired_application_is_conditional_on_a_complete_table(self):
        for include_base in (True, False):
            raw, record = paired(include_base)
            record.update(collect(raw, record))
            item = observations(record)[-1]
            self.assertEqual((item['kind'], item['scope']), ('phison_nvme_fields', 'masked_fields'))
            self.assertEqual(item['fields'][0]['unit'], 'raw')
            self.assertEqual(len(item['fields']), 9)
            if include_base:
                self.assertEqual([s['max_power_uw'] for s in item['proposed_states']],
                                 [7000000, 3000000, 1500000, 30000, 2000])
                self.assertEqual(item['proposed_states'][3]['exit_latency_us'], 10000)
            else:
                self.assertNotIn('proposed_states', item)
                self.assertNotIn('psd_sha256', item)
            for key, value in [('offsets', [0]), ('hex', '00'*160), ('mask', {}), ('sha256', '0'*64)]:
                bad = copy.deepcopy(record)
                bad['phison_nvme'][0][key] = value
                with self.assertRaises(ValueError):
                    observations(bad)

    def test_partial_fields_or_reserved_bits_do_not_create_candidates(self):
        raw, record = paired()
        for change in (0x2602, 0x4600, 0x4603, 0x4666):
            bad = bytearray(raw)
            bad[change] ^= 1
            self.assertNotIn('phison_nvme', collect(bad, record))
