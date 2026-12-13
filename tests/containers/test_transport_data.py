"""Source and detached checks for useful non-code artifacts in unresolved packages."""
import copy
from pathlib import Path
import struct
import tempfile
import unittest

from atlas_re.dossier.artifacts import verify_artifact_bytes, verify_records
from atlas_re.common import digest, read_json
from atlas_re.observations.power_states import decode, observations
from atlas_re.representation import describe, origins
from atlas_re.scan import extract_member, inspect_source, scan
from atlas_re.triage import Extractor
from containers.test_phison_layout import members, parts
from support import validate_schema


def descriptors():
    rows = bytearray()
    for i, (power, en, ex) in enumerate(((825, 0, 0), (400, 0, 0), (300, 0, 0),
                                         (250, 2000, 3000), (35, 5000, 35000))):
        rows += struct.pack('<HBBII4B16x', power, 0, 3 if i >= 3 else 0, en, ex, i, i, i, i)
    return rows


def phison():
    data = parts(b'P003', b'DEFAULTS', b'IC', [32])
    for offset in (512, 512+8192):
        data[offset:offset+6] = b'PhIsOn'
        data[offset+1536:offset+1696] = descriptors()
    return members(b'P003', b'UPDATE', b'CZ', [(b'DEFAULTS', b'IC', data)])


class TransportTests(unittest.TestCase):
    def test_scope_is_inherited_through_nested_members(self):
        rows = [dict(id='m000', method='input', parent=None),
                dict(id='m001', method='zip', parent='m000', transport_metadata={'code_scope':'boot_loader'}),
                dict(id='m002', method='provided_decoded', parent='m001'),
                dict(id='m003', method='format_bank', parent='m002'),
                dict(id='m004', method='zip', parent='m000')]
        self.assertEqual(origins(rows, ['m003', 'm004']),
                         dict(code_scope={'m003':'boot_loader'}, external_payloads=['m002']))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root/'file.bin'
        self.source.write_bytes(phison())

    def test_units_order_zero_values_and_invalid_optional_data(self):
        table = descriptors()
        states = decode(table)
        self.assertEqual([s['max_power_uw'] for s in states], [8250000,4000000,3000000,25000,3500])
        self.assertIsNone(states[0]['entry_latency_us'])
        self.assertEqual(states[4]['exit_latency_us'], 35000)
        self.assertFalse(states[3]['operational'])
        for at in (2, 3, 5, 12, 14, 23, 3*32+3, -1):
            bad = table.copy()
            bad[at] ^= 0x10
            self.assertIsNone(decode(bad))
        self.assertIsNone(decode(table[:-1]))
        table[32:34] = table[:2]
        self.assertIsNone(decode(table))

    def test_repeated_profiles_are_one_hypothesis_with_all_offsets(self):
        result = inspect_source(str(self.source), {})
        self.assertEqual(result['candidates'], [])
        obs, = result['observations']
        self.assertEqual((obs['scope'], obs['status']), ('package_defaults', 'hypothesis'))
        self.assertEqual(obs['file_offsets'], [0xa00, 0x2a00])
        self.assertEqual(obs['span_sha256'], digest(descriptors()))
        self.assertEqual(result['targets'][0]['method'], 'after_block_header')
        target = result['targets'][0]
        self.assertEqual((target['member'], target['part'], target['parent'], target['parent_file_offset']),
                         ('DEFAULTS', 0, 'm000', 1024))
        for field, value in (('sha256','0'*64), ('hex', '00'*160), ('offsets',[0x800000]),
                             ('offsets',[2560,2560]), ('offsets',[0]), ('size',True)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                bad = copy.deepcopy(result['artifacts'][0])
                bad['nvme_psd'][0][field] = value
                observations(bad)

    def test_publication_compares_tables_with_input_and_blocks_code_claims(self):
        result = Extractor(self.root/'verify', {}).run(self.source)
        verify_artifact_bytes(result, digest(phison()))
        # A local copy can have a valid digest and still point at the wrong
        # place in the transport. Verify that link before dropping the input.
        payload = result['artifacts'][1]
        payload['offset'] -= 1
        with self.assertRaisesRegex(ValueError, 'extent differs'):
            verify_artifact_bytes(result, digest(phison()))
        payload['offset'] += 1
        # The second offset exists but cannot be removed without detection at publication.
        result['artifacts'][0]['nvme_psd'][0]['offsets'].pop()
        with self.assertRaisesRegex(ValueError, 'differ from input'):
            verify_artifact_bytes(result, digest(phison()))
        out = self.root/'result'
        report = scan(str(self.source), out, {})
        index = read_json(out/'simulator.json')
        validate_schema('simulator', index)
        self.assertEqual((report['mode'], report['modules'], report['observations']), ('blocked', [], 1))
        self.assertTrue(report['detached']['ok'])
        self.assertEqual(index['sections'], [])
        self.assertEqual(index['coverage']['targets'][0]['sha256'], digest(phison()[1024:]))
        self.assertNotIn('mechanisms', index)
        self.assertEqual(report['validation']['asm_instructions'], 0)
        (out/'evidence').rmdir()
        (out/'catalog').rmdir()
        from atlas_re.validator import validate
        self.assertTrue(validate(out)['ok'])
        rows = read_json(out/'provenance.json')['artifacts']
        rows[-1]['profile']['repeated_blocks_16b'] = 1 << 20
        self.assertRaises(ValueError, verify_records, rows, {}, digest(phison()))

    def test_exact_member_export_by_id_or_digest_never_overwrites(self):
        blob = phison()[1024:]
        for selector in ('m001', digest(blob)):
            output = self.root/selector
            result = extract_member(str(self.source), selector, output, expected_sha256=digest(phison()))
            self.assertEqual((result['sha256'], output.read_bytes()), (digest(blob), blob))
            self.assertEqual(output.stat().st_mode & 0o111, 0)
            self.assertRaises(ValueError, extract_member, str(self.source), 'm000', output)
            self.assertEqual(output.read_bytes(), blob)
        with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):
            extract_member(str(self.source), 'm001', self.root/'none', expected_sha256='e'*64)
        self.assertFalse((self.root/'none').exists())

    def test_equal_block_and_sector_position_are_separate_measurements(self):
        sector = b''.join(bytes([i])*16 for i in range(32))
        self.assertEqual(describe(sector*2 + sector[16:32]),
                         dict(sample_bytes=1040, repeated_blocks_16b=33, repeated_at_same_sector_offset=32))

    def test_extract_offsets_are_relative_to_the_selected_member(self):
        blob = phison()[1024:]
        out = self.root/'table'
        result = extract_member(str(self.source), digest(blob), out, offset=0x600, size=160)
        self.assertEqual(out.read_bytes(), descriptors())
        self.assertEqual((result['artifact_sha256'], result['sha256']), (digest(blob),digest(descriptors())))
        self.assertEqual((result['offset'], result['size']), (0x600,160))
        tail = self.root/'last'
        extract_member(str(self.source), 'm001', tail, offset=len(blob)-1)
        self.assertEqual(tail.read_bytes(), blob[-1:])
        for offset, size in ((-1,2), (0,-1), (0,0), (False,1), (len(blob),1), (1,len(blob))):
            with self.subTest(offset=offset, size=size), self.assertRaises(ValueError):
                extract_member(str(self.source), 'm001', self.root/'bad', offset=offset, size=size)
        self.assertFalse((self.root/'bad').exists())

    def test_counted_config_without_execution_or_register_claim(self):
        body = parts(b'P003', b'EPFM5649', b'VI', [8])
        body[512:] = bytes(len(body)-512)
        struct.pack_into('<HH', body, 512+0x70, 0x200, 4)
        for i in range(4):
            struct.pack_into('<II', body, 1024+8*i, 0x03100020+4*i, 128-i)
        def image(block):
            return members(b'P003', b'UPDATE', b'CZ', [(b'EPFM5649', b'VI', block)])
        self.source.write_bytes(image(body))
        out = self.root/'counted'
        info = scan(str(self.source), out, {})
        doc = read_json(out/'simulator.json')
        validate_schema('simulator', doc)
        self.assertEqual((info['mode'], doc.get('mechanism_ids', [])), ('blocked', []))
        table, = doc['observations']
        self.assertEqual((table['kind'], table['scope'], table['status']),
                         ('phison_parameters', 'file_order', 'observed'))
        self.assertEqual(table['file_offsets'], [1536])
        self.assertEqual(table['pairs'][-1], dict(key=0x0310002c, value=125))
        self.assertEqual(table['span_sha256'], digest(body[1024:1056]))
        for pos in (1024, 1027, 1056, 512+0x70, 512+0x72):
            broken = body.copy()
            broken[pos] ^= 1
            self.source.write_bytes(image(broken))
            self.assertEqual(inspect_source(str(self.source), {})['observations'], [])

    def test_tagged_config_requires_whole_aligned_table_and_keeps_copies(self):
        from atlas_re.observations import collect, observations
        data = bytearray(8192)
        spans = [dict(kind='payload', offset=off, size=4096, member='ERIC001') for off in (0,4096)]
        for s in spans:
            for i in range(8):
                struct.pack_into('<4I', data, s['offset']+0x600+16*i, 16, 0, i, 0xf8010010+4*i)
        record = dict(id='m000', sha256=digest(data), container='phison_code_blocks',
                      transport_metadata=dict(controller='PS5027'), transport_regions=spans)
        record.update(collect(data, record))
        table, = observations(record)
        self.assertEqual(table['file_offsets'], [0x600, 0x1600])
        self.assertEqual(table['pairs'][3], dict(key=0xf801001c, value=3))
        for pos in (0x600,0x604,0x60c,0x61f,0x680):
            bad = data.copy()
            bad[pos] ^= 4 if pos == 0x61f else 1
            fields = collect(bad, record)
            self.assertEqual(fields['phison_parameters'][0]['offsets'], [0x1600])
        for k, v in (('offsets',[0x604]), ('offsets',[0x600]*2), ('stride',8),
                     ('hex','00'*128), ('sha256','1'*64)):
            bad = copy.deepcopy(record)
            bad['phison_parameters'][0][k] = v
            with self.subTest(field=k), self.assertRaises(ValueError):
                observations(bad)
