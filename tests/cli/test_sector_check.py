"""Detached access to sector evidence and update fields, including physical CAB holes."""
from binascii import crc_hqx
from contextlib import redirect_stdout
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from atlas_re.dossier.artifacts import verify_records
from atlas_re.common import digest, read_json
from atlas_re.dossier.file_evidence import file_evidence
from atlas_re.dossier.lookup import lookup
from atlas_re.run import main
from atlas_re.scan import scan
from atlas_re.cli.sector_check import check_sectors
from support import validate_schema
from containers.test_fluf_layout import bot_image
from containers.test_hynix_bc import example


class SectorEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root/'result'
        self.candidate = self.root/'logical.bin'

    def publish(self, data):
        path = self.root/'update'
        path.write_bytes(data)
        scan(path, self.folder, {})
        path.unlink()
        doc = read_json(self.folder/'simulator.json')
        validate_schema('simulator', doc)
        return doc

    def sectors(self):
        data = (b'z'*512, b'x'*512, b'y'*400)
        tags = [crc_hqx(b.ljust(512, b'\x00'), 0xffff) for b in data]
        return data, self.publish(example(b'EBINCEP2', tags=tags, padding=112))

    def test_partial_and_complete(self):
        data, doc = self.sectors()
        self.assertEqual(doc['observations'][0]['kind'], 'update_identity')
        item = doc['coverage']['artifacts'][1]
        self.candidate.write_bytes(b''.join(data))
        full = check_sectors(self.folder, item['sha256'], self.candidate)
        self.assertEqual((full['result'], full['matching_sectors'], full['zero_bytes_added']), ('match', 3, 112))
        self.assertTrue(full['complete_section'])
        self.assertEqual(full['status'], 'hypothesis')
        self.candidate.write_bytes(data[1])
        part = check_sectors(self.folder, item['id'], self.candidate, 1)
        self.assertEqual(part['result'], 'match')
        self.assertFalse(part['complete_section'])
        self.assertEqual(part['tags_offset'], full['tags_offset']+4)
        self.candidate.write_bytes(data[2])
        result = check_sectors(self.folder, item['id'], self.candidate, 2)
        self.assertEqual((result['matching_sectors'], result['zero_bytes_added']), (1, 112))
        self.candidate.write_bytes(bytes(512))
        output = io.StringIO()
        with redirect_stdout(output):
            code = main(['check-sectors', str(self.folder), str(self.candidate), '--member', item['id'],
                         '--start-sector', '2'])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue())['first_mismatches'], [2])

    def test_wrong_positions_and_incomplete_padding(self):
        data, doc = self.sectors()
        for start, n in [(None, 512), (0, 0), (3, 512), (-1, 512), (2, 399), (1, 400), (1, 1025)]:
            self.candidate.write_bytes(bytes(n))
            with self.subTest(start=start, n=n), self.assertRaises(ValueError):
                check_sectors(self.folder, 'm001', self.candidate, start)
        self.candidate.write_bytes(data[0])
        with self.assertRaisesRegex(ValueError, 'hynix_sectors'):
            check_sectors(self.folder, 'm000', self.candidate, 0)

    def test_equal_banks_in_different_images_keep_their_own_padding(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, 'w') as stream:
            for n in (4, 480):
                stream.writestr(str(n), example(b'EBINCEP2', tag=0x1634, padding=512-n))
        doc = self.publish(archive.getvalue())
        a, b = [x for x in doc['coverage']['artifacts'] if x['method'] == 'hynix_sectors']
        self.assertEqual(a['sha256'], b['sha256'])
        self.assertNotEqual(a['parent'], b['parent'])
        self.candidate.write_bytes(bytes(512))
        with self.assertRaisesRegex(ValueError, 'unique SHA'):
            check_sectors(self.folder, a['sha256'], self.candidate)
        self.assertEqual(sorted(check_sectors(self.folder, x['id'], self.candidate)['declared_length']
                                for x in (a, b)), [4, 480])

    def test_sections_and_tags_are_bound_to_directory(self):
        _, doc = self.sectors()
        rows = doc['coverage']['artifacts']
        source = rows[0]
        self.assertEqual(len(source['transport_headers']), 3)
        entry = source['directory'][0]
        result = lookup(self.folder, 'm000', entry['tags_offset'], 12, file_offset=True)
        self.assertEqual(result['views'], [])
        self.assertEqual(digest(bytes.fromhex(result['file_evidence']['bytes'])), entry['tags_sha256'])
        for i in range(3):
            altered = copy.deepcopy(rows)
            saved = altered[0]['transport_headers'][i]
            forged = bytes(len(saved['hex'])//2)
            saved.update(hex=forged.hex(), sha256=digest(forged))
            with self.assertRaisesRegex(ValueError, 'archived'):
                verify_records(altered, {}, source['sha256'])
        altered = copy.deepcopy(rows)
        altered[0]['transport_headers'][-1]['offset'] += 4
        with self.assertRaisesRegex(ValueError, 'geometry'):
            verify_records(altered, {}, source['sha256'])

    def test_fluf_adjacent_fields_without_build_strings(self):
        doc = self.publish(bot_image(b'On computer fixture_host\n')+b'bytes'*512)
        identity, = doc['observations']
        self.assertEqual(identity['status'], 'observed')
        self.assertEqual({f['field']: f['value'] for f in identity['fields']},
                         dict(product_id='example_perf', vcs_id='0x0000FeED', flash_version='TEST0002',
                              rom_version='ROM_A001'))
        self.assertNotIn(b'fixture_host'.hex(), json.dumps(doc))
        result = lookup(self.folder, 'm000', 0x2f0, 17, file_offset=True)['file_evidence']
        self.assertIsNone(result['bytes'])
        self.assertEqual(result['unavailable'], [dict(file_offset=0x300, size=1)])
        self.assertEqual(''.join(f['bytes'] for f in result['fragments']), b'ROM_A001TEST0002'.hex())

    def test_cab_header_between_retained_words_is_not_a_file_byte(self):
        source = dict(name='source', id='m000', parent=None, location={'kind':'input'}, size=40, sha256='0'*64)
        segments = [dict(file_offset=0, size=3, parent_file_offset=5),
                    dict(file_offset=3, size=3, parent_file_offset=16)]
        child = dict(name='config', id='m001', parent='m000', size=6, sha256=digest(b'abcdef'),
                     location=dict(kind='parent_file_segments', segments=segments), firmware_properties='abcdef')
        index = dict(coverage=dict(artifacts=[source, child]), modules={})
        part = file_evidence(index, 'm000', 6, 12)
        self.assertEqual(part['unavailable'], [dict(file_offset=8, size=8)])
        self.assertIsNone(part['bytes'])
        self.assertEqual([r['bytes'] for r in part['fragments']], [b'bc'.hex(), b'de'.hex()])
        self.assertEqual(file_evidence(index, 'm001', 0, 6)['bytes'], b'abcdef'.hex())
