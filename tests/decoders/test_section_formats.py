"""An inner decoder may need data from a directory which was parsed earlier."""
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from atlas_re.dossier.artifacts import artifact_coverage, artifact_records, verify_artifact_bytes, verify_records
from atlas_re.common import digest
from atlas_re.decoders import Bank, Format, Layout, Registry, SectionFormat, Transform
from atlas_re.triage import Extractor, select_member
from support import elf
from containers.test_hynix_bc import example
from containers.test_phison_layout import m003


class SectionReaders(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def run_reader(self, data, *formats):
        source = self.root/'opaque.data'
        source.write_bytes(data)
        self.registry = Registry(formats=formats)
        result = Extractor(self.root/'work', {}, decoders=self.registry).run(source)
        verify_artifact_bytes(result, digest(data), decoders=self.registry)
        records = artifact_records(result, artifact_coverage(result, ()), ())
        verify_records(records, {}, digest(data))
        return result

    def test_only_matching_parent_supplies_metadata_and_exact_sector_tags(self):
        data = bytes(example(b'EBINCEP2'))
        seen = []
        def check(body, section):
            self.assertEqual(section.container, 'hynix_ebincep2')
            self.assertEqual(section.method, 'hynix_sectors')
            self.assertEqual(section.metadata['revision'], '12345678')
            self.assertEqual(section.parent_sha256, digest(data))
            self.assertEqual(section.descriptor['member'], 'FTL_COD')
            self.assertEqual(section.descriptor['section_group'], 5)
            self.assertEqual(section.descriptor['transport_address'], 0x123400)
            self.assertEqual(section.tags, struct.pack('<I', 0x1234))
            self.assertEqual(data[section.offset:section.offset+len(body)], body)
            self.assertNotIn('artifact', section.descriptor)
            with self.assertRaises(TypeError):
                section.descriptor['member'] = 'another'
            seen.append(body)
        fmt = SectionFormat('sector_test', ('hynix_ebincep2',), check)
        self.run_reader(data, fmt)
        self.run_reader(bytes(example(b'EBCP\x15\x01\x15\x20')), fmt)
        self.run_reader(bytes(range(256))*2, fmt)
        self.assertEqual(seen, [bytes(range(256))*2])
        self.assertEqual(self.registry.describe(), [
            dict(id='sector_test', kind='section', containers=['hynix_ebincep2'])])

    def test_phison_gb_members_are_passed_at_payload_offsets(self):
        data = bytes(m003())
        entries = []
        def record(body, section):
            if section.descriptor.get('member') == 'GB':
                entries.append(section)
                self.assertEqual(body, b'X'*1024)
        self.run_reader(data, SectionFormat('gb', ('phison_code_blocks',), record))
        self.assertTrue(entries)
        self.assertEqual(entries[0].metadata['controller'], 'PS5027')
        self.assertEqual(entries[0].offset, data.index(b'X'*1024))
        self.assertIsNone(entries[0].tags)

    def test_sibling_read_is_bounded_and_exact(self):
        data = bytes(m003())
        sections = []
        def remember(body, section):
            sections.append(section)
            self.assertEqual(section.parent_size, len(data))
            self.assertEqual(section.read_parent(0, 4), data[:4])
            self.assertEqual(section.read_parent(section.offset, len(body)), body)
            self.assertEqual(section.read_parent(len(data)-2, 2), data[-2:])
        self.run_reader(data, SectionFormat('siblings', ('phison_code_blocks',), remember))
        read = sections[0].read_parent
        for start, count in ((-1, 1), (0, 0), (0, -1), (len(data), 1), (0, 1048577),
                             (len(data)-1, 2), (False, 1), (0, True), (0.0, 1), (0, None)):
            self.assertRaises(ValueError, read, start, count)
        # A registered reader can hold its context past parsing. A shortened
        # parent must fail even when the requested bounds were valid originally.
        result = self.run_reader(data, SectionFormat('siblings', ('phison_code_blocks',), remember))
        Path(result['artifacts'][0]['path']).write_bytes(data[:-1])
        with self.assertRaisesRegex(ValueError, 'short parent read'):
            sections[-1].read_parent(len(data)-1, 1)

    def test_duplicate_bytes_in_separate_slots_and_revalidated_transform(self):
        body = elf()
        data = b'SLOTS' + body[::-1]*2
        def container(raw):
            if raw[:5] == b'SLOTS':
                banks = tuple(Bank(5+i*len(body), len(body), f'part{i}.bin', transport_address=4096*i)
                              for i in range(2))
                return Layout('slots', banks, directory=True)
        def decode(raw, section):
            if section.descriptor['transport_address'] == 4096:
                op = Transform(len(body), digest(body), lambda encoded, size: encoded[::-1])
                return Layout('encoded_test', (Bank(0, len(raw), 'output.elf', autodetect=True, transform=op),))
        result = self.run_reader(data, Format('slots', container), SectionFormat('rev', ('slots',), decode))
        first, second, output = result['artifacts'][1:]
        self.assertEqual(first['sha256'], second['sha256'])
        self.assertIs(select_member(result['artifacts'], second['id']), second)
        with self.assertRaisesRegex(ValueError, 'ambiguous member'):
            select_member(result['artifacts'], second['sha256'])
        self.assertFalse(first['children'])
        self.assertEqual(output['parent'], second['id'])
        self.assertEqual(output['sha256'], digest(body))
        self.assertEqual(result['modules'][0]['id'], output['id'])
        with self.assertRaisesRegex(ValueError, 'missing source transform'):
            verify_artifact_bytes(result, digest(data), decoders=Registry())
        altered = body[:-1]+bytes([body[-1]^1])
        Path(output['path']).write_bytes(altered)
        output['sha256'] = digest(altered)
        with self.assertRaisesRegex(ValueError, 'declared result'):
            verify_artifact_bytes(result, digest(data), decoders=self.registry)

    def test_no_callbacks_on_unverified_rows_or_unrelated_inputs(self):
        match = Mock(return_value=None)
        fmt = SectionFormat('rev', ('slots',), match)
        def container(raw):
            if raw == b'ABCdata':
                return Layout('slots', (Bank(3, 4, 'test', checksum='sha256:'+digest(b'wrong')),), directory=True)
        self.run_reader(b'ABCdata', Format('slots', container), fmt)
        match.assert_not_called()
        for bad in [(), ('',), ('../invalid',), ('First',), 'slots']:
            with self.assertRaises(ValueError):
                Registry(formats=(SectionFormat('test', bad, match),))
