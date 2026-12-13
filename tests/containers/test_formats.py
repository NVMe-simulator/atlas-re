"""An unpinned structural reader can use ordinary recursive extraction and Ghidra gates."""
from dataclasses import replace
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from atlas_re.dossier.artifacts import artifact_coverage, artifact_records, verify_artifact_bytes, verify_records
from atlas_re.common import digest
from atlas_re.decoders import Bank, Decoder, Format, Layout, Member, Registry, Transform
from atlas_re.decoders import program_map, region
from atlas_re.scan import inspect_source
from atlas_re.triage import Extractor
from support import elf


class ProgramMapTests(unittest.TestCase):
    def test_explicit_code_data_and_thumb_modes(self):
        layout = [region(0, 0x80, 0x1000), region(0x80, 0x40, 0x4000, 'rw')]
        c = program_map(0xc0, 'ARM:LE:32:v7', layout, [0x1000, 0x1006], thumb_entries=[0x1006],
                        reason='entry references', pointer_targets=[0x1006, 0x1000, 0x1000])
        self.assertEqual(c['pointer_targets'], [0x1000, 0x1006])
        self.assertEqual(c['seed_modes'], {'4096':False, '4102':True})
        self.assertEqual(c['anchors'], 2)
        self.assertFalse(c.get('override'))
        self.assertFalse(c.get('load_status'))
        c = program_map(256, 'MIPS:BE:32:default', [region(0, 256, 4096)], [4096], reason='entry')
        self.assertEqual((c['isa'], c['endian'], c['base']), ('MIPS', 'big', 4096))

    def test_unknown_modes_and_inconsistent_ranges_fail_at_the_reader(self):
        params = dict(size=128, language='ARM:LE:32:v7', regions=[region(0, 128, 0x1000)],
                      entry_points=[0x1000], reason='table')
        for override in (dict(size=127), dict(language='ARM'), dict(reason=' '), dict(regions=[{}]),
                         dict(entry_points=[0x1001]), dict(entry_points=[0x1002]),
                         dict(entry_points=[0x1080]), dict(entry_points=[0x1000]*2),
                         dict(thumb_entries=[0x1002]), dict(pointer_targets=[0x1080]),
                         dict(regions=[region(0, 128, 0x1000, 'rw')]),
                         dict(language='MIPS:BE:32:default', thumb_entries=[0x1000])):
            with self.subTest(override=override), self.assertRaises(ValueError):
                program_map(**(params | override))


def example(data):
    if not data.startswith(b'TEST'):
        return None
    if len(data) < 8:
        raise ValueError('truncated table')
    n = int.from_bytes(data[4:8], 'little')
    return Layout('test_package', (Bank(8, n, 'firmware.bin', autodetect=True, table_offset=4),), directory=True)


def package(body):
    return b'TEST' + len(body).to_bytes(4, 'little') + body


TEST = Format('sample', example)


class StructuralFormats(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.image = self.root/'opaque.data'

    def extract(self, blob, *formats, **limits):
        self.image.write_bytes(blob)
        return Extractor(self.root/'work', limits,
                         decoders=Registry(formats=formats or (TEST,))).run(self.image)

    def test_multiple_variants_no_filename_filter_nested_extent_and_provenance(self):
        for body in (elf(), elf()+b'variant'):
            result = self.extract(package(package(body)))
            selected = [m['id'] for m in result['modules']]
            self.assertEqual(selected, ['m002'])
            records = artifact_records(result, artifact_coverage(result, selected), selected)
            self.assertEqual([r['method'] for r in records], ['input', 'format_member', 'format_member'])
            self.assertEqual(records[0]['directory'][0]['table_offset'], 4)
            self.assertEqual(records[1]['location']['parent_file_offset'], 8)
            self.assertEqual(records[2]['sha256'], digest(body))
            verify_records(records, {'m002': records[2]}, digest(package(package(body))))

    def test_bad_layout_does_not_fall_through_to_carved_elf(self):
        for bad in (b'TEST', package(elf())[:-1], b'TEST'+bytes(4)+elf()):
            result = self.extract(bad)
            self.assertFalse(result['modules'])
            self.assertEqual(len(result['artifacts']), 1)
            self.assertEqual(result['artifacts'][0]['extraction_issues'][0]['reason'], 'invalid_directory')

    def test_check_directory_before_loading_or_transforming_any_entry(self):
        from atlas_re.representation import targets
        body = elf()
        blob = b'TEST' + body + b'encoded'
        decode = Mock(return_value=body + b'!')
        first = Bank(4, len(body), 'early.elf', autodetect=True, checksum='sha256:' + digest(body))
        second = Bank(4 + len(body), 7, 'late.bin', autodetect=True, checksum='sha256:' + digest(b'encoded'),
                      transform=Transform(len(body)+1, digest(body+b'!'), decode))
        fmt = Format('sample', lambda d: Layout('test_package', (first, second), directory=True)
                     if d.startswith(b'TEST') else None)
        bad = blob[:-1] + b'?'
        result = self.extract(bad, fmt)
        decode.assert_not_called()
        self.assertFalse(result['modules'])
        rows = artifact_records(result, artifact_coverage(result, ()), ())
        self.assertEqual([r['method'] for r in rows], ['input', 'unverified_extent', 'unverified_extent'])
        self.assertEqual([t['needs'] for t in targets(rows)], ['integrity'] * 3)
        verify_records(rows, {}, digest(bad))
        verify_artifact_bytes(result, digest(bad))
        row = rows[0]['directory'][1]
        self.assertEqual(row['stored_hash'], 'sha256:' + digest(b'encode?'))
        self.assertEqual(row['reference_hash'], second.checksum)
        issue = rows[0].pop('extraction_issues')
        self.assertRaises(ValueError, verify_records, rows, {}, digest(bad))
        rows[0]['extraction_issues'] = issue
        rows[1]['method'] = 'format_member'
        self.assertRaises(ValueError, verify_records, rows, {}, digest(bad))
        rows[1]['method'] = 'unverified_extent'
        row['stored_hash'] = 'sha256:' + digest(b'invented')
        self.assertRaises(ValueError, verify_records, rows, {}, digest(bad))
        result['artifacts'][0]['directory'][1]['stored_hash'] = row['stored_hash']
        self.assertRaises(ValueError, verify_artifact_bytes, result, digest(bad))
        valid = self.extract(blob, fmt)
        decode.assert_called_once_with(b'encoded', len(body)+1)
        self.assertEqual([r['method'] for r in valid['modules']], ['format_member', 'format_decode'])
        verify_artifact_bytes(valid, digest(blob), decoders=Registry(formats=(fmt,)))
        verify_records(artifact_records(valid, artifact_coverage(valid, ()), ()), {}, digest(blob))
        with self.assertRaises(ValueError):
            Layout('test', (first,)).check(len(blob))
        for invalid in ('sha1:123', 'sha384:'+digest(body), digest(body), 3):
            with self.assertRaises(ValueError):
                Layout('test', (replace(first, checksum=invalid),), directory=True).check(len(blob))

    def test_new_reader_can_promote_a_previously_unplaced_bank(self):
        def outer(data):
            if data.startswith(b'OUTER'):
                return Layout('outer', (Bank(5, len(data)-5, 'part.bin'),), directory=True)
        fmt = Format('outer', outer)
        payload = b'OUTER'+package(elf())
        before = self.extract(payload, fmt)
        self.assertEqual(before['status'], 'package_format_unresolved')
        self.assertFalse(before['modules'])
        after = self.extract(payload, fmt, TEST)
        self.assertEqual([m['id'] for m in after['modules']], ['m002'])
        self.assertEqual([r['method'] for r in after['artifacts']], ['input', 'untested_span', 'format_member'])
        rows = artifact_records(after, artifact_coverage(after, ['m002']), ['m002'])
        verify_records(rows, {'m002': rows[2]}, digest(payload))
        bad = self.extract(payload[:-1], fmt, TEST)
        self.assertFalse(bad['modules'])
        self.assertEqual(bad['artifacts'][1]['extraction_issues'][0]['reason'], 'invalid_directory')

    def test_raw_whole_file_map_has_no_self_alias_or_implicit_trust(self):
        from atlas_re.triage import override_candidate
        def reader(data):
            candidate = override_candidate('arm', 0x2000, len(data), 'little')
            return Layout('test_raw', (Bank(0, len(data), 'raw.bin', candidate),), code_scope='boot_loader')
        fmt = Format('whole', reader)
        result = self.extract(bytes(range(128)), fmt)
        module, = result['modules']
        self.assertEqual(len(result['artifacts']), 1)
        self.assertEqual(module['method'], 'input')
        self.assertNotIn('member_aliases', module)
        self.assertEqual(module['analysis']['load_status'], 'unconfirmed')
        self.assertEqual(module['transport_metadata'], {'raw_format':'test_raw', 'code_scope':'boot_loader'})
        import random
        opaque = self.extract(random.Random(27).randbytes(131072), fmt)
        self.assertFalse(opaque['modules'])
        self.assertEqual(opaque['opaque'], ['m000'])
        with self.assertRaises(ValueError):
            Layout('self_ref', (Bank(0, 5, 'self.bin'),)).check(5)

    def test_ambiguity_duplicates_budget_and_layout_errors(self):
        with self.assertRaises(ValueError):
            Registry(formats=[TEST, TEST])
        with self.assertRaises(ValueError):
            Registry([Decoder('sample', {digest(b'a'): Member('b.bin', 1, digest(b'b'))}, bytes)], formats=[TEST])
        result = self.extract(package(elf()), TEST, replace(TEST, id='also_matches'))
        self.assertIn('ambiguous', result['warnings'][0])
        self.assertFalse(result['modules'])
        limited = self.extract(package(elf()), max_files=1)
        self.assertFalse(limited['modules'])
        self.assertTrue(limited['artifacts'][0]['extraction_issues'])
        bank = Bank(1, 4, 'data.bin', autodetect=True)
        for kwargs in (dict(offset=0, size=6), dict(name='../bad.bin'), dict(candidate={'isa':'ARM'}),
                       dict(table_offset=False), dict(size=0), dict(offset=-1), dict(transport_address=2**64)):
            with self.subTest(**kwargs), self.assertRaises(ValueError):
                Layout('example', (replace(bank, **kwargs),)).check(6)

    def test_supplied_payload_binds_to_exact_nested_member(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('metadata.txt', b'notice')
            archive.writestr('update.enc', b'opaque payload')
        self.image.write_bytes(stream.getvalue())
        payload = self.root/'decoded.elf'
        payload.write_bytes(elf())
        original = inspect_source(str(self.image), {})
        member = next(r for r in original['artifacts'] if r['name']=='update.enc')
        for target in (member['id'], member['sha256']):
            result = inspect_source(str(self.image), dict(decode_member=target, decoded=str(payload)))
            child = result['artifacts'][-1]
            self.assertEqual((child['method'], child['parent']), ('provided_decoded', member['id']))
            self.assertEqual(child['location'], {'kind':'decoded_payload'})
            self.assertEqual(result['candidates'], [child['id']])
            self.assertEqual(result['ghidra'], 'not_run')
        with self.assertRaisesRegex(ValueError, 'not found'):
            inspect_source(str(self.image), dict(decode_member='0'*64, decoded=str(payload)))

    def test_family_decode_checks_budgets_and_output_before_recursing(self):
        body = elf()
        blob = package(b'encoded')
        decode = Mock(return_value=body)
        op = Transform(len(body),digest(body),decode)
        def transformed(data):
            layout = example(data)
            if layout:
                return replace(layout,banks=(replace(layout.banks[0],transform=op),))
        fmt = Format('family', transformed)
        limited = self.extract(blob, fmt, max_total_bytes=len(blob)+len(body)-1)
        self.assertFalse(limited['modules'])
        decode.assert_not_called()
        result = self.extract(blob, fmt)
        decode.assert_called_once_with(b'encoded',len(body))
        self.assertEqual(result['modules'][0]['method'],'format_decode')
        rows = artifact_records(result, artifact_coverage(result, ()), ())
        self.assertEqual(rows[1]['encoded_extent'], dict(size=7,sha256=digest(b'encoded')))
        verify_records(rows, {}, digest(blob))
        rows[1]['encoded_extent']['size'] += 1
        self.assertRaises(ValueError, verify_records, rows, {}, digest(blob))
        for bad in (body[:-1], body[:-1]+b'!', b'', None):
            decode.return_value = bad
            result = self.extract(blob, fmt)
            self.assertFalse(result['modules'])
            self.assertEqual(len(result['artifacts']),1)
            self.assertEqual(result['artifacts'][0]['extraction_issues'][0]['reason'],'extraction_failed')

    def test_plain_blocked_retry_sees_new_reader_without_a_second_download(self):
        from atlas_re.flow import prepare
        from atlas_re.workflow.backend import GhidraSession
        blob = package(b'encoded')
        self.image.write_bytes(blob)
        state = self.root/'current'
        out = self.root/'output'
        opts = {}
        start = prepare(str(self.image),out,state,opts)
        self.assertTrue(start['status'].startswith('BLOCKED'))
        self.image.unlink()
        def transform(data):
            op = Transform(len(elf()), digest(elf()), lambda _payload, _size: elf())
            return Layout('new_format',(Bank(8,7,'stored',autodetect=True,transform=op),)) if data==blob else None
        registry = Registry(formats=(Format('new_format',transform),))
        def mock_worker(worker):
            worker.session = dict(modules=['m001'])
        with patch('atlas_re.triage.builtin_decoders',return_value=registry), \
                patch.object(GhidraSession,'start',autospec=True,side_effect=mock_worker), patch('atlas_re.flow.rpc'):
            ready = prepare(str(self.image),out,state,opts)
            self.assertEqual(ready['status'],'READY')
            self.assertEqual(ready['modules'],['m001'])
            resumed = prepare(str(self.image),out,state,dict(opts,expected_sha256=digest(blob)))
            self.assertEqual(ready['work'],resumed['work'])
            with self.assertRaisesRegex(ValueError, 'input SHA-256'):
                prepare(str(self.image),out,state,dict(opts,expected_sha256='0'*64))

    def test_local_adapter_called_once_on_target_and_no_diagnostic_leak(self):
        with zipfile.ZipFile(self.image, 'w') as archive:
            archive.writestr('first.enc', b'first')
            archive.writestr('second.enc', b'second')
        script = self.root/'local-script'
        log = self.root/'calls'
        script.write_text("#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\n"
                          f"with Path({str(log)!r}).open('ab') as out: out.write(Path(sys.argv[1]).read_bytes())\n"
                          f"Path(sys.argv[2]).write_bytes({elf()!r})\n")
        script.chmod(0o700)
        config = dict(decode_member=digest(b'second'), decoder=[str(script)])
        result = inspect_source(str(self.image), config)
        self.assertEqual(log.read_bytes(), b'second')
        self.assertEqual(result['artifacts'][-1]['method'], 'vendor_decoder')
        script.write_text('#!/bin/sh\necho private-text >&2\nexit 1\n')
        with self.assertRaisesRegex(ValueError, r'^decoder failed on m[0-9]+$'):
            inspect_source(str(self.image), config)
