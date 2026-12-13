"""Synthetic tests for the early stop. Byte statistics cannot prove encryption."""
import html
import io
from contextlib import redirect_stderr
from pathlib import Path
import random
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

from atlas_re.dossier.artifacts import verify_artifact_bytes, verify_records
from atlas_re.cli.batch import batch
from atlas_re.workflow.checkpoint import resume_plan
from atlas_re.common import digest, read_json, write_json
from atlas_re.flow import finalize, prepare
from atlas_re.cli.inspection_summary import scan_summary, summary
from atlas_re.workflow.loader import inspect
from atlas_re.representation import LIMIT, MAX_WINDOWS, WINDOW, describe, uniform_payload
from atlas_re.scan import inspect_source, scan
from atlas_re.triage import Extractor
from atlas_re.validator import validate
from ghidra_smoke import arm_raw
from support import elf, validate_schema
from mapping.test_framed_banks import TARGETS, image as framed_image
from containers.test_phison_layout import members, parts
from mapping.test_riscv import image as riscv_image


def package(raw):
    bank = parts(b'P003', b'BANK', b'IC', [len(raw)//512])
    bank[512:] = raw
    config = parts(b'P003', b'PARAM', b'IC', [2])
    return members(b'P003', b'UPDATE', b'CZ', [(b'BANK', b'IC', bank), (b'PARAM', b'IC', config)])


def zip_bytes(*items):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as archive:
        for i, data in enumerate(items):
            archive.writestr(f'part{i}.bin', data)
    return out.getvalue()


class EncryptionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root/'update'
        self.out = self.root/'result'
        self.pointer = self.root/'current'
        self.random = random.Random(271).randbytes(128 << 10)
        self.enterContext(patch('atlas_re.flow.GhidraSession', side_effect=AssertionError('unexpected Ghidra')))

    def report(self, data, **options):
        self.source.write_bytes(data)
        return inspect_source(str(self.source), options)

    def test_raw_stops_before_external_tools_and_publishes_recheckable_measurements(self):
        self.source.write_bytes(self.random)
        with (patch('atlas_re.triage.raw_candidates', side_effect=AssertionError('unexpected ISA probe')),
              patch('atlas_re.triage.command', side_effect=AssertionError('unexpected external probe'))):
            doc = inspect_source(str(self.source), {})
            report = scan(str(self.source), self.out, {})
        risk = report['encryption']
        self.assertEqual((risk['action'], risk['assessment']), ('stop', 'possible_encryption'))
        self.assertEqual(risk['artifacts'], ['m000'])
        self.assertEqual(risk['affected_bytes'], len(self.random))
        self.assertEqual(risk, doc['encryption'])
        self.assertEqual(report['mode'], 'blocked')
        index = read_json(report['index'])
        validate_schema('simulator', index)
        self.assertEqual(index['coverage']['encryption'], risk)
        self.assertTrue(report['detached']['ok'])
        for text in (summary(doc), scan_summary(report, index), (self.out/'README.md').read_text(),
                     (self.out/'unknowns.md').read_text()):
            for phrase in ('Возможно шифрование', '32 из 32', 'бит/байт', 'Сжатие', 'остановлен'):
                self.assertIn(phrase, text)
            self.assertNotIn('./run.py extract', text)
            self.assertNotIn('заголовок и строки', text)
            self.assertNotIn('parent=None', text)
            self.assertNotIn('ROM/TCM', text)
            self.assertEqual(text.count('Сжатие'), 1)
        index['coverage']['encryption']['action'] = 'skip_affected'
        write_json(Path(report['index']), index)
        with self.assertRaises(ValueError):
            validate(self.out)

    def test_file_names_are_data_even_when_they_look_like_addresses_or_evidence(self):
        source = self.root/'update 0x1000 [note](example).zip'
        name = 'evidence/m000_fn_0x4000.asm'
        with zipfile.ZipFile(source, 'w') as archive:
            archive.writestr(name, self.random)
        report = scan(source, self.out, {})
        self.assertTrue(report['detached']['ok'])
        self.assertEqual(report['encryption']['action'], 'stop')
        markdown = (self.out/'README.md').read_text()
        self.assertNotIn('[note](example)', markdown)
        self.assertIn(name, html.unescape(markdown))
        self.assertIn(source.name, html.unescape(markdown))
        root, leaf = read_json(report['index'])['coverage']['artifacts']
        self.assertEqual((root['name'], leaf['name']), (source.name, name))

    def test_known_transport_skips_retries_even_after_resume_and_keeps_metadata(self):
        blob = package(self.random)
        self.source.write_bytes(blob)
        def run():
            return prepare(str(self.source), self.out, self.pointer, {})
        result = run()
        self.assertEqual(result['status'], 'BLOCKED_PACKAGE_FORMAT_UNRESOLVED')
        for session in (result, run(), resume_plan(self.pointer)):
            self.assertEqual(session['work'], result['work'])
            self.assertEqual((session['next_action'], session['remaining_attempts']), ('report_blocker', 0))
            self.assertEqual(session['explanation'], result['explanation'])
            self.assertLess(list(session).index('explanation'), list(session).index('coverage'))
            for phrase in ('Возможно шифрование', '32 из 32', 'бит/байт', 'Сжатие', 'остановлен'):
                self.assertIn(phrase, session['explanation'])
            risk = session['coverage']['encryption']
            self.assertEqual(risk['action'], 'stop')
            self.assertEqual(risk['affected_bytes'], len(self.random))
            self.assertGreater(risk['unresolved_bytes'], risk['affected_bytes'])
        mid, = risk['artifacts']
        observation = inspect(self.pointer, 'image_entropy', dict(module=mid))
        self.assertEqual(observation['encryption'], risk)
        self.assertGreater(observation['entropy'], 7.99)
        self.assertEqual(observation['profile']['high_entropy_windows'], 32)
        self.assertEqual(len(observation['windows']), 8)
        for name in ('probe_map', 'expand_artifact', 'languages'):
            with self.assertRaisesRegex(ValueError, 'possible_encryption'):
                inspect(self.pointer, name, dict(module='m000'))
        self.assertFalse((Path(result['work']).parent/'loader-attempts.json').exists())
        self.assertEqual(finalize(self.pointer, self.out, blocked=True)['next_action'], 'validate')
        finished = resume_plan(self.pointer)
        self.assertEqual((finished['phase'], finished['next_action'], finished['remaining_attempts']),
                         ('DONE', 'validate', 0))
        self.assertEqual(finished['source_sha256'], digest(blob))
        self.assertEqual(finished['explanation'], result['explanation'])
        index = read_json(self.out/'simulator.json')
        self.assertEqual(index['coverage']['encryption'], risk)
        self.assertEqual(len(index['coverage']['targets']), 2)
        self.assertTrue(validate(self.out)['ok'])

    def test_interrupted_publication_keeps_stop_and_checks_output_on_both_sides_of_rename(self):
        self.source.write_bytes(self.random)
        for renamed in (False, True):
            folder = self.root/str(renamed)
            output, pointer = folder/'result', folder/'current'
            result = prepare(str(self.source), output, pointer, {})
            with patch('atlas_re.flow.finish_publication', side_effect=InterruptedError):
                self.assertRaises(InterruptedError, finalize, pointer, output, blocked=True)
            pending = resume_plan(pointer)
            self.assertEqual((pending['phase'], pending['next_action'], pending['remaining_attempts']),
                             ('PUBLISHING', 'finalize', 0))
            self.assertEqual(pending['explanation'], result['explanation'])
            staging = Path(read_json(Path(pending['work'])/'meta.json')['staging'])
            if renamed:
                staging.rename(output)
            readme = (output if renamed else staging)/'README.md'
            original = readme.read_bytes()
            readme.write_text('broken')
            self.assertRaises(ValueError, finalize, pointer, output, blocked=True)
            readme.write_bytes(original)
            self.assertEqual(finalize(pointer, output, blocked=True)['next_action'], 'validate')
            self.assertTrue(validate(output)['ok'])

    def test_map_guesses_do_not_bypass_the_stop_or_focus_on_an_incidental_header(self):
        manual = dict(isa='arm', base=4096, endian='little')
        with patch('atlas_re.triage.override_candidate', side_effect=AssertionError('unexpected ISA override')):
            for payload in (self.random, package(self.random), zip_bytes(self.random, bytes(512))):
                for key, settings in [('override', manual), ('hint', manual), ('module_overrides', {'m000': manual}),
                                      ('hypotheses', {'m000': {}})]:
                    with self.subTest(key=key, size=len(payload)):
                        doc = self.report(payload, **{key: settings})
                        self.assertEqual(doc['encryption']['action'], 'stop')
                        self.assertFalse(doc['candidates'])
                        self.assertIn('hints ignored', doc['warnings'][-1])
        blocked = prepare(str(self.source), self.out, self.pointer, dict(override=manual))
        self.assertEqual((blocked['next_action'], blocked['remaining_attempts']), ('report_blocker', 0))
        mid, = blocked['coverage']['encryption']['artifacts']
        row = next(r for r in blocked['details']['artifacts'] if r['id'] == mid)
        self.assertEqual(row['size'], len(self.random))

    def test_mixed_image_keeps_a_manual_map_for_the_clear_part(self):
        data = zip_bytes(self.random, b'light'*15000)
        doc = self.report(data, module_overrides={'m002': dict(isa='arm', base=0, endian='little')})
        self.assertEqual(doc['candidates'], ['m002'])
        self.assertEqual(doc['encryption']['action'], 'skip_affected')
        self.assertEqual(doc['encryption']['artifacts'], ['m001'])

    def test_suspicion_does_not_hide_extractable_code_or_plaintext(self):
        for clear in (elf(), zlib.compress(elf()), elf()+self.random*4):
            doc = self.report(zip_bytes(self.random, clear))
            self.assertEqual(doc['encryption']['action'], 'skip_affected')
            self.assertEqual(len(doc['candidates']), 1)
            self.assertFalse(set(doc['candidates']) & set(doc['encryption']['artifacts']))
            self.assertIn('Пропустите', summary(doc))
        partial = self.report(zip_bytes(self.random, b'plain'*20000))
        self.assertEqual(partial['encryption']['action'], 'skip_affected')
        self.assertEqual(partial['encryption']['unresolved_bytes'], len(self.random)+100000)
        native = self.report(zlib.compress(elf()+self.random*3))
        self.assertEqual(len(native['candidates']), 1)
        self.assertNotIn('encryption', native)

    def test_resuming_an_open_image_keeps_the_partial_stop(self):
        self.source.write_bytes(zip_bytes(self.random, elf()))
        with patch('atlas_re.flow.GhidraSession') as worker:
            worker.return_value.session = dict(modules=['m002'])
            result = prepare(str(self.source), self.out, self.pointer, {})
        self.assertEqual(result['status'], 'READY')
        write_json(Path(result['work'])/'search-audit.json', dict(active_pass=None))
        plan = resume_plan(self.pointer)
        self.assertEqual(plan['next_action'], 'continue_analysis')
        self.assertEqual(plan['modules'], ['m002'])
        self.assertEqual(plan['coverage']['encryption'], result['coverage']['encryption'])
        self.assertEqual(plan['coverage']['encryption']['artifacts'], ['m001'])
        self.assertIn('Пропустите', plan['explanation'])

    def test_many_small_sections_are_counted_once(self):
        chunks = [self.random[i:i+16384] for i in range(0, 65536, 16384)]
        self.assertNotIn('encryption', self.report(chunks[0]))
        with (patch('atlas_re.triage.command', side_effect=AssertionError('unexpected external probe')),
              patch('atlas_re.triage.raw_candidates', side_effect=AssertionError('unexpected broad probe'))):
            doc = self.report(zip_bytes(*chunks, chunks[0]))
        self.assertEqual(doc['encryption']['action'], 'stop')
        self.assertEqual(doc['encryption']['affected_bytes'], 65536)
        self.assertEqual(len(doc['encryption']['artifacts']), 4)

    def test_map_hints_cannot_turn_small_suspect_sections_into_programs(self):
        pieces = [self.random[i:i+16384] for i in range(0, 65536, 16384)]
        manual = dict(isa='arm', base=4096, endian='little')
        for clear in (elf(), bytes(48 << 10)):
            data = zip_bytes(*pieces, clear)
            doc = self.report(data, override=manual)
            self.assertEqual(doc['candidates'], ['m005'])
            self.assertEqual(doc['encryption']['action'], 'skip_affected')
            self.assertEqual(doc['encryption']['artifacts'], ['m001', 'm002', 'm003', 'm004'])
            with self.assertRaisesRegex(ValueError, 'readable raw leaf'):
                self.report(data, module_overrides={'m001': manual})
        # Without a hint, the remaining clear bank can still be inspected.
        result = prepare(str(self.source), self.out, self.pointer, {})
        self.assertEqual(result['next_action'], 'inspect')
        self.assertGreater(result['remaining_attempts'], 0)
        with self.assertRaisesRegex(ValueError, 'possible_encryption'):
            inspect(self.pointer, 'expand_artifact', dict(module='m001'))
        self.assertFalse((Path(result['work']).parent/'loader-attempts.json').exists())

    def test_padding_is_measured_separately_and_checked_at_publication(self):
        body = b'UPDATE'.ljust(4096, b'\0') + self.random + b'\xff'*4096
        doc = self.report(body)
        p = doc['artifacts'][0]['profile']
        self.assertEqual((p['sample_offset'], p['sample_bytes']), (4096, len(self.random)))
        self.assertEqual(doc['encryption']['action'], 'stop')
        self.assertIn('0x1000', summary(doc))
        report = scan(str(self.source), self.out, {})
        self.assertTrue(report['detached']['ok'])
        index = read_json(report['index'])
        validate_schema('simulator', index)
        row, = index['coverage']['artifacts']
        row['profile']['sample_offset'] += 8192
        with self.assertRaisesRegex(ValueError, 'entropy sample'):
            verify_records([row], {}, digest(body))
        self.assertNotIn('encryption', self.report(bytes(32768)+self.random))

    def test_short_padding_is_removed_only_at_the_edges(self):
        for pad in (bytes(64), b'\xff' * 512, bytes(2048), bytes(4096+64)):
            for data in (pad+self.random, self.random+pad, pad+self.random+pad):
                with self.subTest(padding=len(pad), size=len(data)):
                    doc = self.report(data)
                    self.assertEqual(doc['encryption']['action'], 'stop')
                    row, = doc['artifacts']
                    self.assertLess(row['profile']['sample_bytes'], len(data))
                    verify_records([row], {}, digest(data))
        interior = self.random[:65536] + bytes(64) + self.random[65536:]
        doc = self.report(interior)
        self.assertNotIn('encryption', doc)
        self.assertGreater(doc['artifacts'][0]['profile']['repeated_blocks_16b'], 0)

    def test_large_ciphertext_uses_a_bounded_sample_across_the_whole_image(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        # A known positive control, independent of any actual firmware or key.
        data = AESGCM(bytes(16)).encrypt(bytes(12), bytes(5 << 20), None)
        clear = b'LAB'.ljust(256 << 10, b'\0')
        self.source.write_bytes(clear + data)
        report = scan(self.source, self.out, {})
        self.assertEqual(report['encryption']['action'], 'stop')
        index = read_json(report['index'])
        validate_schema('simulator', index)
        self.assertIn('по всему фрагменту', scan_summary(report, index))
        row, = index['coverage']['artifacts']
        profile = row['profile']
        self.assertEqual(profile['source_windows'], (len(data)+len(clear)) // WINDOW)
        self.assertLessEqual(len(clear), profile['sample_offset'])
        self.assertLess(profile['sample_offset'], len(clear)+2*WINDOW)
        self.assertLessEqual(profile['sample_bytes'], LIMIT)
        self.assertLess(profile['windows'], MAX_WINDOWS)
        self.assertGreater(profile['sample_entropy'], 7.99)
        profile['source_windows'] -= 1
        with self.assertRaisesRegex(ValueError, 'source window count'):
            verify_records([row], {}, digest(clear + data))
        profile['source_windows'] += 1
        profile['sample_offset'] += 8*WINDOW
        with self.assertRaisesRegex(ValueError, 'entropy sample'):
            verify_records([row], {}, digest(clear + data))

    def test_sampling_catches_repetition_beyond_the_first_four_megabytes(self):
        head = random.Random(137).randbytes(5 << 20)
        for data in (head + head, head + bytes(range(256))*16000):
            profile = describe(data)
            self.assertEqual((profile['sample_bytes'], profile['windows']), (LIMIT, MAX_WINDOWS))
            self.assertGreater(profile['repeated_blocks_16b'], LIMIT // 160)
            self.assertFalse(uniform_payload(dict(entropy=8, profile=profile)))

    def test_high_entropy_prefix_cannot_hide_a_late_zlib_program(self):
        prefix = random.Random(137).randbytes(16 << 20)
        doc = self.report(prefix + zlib.compress(elf()))
        self.assertNotIn('encryption', doc)
        self.assertTrue(doc['candidates'])
        self.assertEqual(doc['artifacts'][-1]['method'], 'zlib')
        self.assertEqual(doc['artifacts'][-1]['location']['parent_stream_offset'], len(prefix))

    def test_reset_vectors_and_compressed_enc_members_take_precedence(self):
        for endian in ('<', '>'):
            with self.subTest(endian=endian):
                header = struct.pack(endian+'16I', 0x20000000, *[0x8000001+4*i for i in range(1,16)])
                doc = self.report(header+self.random)
                self.assertEqual(doc['candidates'], ['m000'])
                self.assertNotIn('encryption', doc)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as archive:
            archive.writestr('firmware.enc', zlib.compress(elf()+self.random))
        doc = self.report(buf.getvalue())
        self.assertEqual(doc['candidates'], ['m002'])
        self.assertNotIn('encryption', doc)

    def test_dense_payload_preserves_a_small_program_without_mapping_the_whole_tail(self):
        examples = [(b'Q'*256 + arm_raw(), 'ARM:LE:32:v7'),
                    (riscv_image(32, 0xc004000), 'RISCV:LE:32:default'),
                    (riscv_image(64, 0x120003000), 'RISCV:LE:64:default')]
        examples += [(framed_image(lang, base), lang) for lang, base in TARGETS]
        for order, tag in [('<', 'LE'), ('>', 'BE')]:
            branches = struct.pack(order+'8I', *(0xea000000 | (14+3*i) for i in range(8)))
            examples.append((branches.ljust(256, b'\0'), f'ARM:{tag}:32:v7'))
        with patch('atlas_re.triage.raw_candidates', side_effect=AssertionError('unexpected broad probe')):
            for program, language in examples:
                with self.subTest(language=language):
                    doc = self.report(bytes(program) + self.random)
                    self.assertNotIn('encryption', doc)
                    self.assertEqual(doc['candidates'], ['m000'])
                    row, = doc['artifacts']
                    candidate, = row['candidates']
                    self.assertEqual(candidate['language'], language)
                    self.assertEqual(candidate['regions'][0]['file_size'], 64 << 10)
                    self.assertIn('64 KiB', candidate['reason'])

    def test_an_isolated_opcode_cannot_cancel_the_stop(self):
        for fragment in ('2020800f', '000000ea', '130101ff23261100', 'fd7bbfa9fd7bc1a8c0035fd6'):
            doc = self.report(bytes.fromhex(fragment) + self.random)
            self.assertEqual(doc['encryption']['action'], 'stop')
            self.assertEqual(doc['candidates'], [])

    def test_script_wrapping_the_archive_cannot_hide_opaque_members(self):
        doc = self.report(b'#!/bin/sh\nexit 1\n' + zip_bytes(self.random))
        self.assertEqual(doc['artifacts'][0]['role'], 'linux_rootfs')
        self.assertEqual(doc['encryption']['action'], 'stop')
        self.assertEqual(doc['encryption']['artifacts'], ['m001'])

    def test_high_histogram_alone_is_insufficient(self):
        for data in (bytes(range(256))*512, self.random[:4096]*32, b'\0'*131072):
            doc = self.report(data)
            self.assertNotIn('encryption', doc)
            self.assertNotIn('Возможно шифрование', summary(doc))
        # Bytes from one half of the alphabet per page, balanced over the file.
        data = bytes((n % 128) + 128*(i//4096 % 2) for i, n in enumerate(self.random))
        doc = self.report(data)
        self.assertGreater(doc['artifacts'][0]['entropy'], 7.95)
        self.assertEqual(doc['artifacts'][0]['profile']['high_entropy_windows'], 0)
        self.assertNotIn('encryption', doc)

    def test_periodic_tables_leave_manual_mapping_available(self):
        for data in (bytes(range(256))*512, self.random[:4096]*32):
            doc = self.report(data)
            self.assertEqual(doc['artifacts'][0]['status'], 'unidentified')
            self.assertNotIn('encryption', doc)
            mapped = self.report(data, override=dict(isa='arm', base=4096, endian='little'))
            self.assertEqual(mapped['candidates'], ['m000'])
            self.assertNotIn('encryption', mapped)

    def test_sector_aligned_repeats_are_reported_but_repeated_pages_are_not_random(self):
        raw = bytearray(self.random)
        raw[512:512+96] = raw[:96]
        doc = self.report(raw)
        self.assertEqual(doc['encryption']['action'], 'stop')
        self.assertIn('Повторов 16-байтных блоков 6', summary(doc))
        raw[2048+16:2048+32] = raw[:16]
        self.assertFalse(uniform_payload(dict(entropy=8, profile=describe(raw))))

    def test_corrupt_checksums_and_archive_lock_are_distinct(self):
        raw = package(self.random)
        raw[0x2c] ^= 1
        doc = self.report(raw)
        self.assertNotIn('encryption', doc)
        self.assertTrue(doc['artifacts'][0]['extraction_issues'])
        data = bytearray(zip_bytes(self.random))
        data[6] |= 1
        data[data.index(b'PK\x01\x02')+8] |= 1
        doc = self.report(data)
        self.assertNotIn('encryption', doc)
        self.assertIn('защищённое вложение', summary(doc))
        self.assertNotIn('extract SOURCE', summary(doc))
        session = prepare(str(self.source), self.out, self.pointer, {})
        self.assertEqual(session['status'], 'BLOCKED_KEY_REQUIRED')
        self.assertIn('защищённое вложение', session['explanation'])
        self.assertEqual((session['next_action'], session['remaining_attempts']), ('report_blocker', 0))
        for name in ('probe_map', 'expand_artifact', 'languages'):
            with self.assertRaisesRegex(ValueError, 'BLOCKED_KEY_REQUIRED'):
                inspect(self.pointer, name, dict(module='m000'))
        report = scan(str(self.source), self.out, {})
        for text in (scan_summary(report, read_json(report['index'])), (self.out/'README.md').read_text()):
            self.assertIn('защищённое вложение', text)
            self.assertNotIn('extract SOURCE', text)
            self.assertNotIn('Возможно шифрование', text)

    def test_measurements_are_checked_against_source_and_detached_bounds(self):
        self.source.write_bytes(self.random)
        triage = Extractor(self.root/'work', {}).run(self.source)
        raw, = triage['artifacts']
        raw['profile']['high_entropy_windows'] -= 1
        with self.assertRaisesRegex(ValueError, 'statistics differ'):
            verify_artifact_bytes(triage, digest(self.random))
        raw['profile']['high_entropy_windows'] += 1
        raw['entropy'] -= .01
        with self.assertRaisesRegex(ValueError, 'entropy differs'):
            verify_artifact_bytes(triage, digest(self.random))
        rows = self.report(self.random)['artifacts']
        value = rows[0].pop('entropy')
        with self.assertRaisesRegex(ValueError, 'missing entropy'):
            verify_records(rows, {}, digest(self.random))
        rows[0]['entropy'] = value
        rows[0]['profile']['high_entropy_windows'] = 99999
        with self.assertRaisesRegex(ValueError, 'entropy windows'):
            verify_records(rows, {}, digest(self.random))

    def test_batch_keeps_stops_separate_from_failures(self):
        folder = self.root/'sources'
        folder.mkdir()
        (folder/'input').write_bytes(self.random)
        (folder/'copy').write_bytes(self.random)
        with redirect_stderr(io.StringIO()):
            for mode in (True, False):
                result = batch(folder, self.root/str(mode), inspect_only=mode)
                self.assertEqual(result['totals']['stopped_for_possible_encryption'], 1)
                self.assertEqual(result['totals']['errors'], 0)
                row, = read_json(result['index'])['cases'].values()
                self.assertEqual(row['encryption']['action'], 'stop')
                baseline = self.root/str(mode)/'baseline.json'
                pin, = read_json(baseline)['cases'].values()
                self.assertEqual(pin['expected_stop'], 'possible_encryption')
                self.assertNotIn('encryption', pin)
                result = batch(folder, self.root/('after-'+str(mode)), inspect_only=mode, baseline=baseline)
                self.assertEqual(result['comparison']['lost_stops'], [])
