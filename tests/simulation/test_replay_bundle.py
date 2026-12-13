import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from atlas_re.dossier.artifacts import artifact_coverage, artifact_records
from atlas_re.common import digest, read_json, write_json
from atlas_re.dossier.handoff import simulator_index
from atlas_re.dossier.portable import stage_provenance
from atlas_re.dossier.render import render
from atlas_re.simulation.replay_bundle import check_bundle, export_replay, stage_replay
from atlas_re.simulation.replay_runner import replay_dossier
from atlas_re.triage import Extractor
from atlas_re.validator import validate
from support import BASE, CODE, elf, export_for, sample, validate_schema


def local_registry(root):
    """Pin a tiny input to exercise the real publication path without OEM downloads."""
    binary = root/'fixture.elf'
    binary.write_bytes(elf())
    sha = digest(binary.read_bytes())
    recipe = dict(source_file=binary.name, source_sha256=sha, member=binary.name, member_sha256=sha,
                  program='fixture', model='fixture', requires='python', example_ru='Проверена маска 0x80000001.',
                  scope='synthetic', effect='counter', conditions='one step',
                  evidence={'code': dict(member_offset=BASE, size=len(CODE))}, evidence_sha256=digest(CODE))
    write_json(root/'models/recipes.json', {sha: recipe})
    (root/'models/fixture.py').write_text('raise RuntimeError("never execute during validation")')
    return binary, sha


class ReplayBundleTests(unittest.TestCase):
    def test_live_archive_preserves_pinned_data_only_through_direct_backed_slices(self):
        from atlas_re.simulation.replay_runner import read_replay_data
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            binary, sha = local_registry(root)
            recipe = read_json(root/'models/recipes.json')[sha]
            original = dict(id='m000', sha256=sha, name=binary.name, path=str(binary), method='input', offset=0)
            child = dict(id='m001', sha256=digest(CODE), name='other', method='format_bank',
                         parent='m000', offset=BASE-4)
            area = dict(va=0x8000, file_offset=4, file_size=len(CODE))
            maps = dict(m001=dict(regions=[area]))
            calls = []

            def read(**args):
                calls.append(args)
                return dict(bytes=CODE.hex())

            read_replay_data(recipe, [original, child], maps, read)
            self.assertEqual(calls, [dict(module='m001', address='0x8000', size=len(CODE))])
            with self.assertRaisesRegex(ValueError, 'loaded memory'):
                read_replay_data(recipe, [original, child], maps, lambda **kw: dict(bytes='00'))
            for method in ('swap32', 'gzip', '7z', 'format_decode', 'provided_decoded'):
                read_replay_data(recipe, [original, dict(child, method=method)], maps, read)
            area['file_size'] -= 1
            read_replay_data(recipe, [original, child], maps, read)
            self.assertEqual(len(calls), 1)

    def test_every_registered_recipe_has_a_portable_behavior_description(self):
        from atlas_re.simulation.replay_bundle import MODELS
        recipes = read_json(MODELS/'recipes.json')
        self.assertTrue(recipes)
        for key, row in recipes.items():
            with self.subTest(key=key):
                for field in ('scope', 'conditions', 'effect', 'example_ru', 'model'):
                    self.assertTrue(row[field], field)

    def test_partial_dossier_detaches_and_indexes_replay_without_upgrading_review(self):
        with tempfile.TemporaryDirectory() as tmp, patch('atlas_re.simulation.replay_bundle.MODELS', Path(tmp)/'models'):
            root = Path(tmp)
            binary, sha = local_registry(root)
            path = root/'copy'
            triage = Extractor(root/'work', {}).run(binary)
            ex = export_for(root, binary)
            records = artifact_records(triage, artifact_coverage(triage, ex['modules']), ex['modules'])
            render(path, binary, triage, dict(gc=sample()), ex, root/'evidence')
            stage_provenance(path, ex, sha, root/'evidence', artifacts=records)
            self.assertTrue(stage_replay(path, sha, triage['artifacts']))
            self.assertIn('literal(0x80000001)', (path/'README.md').read_text())
            self.assertEqual(read_json(path/'replay/evidence.json')['example_ru'], 'Проверена маска 0x80000001.')
            write_json(path/'simulator.json', simulator_index(path))
            binary.unlink()
            shutil.rmtree(root/'work')
            self.assertEqual(validate(path)['verification'], 'dossier_integrity')
            index = read_json(path/'simulator.json')
            self.assertEqual(index['dossier_status'], 'PARTIAL')
            validate_schema('simulator', index)
            self.assertEqual(index['local_replay']['evidence'], 'replay/evidence.json')
            self.assertIn('replay/run.py', index['sha256'])
            with patch('importlib.import_module') as trusted:
                trusted.return_value.replay.return_value = {'tested': 3}
                result = replay_dossier(path)
                trusted.assert_called_once_with('atlas_re.replays.fixture')
            self.assertEqual(result['status'], 'REPLAYED')
            self.assertEqual(result['local_behavior_test'], {'tested': 3})
            evidence, = result['evidence']['code']['matches']
            self.assertEqual((evidence['module'], evidence['va'], evidence['archived_bytes']),
                             ('m000', BASE, len(CODE)))
            self.assertEqual(evidence['functions'][0]['entry'], hex(BASE))
            (path/'replay/run.py').write_text('raise RuntimeError("untrusted program")')
            with patch('atlas_re.simulation.replay_runner.execute') as runner:
                self.assertRaises(ValueError, replay_dossier, path)
                runner.assert_not_called()

    def test_reject_swapped_source_tampered_spans_and_program_without_running_it(self):
        with tempfile.TemporaryDirectory() as tmp, patch('atlas_re.simulation.replay_bundle.MODELS', Path(tmp)/'models'):
            binary, sha = local_registry(Path(tmp))
            path = Path(tmp)/'standalone'
            export_replay(binary, path)
            file = path/'replay/evidence.json'
            record = read_json(file)
            members = [dict(name=record['member'], sha256=record['member_sha256'])]
            self.assertIsNone(check_bundle(path, sha, members))
            with self.assertRaises(ValueError):
                check_bundle(path, sha, [])
            with self.assertRaises(ValueError):
                check_bundle(path, '0'*64, members)
            original = file.read_text()
            for key, value in [('member_offset', BASE+1), ('hex', '11'*len(CODE))]:
                row = json.loads(original)
                row['evidence']['code'][key] = value
                write_json(file, row)
                with self.assertRaises(ValueError):
                    check_bundle(path, sha, members)
            file.write_text(original)
            (path/'replay/run.py').write_text('raise RuntimeError("tampered")')
            with self.assertRaisesRegex(ValueError, 'program differs'):
                check_bundle(path, sha, members)

    def test_explicit_revision_pins_both_files_and_rechecks_current_coordinates(self):
        from atlas_re.common import canonical
        from atlas_re.simulation.replay_bundle import checked_revision, collect
        with tempfile.TemporaryDirectory() as tmp, patch('atlas_re.simulation.replay_bundle.MODELS', Path(tmp)/'models'):
            root = Path(tmp)
            binary, sha = local_registry(root)
            active = read_json(root/'models/recipes.json')[sha]
            file = root/'run.py'
            file.write_text('raise RuntimeError("never execute a previous version")')
            earlier = dict(active, effect='previous interpretation')
            record = collect(earlier, binary.read_bytes())
            with self.assertRaisesRegex(ValueError, 'program differs'):
                checked_revision(root, active, record)
            write_json(root/'models/revisions.json', {digest(canonical(record)):digest(file.read_bytes())})
            effective, revision = checked_revision(root, active, record)
            self.assertEqual(effective, collect(active, binary.read_bytes()))
            self.assertEqual(record['effect'], earlier['effect'])
            self.assertEqual(revision['status'], 'updated')
            self.assertNotEqual(revision['installed_sha256'], revision['archived_sha256'])
            for bad in (dict(active, conditions='new assumptions'), dict(active, member='other.bin'),
                        dict(active, evidence_sha256='0'*64)):
                with self.assertRaises(ValueError):
                    checked_revision(root, bad, record)
            with self.assertRaises(ValueError):
                checked_revision(root, active, dict(record, effect='another interpretation'))
            file.write_text('print("forged")')
            with self.assertRaisesRegex(ValueError, 'program differs'):
                checked_revision(root, active, record)
            shutil.copyfile(root/'models/fixture.py', file)
            with self.assertRaises(ValueError):
                checked_revision(root, active, record)
            current = collect(active, binary.read_bytes())
            self.assertEqual(checked_revision(root, active, current)[1]['status'], 'current')

    def test_unknown_release_has_no_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(stage_replay(Path(tmp), '0'*64, []))
            self.assertFalse(list(Path(tmp).iterdir()))


class StandaloneReplayTests(unittest.TestCase):
    def test_export_checks_detached_contract(self):
        with tempfile.TemporaryDirectory() as tmp, patch('atlas_re.simulation.replay_bundle.MODELS', Path(tmp)/'models'):
            root = Path(tmp)
            binary, sha = local_registry(root)
            path = root/'standalone'
            result = export_replay(binary, path)
            self.assertTrue(result['validation']['input_hash_checked'])
            self.assertFalse(validate(path)['input_hash_checked'])
            index = read_json(path/'simulator.json')
            self.assertEqual((index['source_sha256'], index['mode'], index['sections']), (sha, 'replay_only', []))
            self.assertIsNone(index['constants'])
            validate_schema('simulator', index)

    def test_validate_detached_without_executing_runner(self):
        with tempfile.TemporaryDirectory() as tmp, patch('atlas_re.simulation.replay_bundle.MODELS', Path(tmp)/'models'):
            binary, _ = local_registry(Path(tmp))
            src = Path(tmp)/'standalone'
            export_replay(binary, src)
            binary.unlink()
            self.assertEqual(validate(src)['verification'], 'pinned_replay_integrity')
            with patch('atlas_re.simulation.replay_runner.execute', return_value={'ok': True}):
                result = replay_dossier(src)
            self.assertTrue(all(not row['matches'] for row in result['evidence'].values()))
            for file in ('README.md', 'replay/run.py', 'replay/evidence.json', 'simulator.json'):
                with self.subTest(file=file), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)/'bundle'
                    shutil.copytree(src, root)
                    path = root/file
                    if file == 'simulator.json':
                        index = read_json(path)
                        index['mode'] = 'reviewed'
                        write_json(path, index)
                    elif file.endswith('.json'):
                        row = read_json(path)
                        span = next(iter(row['evidence'].values()))
                        span['hex'] = '00'*span['size']
                        write_json(path, row)
                    else:
                        with path.open('ab') as stream:
                            stream.write(b'\n# tampered\n')
                    with self.assertRaises(ValueError):
                        validate(root)
                    path.unlink()
                    path.symlink_to(src/file)
                    with self.assertRaises(ValueError):
                        validate(root)
