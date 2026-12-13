from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from atlas_re.dossier.artifacts import verify_artifact_bytes, verify_records
from atlas_re.common import digest, read_json
from atlas_re.observations.firmware_properties import linux_settings, matches
from atlas_re.scan import inspect_source, scan
from atlas_re.triage import Extractor
from support import validate_schema


TEXT = (b'pkg_ver=2\r\n[AB12]\r\ndrive_model=Demo\r\nfirmware_type=CR\r\ncapacity=250,500\r\n'
        b'[AB13]\r\ncapacity=1000\r\nfirmware_type=AA\r\ndrive_model=Demo2')


class UpdaterProfiles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root/'update.zip'
        with ZipFile(self.source, 'w') as package:
            package.writestr('opt/firmware/firmware.properties', TEXT)
            package.writestr('opt/firmware/AB12/1.bin', b'unresolved')

    def test_only_describes_update_program_and_excludes_metadata_from_targets(self):
        inspection = inspect_source(self.source, {})
        props, = inspection['observations']
        self.assertEqual((props['scope'], props['status']), ('updater_declaration', 'observed'))
        self.assertEqual(props['profiles'], [
            dict(section='AB12', drive_model='Demo', firmware_type='CR', capacity=[250, 500]),
            dict(section='AB13', drive_model='Demo2', firmware_type='AA', capacity=[1000])])
        self.assertEqual(props['artifact_sha256'], digest(TEXT))
        self.assertFalse(inspection.get('releases'))
        self.assertNotIn(props['artifact'], [row['artifact'] for row in inspection['targets']])
        out = self.root/'detached'
        scan(self.source, out, {})
        index = read_json(out/'simulator.json')
        self.assertEqual(index['observations'], [props])
        validate_schema('simulator', index)
        rows = inspection['artifacts']
        settings, = [r for r in rows if r['id'] == props['artifact']]
        self.assertEqual(settings['status'], 'ancillary')
        settings['firmware_properties'] = TEXT.decode().replace('250', '350')
        self.assertRaises(ValueError, verify_records, rows, {}, inspection['source_sha256'])

    def test_original_bytes_are_verified_including_if_observation_was_dropped(self):
        triage = Extractor(self.root/'work', {}).run(self.source)
        checks = digest(self.source.read_bytes())
        verify_artifact_bytes(triage, checks)
        record, = [r for r in triage['artifacts'] if 'firmware_properties' in r]
        del record['firmware_properties']
        self.assertRaises(ValueError, verify_artifact_bytes, triage, checks)

    def test_incomplete_ambiguous_binary_and_unknown_formats_stay_visible(self):
        self.assertFalse(matches('settings.properties', TEXT))
        for bad in (TEXT+b'\0', TEXT+b'\r\npath=../x', TEXT+b'\ncapacity=500', TEXT+b'\xff',
                    TEXT.replace(b'250,500', b'500,500'), TEXT.replace(b'AB13', b'AB12'),
                    TEXT.replace(b'250,500', b'1'*10), TEXT.replace(b'pkg_ver=2', b'pkg_ver=3'),
                    TEXT.replace(b'[AB13]', b'[AB/13]'), TEXT[:-5], TEXT*100):
            self.assertFalse(matches('firmware.properties', bad), bad[:100])
        # Do not hide top-level inputs, even if they happen to have this filename.
        top = self.root/'firmware.properties'
        top.write_bytes(TEXT)
        self.assertEqual(inspect_source(top, {})['artifacts'][0]['role'], 'unknown')

    def test_tiny_core_text_is_recognized_only_with_matching_content_and_path(self):
        for name, data in [('opt/.filetool.lst', b'opt\nhome\n'),
                           ('opt/.xfiletool.lst', b'.opera/cache4\n'),
                           ('opt/tcemirror', b'http://example.test/\n'),
                           ('root/.Xdefaults', b'Aterm*scrollBar: true\n'),
                           ('tmp/98-tc.rules', b'ACTION=="add",\tSUBSYSTEM=="block"\nLABEL="rules_end"\n')]:
            self.assertTrue(linux_settings(name, data))
            self.assertFalse(linux_settings(name, data+b'\x00'))
            self.assertFalse(linux_settings(name, b'\x7fELF'+data))
            self.assertFalse(linux_settings('other/'+name, data))
            self.assertFalse(linux_settings(name, b''))
