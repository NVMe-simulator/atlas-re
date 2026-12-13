"""Identify the firmware member independently of the archive filename."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from atlas_re.dossier.artifacts import verify_artifact_bytes, verify_records
from atlas_re.common import digest, read_json
from atlas_re.containers.release import declarations
from atlas_re.scan import inspect_source, scan
from atlas_re.triage import Extractor
from support import validate_schema


def manifest(name, key, payload, version='A13'):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
        <component type="firmware"><id>com.example.{key}.firmware</id><name>Test {key}</name>
        <custom><value key="LVFS::UpdateProtocol">org.nvmexpress</value></custom>
        <provides><firmware type="flashed">aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</firmware></provides>
        <releases><release version="{version}">
        <checksum type="sha256" target="content" filename="{name}">{digest(payload)}</checksum>
        <artifacts><artifact type="source"><filename>{name}</filename>
        <checksum type="sha256">{digest(payload)}</checksum></artifact></artifacts>
        </release></releases></component>""".encode()


class PackageIdentity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root/'renamed.zip'
        with ZipFile(self.source, 'w') as package:
            package.writestr('1T.bin', b'first')
            package.writestr('512G.bin', b'second')
            package.writestr('a.metainfo.xml', manifest('512G.bin','512G', b'second'))
            package.writestr('b.metainfo.xml', manifest('1T.bin','1T', b'first', 'A14'))
            package.writestr('stale.metainfo.xml', manifest('512G.bin', 'old', b'first'))

    def test_exact_filename_and_digest_bind_two_releases_in_the_same_archive(self):
        inspection = inspect_source(self.source, {})
        labels = inspection['releases']
        self.assertEqual(len(labels), 2)
        for tag in labels:
            self.assertEqual(tag['protocol'], 'org.nvmexpress')
            self.assertEqual(len(tag['device_guids']), 1)
        self.assertEqual({tag['name']: (tag['version'],tag['content_sha256']) for tag in labels},
                         {'Test 1T':('A14',digest(b'first')), 'Test 512G':('A13',digest(b'second'))})
        out = self.root/'detached'
        result = scan(self.source, out, {})
        self.assertTrue(result['detached']['ok'])
        index = read_json(out/'simulator.json')
        self.assertEqual(index['coverage']['releases'], labels)
        validate_schema('simulator', index)
        self.assertIn('версия `A14`', (out/'README.md').read_text())
        rows = deepcopy(inspection['artifacts'])
        member = next(r for r in rows if r.get('releases'))
        member['releases'][0]['content_sha256'] = '0'*64
        self.assertRaises(ValueError, verify_records, rows, {}, inspection['source_sha256'])

    def test_publication_reparses_manifest(self):
        result = Extractor(self.root/'work', {}).run(self.source)
        checks = digest(self.source.read_bytes())
        verify_artifact_bytes(result, checks)
        member = next(r for r in result['artifacts'] if 'releases' in r)
        member['releases'][0]['version'] = 'unrelated'
        self.assertRaises(ValueError, verify_artifact_bytes, result, checks)

    def test_untrusted_markup_conflicting_hashes_and_unsafe_labels_are_ignored(self):
        xml = manifest('firmware.bin','test',b'x')
        self.assertEqual(len(list(declarations(xml))), 1)
        for invalid in [xml.replace(b'A13', b'bad[link]'), xml.replace(b'type="firmware"', b'type="other"'),
                        xml.replace(digest(b'x').encode(), b'0'*64, 1),
                        b'<!DOCTYPE demo [<!ENTITY x "x">]>' + xml[xml.index(b'<component'):],
                        b'\0' + xml, xml + bytes(1 << 20), xml[:-2]]:
            self.assertEqual(list(declarations(invalid)), [])
