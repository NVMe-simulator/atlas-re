import io
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from atlas_re.dossier.artifacts import artifact_coverage, location
from atlas_re.workflow.backend import GhidraSession
from atlas_re.common import SUBSYSTEMS, read_json, write_json
from atlas_re.flow import finalize, freeze, prepare, remap
from atlas_re.validator import validate
from support import elf, export_for, make_verdict, sample


class ArtifactCoverageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / 'current'
        self.out = self.root / 'device'

    def test_partial_remap_subtracts_only_backed_child_bytes_across_va_aliases(self):
        image = self.root / 'dir.bin'
        size = 16384
        data = bytearray(4096 + 2 * size)
        data[:16] = b'MAS09_FWTAG_V001'
        struct.pack_into('<H', data, 18, 2)
        struct.pack_into('<I', data, 0x420, 2)
        for i in range(2):
            off = 4096 + size * i
            struct.pack_into('<HHIII', data, 0x70 + 16*i, i, i, size, 0, off)
            struct.pack_into('<II', data, 0x430 + 8*i, 0, size)
            data[off] = i + 1
        image.write_bytes(data)
        def segment(lo, length, va, memory=None):
            return dict(file_offset=lo, file_size=length, va=va, memory_size=memory or length,
                        permissions='rx', kind='unknown')
        placed = [segment(0, 64, 0x1000, 128), segment(0, 64, 0x2000), segment(96, 16, 0x3000)]
        def start(worker):
            mids = [m['id'] for m in read_json(worker.work / 'triage.json')['modules']]
            worker.session = dict(modules=mids, bounded_passes=True)
            layout = {m: dict(regions=[segment(0, size, 0)] if m == 'm001' else placed) for m in mids}
            write_json(worker.work / 'load-map.json', layout)
        config = dict(module_overrides={'m001': dict(isa='arm', base=0, endian='little')})
        with patch.object(GhidraSession, 'start', autospec=True, side_effect=start), patch('atlas_re.flow.rpc'):
            ready = prepare(str(image), self.out, self.state, config)
            origin = 4096 + size
            self.assertEqual(ready['coverage']['unplaced'], [
                dict(module='m000', artifact='m002', offset=origin, size=size)])
            self.assertEqual(ready['coverage']['unidentified'], ['m002'])
            proposal = dict(language='ARM:LE:32:v7', regions=placed, entry_points=[0x1000], isa_mode='default')
            mapped = remap(self.state, 'm002', json.dumps(proposal))
        self.assertEqual(mapped['status'], 'READY')
        self.assertEqual(mapped['coverage']['unidentified'], [])
        self.assertEqual(mapped['coverage']['unplaced'], [
            dict(module='m000', artifact='m002', offset=origin + 64, size=32),
            dict(module='m000', artifact='m002', offset=origin + 112, size=size - 112)])
        # A publication uses independently byte-checked backing, even if it is narrower than the proposed map.
        triage = read_json(Path(mapped['work']) / 'triage.json')
        frozen = dict(modules={'m001': dict(backed=[dict(file_offset=0, start=0, end=size)]),
                               'm002': dict(backed=[dict(file_offset=16, start=0x2000, end=0x2010)])})
        gaps = artifact_coverage(triage, frozen['modules'], export=frozen)['unplaced']
        self.assertEqual([(r['offset'], r['size']) for r in gaps], [(origin,16), (origin+32,size-32)])

    def test_decoded_and_archive_member_lengths_cannot_cover_parent_file_ranges(self):
        for method in ('zip', '7z', 'provided_decoded', 'gzip', 'zstd'):
            with self.subTest(method=method):
                child = dict(id='m001', parent='m000', method=method, offset=0)
                span = dict(module='m000', artifact='m001', offset=0, size=32)
                triage = dict(artifacts=[child], modules=['m001'], unplaced=[span])
                layout = {'m001': dict(regions=[dict(file_offset=0, file_size=100)])}
                self.assertEqual(artifact_coverage(triage, ['m001'], load_map=layout)['unplaced'], [span])
                self.assertNotIn('parent_file_offset', location(method, 0))
        self.assertEqual(location('gzip', 61), dict(kind='decoded_stream', parent_stream_offset=61))

    def test_nested_directory_removes_only_direct_backed_bytes_from_outer_gap(self):
        outer = dict(id='m001', parent='m000', method='untested_span', offset=50, children=['m002'])
        nested = dict(id='m002', parent='m001', method='format_member', offset=25)
        triage = dict(artifacts=[outer, nested], modules=['m002'],
                      unplaced=[dict(module='m000', artifact='m001', offset=50, size=100)])
        layout = {'m002': dict(regions=[dict(file_offset=5, file_size=20), dict(file_offset=10, file_size=10)])}

        def intervals():
            return [(s['offset'], s['size']) for s in artifact_coverage(triage, ['m002'], load_map=layout)['unplaced']]

        self.assertEqual(intervals(), [(50, 30), (100, 50)])
        for kind in ('format_decode', 'zip', 'gzip', 'swap32'):
            nested['method'] = kind
            self.assertEqual(intervals(), [(50, 100)])

    def test_mixed_zip_preserves_encrypted_failed_unidentified_and_ancillary_members(self):
        image = self.root / 'mixed.zip'
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            for name, body in [('firmware.elf', elf()), ('copy.elf', elf()), ('unknown.bin', b'\x11' * 40),
                               ('instructions.txt', b'Installation instructions'), ('needs-key.bin', b'ciphertext'),
                               ('firmware.bin.asc', b'-----BEGIN PGP SIGNATURE-----\nVersion: example\n\nYWJj\n=AAAA\n-----END PGP SIGNATURE-----\n'),
                               ('broken.bin', b'damaged member')]:
                archive.writestr(name, body)
            broken = archive.getinfo('broken.bin').header_offset
            locked = archive.getinfo('needs-key.bin').header_offset
            primary = archive.getinfo('firmware.elf').header_offset + 30 + len('firmware.elf')
            copied = archive.getinfo('copy.elf').header_offset + 30 + len('copy.elf')
        data = bytearray(stream.getvalue())
        data[broken + 30 + len('broken.bin')] ^= 1  # Stored member CRC will fail.
        data[locked + 6] |= 1
        central_name = data.rindex(b'needs-key.bin')
        data[central_name - 46 + 8] |= 1
        image.write_bytes(data)

        def start(worker):
            mids = [m['id'] for m in read_json(worker.work / 'triage.json')['modules']]
            worker.session = dict(modules=mids)
        def call(session, method):
            if method == 'shutdown':
                return {}
            self.assertEqual(method, 'freeze')
            triage = read_json(session.parent / 'triage.json')
            module = triage['modules'][0]
            result = export_for(session.parent, module['path'], module['id'])
            result['source_sha256'] = triage['artifacts'][0]['sha256']
            write_json(session.parent / 'ghidra-export.json', result)
            return result
        with patch.object(GhidraSession, 'start', autospec=True, side_effect=start), patch('atlas_re.flow.rpc', side_effect=call):
            ready = prepare(str(image), self.out, self.state, {})
            cov = ready['coverage']
            self.assertEqual(cov['unresolved_packages'], ['m000'])
            self.assertEqual(cov['extraction_issues']['m000'], [
                dict(reason='extraction_failed', name='broken.bin'), dict(reason='encrypted_member', name='needs-key.bin')])
            self.assertEqual(len(cov['unidentified']), 1)
            mid = ready['modules'][0]
            work = Path(ready['work'])
            export_for(work, read_json(work / 'triage.json')['modules'][0]['path'], mid)
            verified = json.loads(json.dumps(sample()).replace('m000', mid))
            verified['constants'] = []
            write_json(work / 'draft.json', {key: verified for key in SUBSYSTEMS})
            snapshot = freeze(self.state)
            reports = read_json(snapshot['draft'])
            self.assertTrue(all(r['status'] == 'verified' for r in reports.values()))
            write_json(work/'verdict.json', make_verdict(reports, read_json(snapshot['export'])))
            result = finalize(self.state, self.out, work/'verdict.json')
        self.assertEqual(result['status'], 'PARTIAL')
        self.assertTrue(validate(self.out)['ok'])
        coverage = read_json(self.out / 'simulator.json')['coverage']
        rows = {r['name']: r for r in coverage['artifacts']}
        self.assertEqual(rows['mixed.zip']['member_aliases'],
                         [dict(artifact=mid, name='copy.elf', method='zip_stored',
                               location=dict(kind='parent_file_extent', parent_file_offset=copied))])
        self.assertEqual(rows['unknown.bin']['status'], 'unidentified')
        self.assertEqual(rows['instructions.txt']['status'], 'ancillary')
        self.assertEqual(rows['firmware.bin.asc']['status'], 'ancillary')
        self.assertEqual(rows['firmware.elf']['location'], dict(kind='parent_file_extent', parent_file_offset=primary))
        self.assertEqual(coverage['extraction_issues'], cov['extraction_issues'])
