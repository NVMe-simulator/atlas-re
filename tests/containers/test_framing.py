"""Self-delimiting update formats in an unrecognised byte stream."""
import gzip
import hashlib
import io
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

from atlas_re.dossier.artifacts import artifact_coverage, artifact_records, verify_artifact_bytes, verify_records
from atlas_re.common import IntegrityError, digest
from atlas_re.decoders import Format, Framing, Registry, builtins
from atlas_re.decoders.framing import embedded_updates
from atlas_re.decoders.nvm import parse
from atlas_re.triage import Extractor
from support import elf
from containers.test_formats import example, package
from containers.test_hynix_bc import example as hynix
from decoders.test_samsung_meta import example as samsung
from mapping.test_smi_overlay import sample as overlay
from decoders.test_vendor_formats import boot_record, hiur, micron, nvm, sm2508


def size(blob, start):
    return struct.unpack_from('<I', blob, start+4)[0]+8


TEST = Format('test', example, (Framing(b'TEST', 0, size),))
PREFIX = hashlib.shake_256(b'outer-start').digest(321)
SUFFIX = hashlib.shake_256(b'outer-end').digest(113)


def core_package():
    body = nvm()
    body += b'\xff'*(-(len(body)+4) % 4096 + 4096)
    return bytes(body) + struct.pack('<I', zlib.crc32(body[4096:]))


def serial_package():
    body = bytearray()
    for tag in (0x1005a, 0x1005a, 0x2005a):
        body += bytes(-len(body) % 512)
        body += boot_record(tag, bytes(range(200)))
    body += bytes(-len(body) % 16 + 0x300) + b'CDEF'
    body += struct.pack('<I', sum(body))
    return bytes(body) + bytes(-len(body) % 512)


class FramingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.registry = Registry(formats=(TEST,))

    def extract(self, blob, **limits):
        source = self.root/'raw'
        source.write_bytes(blob)
        return Extractor(self.root/'work', limits, decoders=self.registry).run(source)

    def test_unaligned_repeated_update_alias_gaps_and_integrity(self):
        body = package(package(elf()))
        other = package(elf()+b'2')
        blob = PREFIX+body+b'...'+body+other+SUFFIX
        result = self.extract(blob)
        selected = [m['id'] for m in result['modules']]
        self.assertEqual(len(selected), 2)
        records = artifact_records(result, artifact_coverage(result, selected), selected)
        verify_records(records, {r['id']: r for r in records if r['id'] in selected}, digest(blob))
        verify_artifact_bytes(result, digest(blob), decoders=self.registry)
        outer, inner = records[:2]
        self.assertEqual(outer['container'], 'embedded_updates')
        self.assertEqual(inner['sha256'], digest(body))
        self.assertEqual(inner['location'], dict(kind='parent_file_extent', parent_file_offset=len(PREFIX)))
        alias, = outer['member_aliases']
        self.assertEqual((alias['artifact'], alias['location']['parent_file_offset']),
                         (inner['id'], len(PREFIX)+len(body)+3))
        self.assertEqual([(gap['offset'], gap['size']) for gap in outer['unplaced']],
                         [(0, len(PREFIX)), (len(PREFIX)+len(body), 3), (len(blob)-len(SUFFIX), len(SUFFIX))])
        result['artifacts'][1]['offset'] += 1
        self.assertRaises(ValueError, verify_artifact_bytes, result, digest(blob), decoders=self.registry)

    def test_host_elf_remains_excluded_with_framed_data_inside(self):
        host = bytearray(elf())
        host[18:20] = b'\x3e\x00'
        result = self.extract(host + package(elf()) + SUFFIX)
        self.assertEqual(result['artifacts'][0]['role'], 'host_program')
        self.assertEqual([m['id'] for m in result['modules']], ['m002'])

    def test_self_extractors_are_read_only_as_data(self):
        x86 = bytearray(elf())
        x86[18:20] = b'\x3e\x00'
        script = b'#!/bin/sh\nexit 1\n'
        for header, role in [(bytes(x86), 'host_program'), (script, 'linux_rootfs')]:
            for kind, body in [('gzip', gzip.compress(elf())), ('zlib', zlib.compress(elf())),
                               ('carve_elf', elf()), ('embedded_update', package(elf()))]:
                with (self.subTest(launcher=role, kind=kind),
                      patch('atlas_re.triage.command', side_effect=AssertionError('unexpected process'))):
                    wrapped = header + body
                    result = self.extract(wrapped)
                    parent, inner = result['artifacts'][:2]
                    self.assertEqual(parent['role'], role)
                    self.assertIsNone(parent['analysis'])
                    self.assertEqual((inner['method'], inner['offset']), (kind, len(header)))
                    module, = result['modules']
                    self.assertEqual(module['sha256'], digest(elf()))
                    verify_artifact_bytes(result, digest(wrapped), decoders=self.registry)

    def test_self_extracting_zip_checks_directory_before_embedded_signatures(self):
        stream = io.BytesIO()
        header = b'#!/bin/sh\nexit 1\n'
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('firmware.bin', package(elf()))
            archive.writestr('bin/tool', header + gzip.compress(elf() + b'host component'))
        data = bytearray(header + stream.getvalue())
        result = self.extract(data)
        self.assertEqual(result['artifacts'][0]['container'], 'zip')
        row = next(r for r in result['artifacts'] if r['method'] == 'zip_stored' and r['name'] == 'firmware.bin')
        self.assertEqual(row['offset'], data.index(package(elf())))
        self.assertEqual([m['sha256'] for m in result['modules']], [digest(elf())])
        verify_artifact_bytes(result, digest(data), decoders=self.registry)
        data[row['offset']+2] ^= 1
        bad = self.extract(data)
        self.assertFalse(bad['modules'])
        self.assertEqual(bad['artifacts'][0]['extraction_issues'][0]['reason'], 'extraction_failed')

    def test_aligned_and_unaligned_wrappers_preserve_the_same_banks(self):
        tagged = overlay()
        tagged[0x12c:0x13c] = tagged[0x100:0x110]
        tagged[0x100:0x110] = bytes(16)
        self.registry = builtins()
        for body in (sm2508(), core_package(), micron(), hiur()[0], tagged):
            def modules(blob):
                return sorted(m['sha256'] for m in self.extract(blob)['modules'])
            expected = modules(body)
            self.assertTrue(expected)
            for prefix in (PREFIX, PREFIX.ljust(4096, b'x')):
                with self.subTest(size=len(body), offset=len(prefix)):
                    self.assertEqual(modules(prefix+body+SUFFIX), expected)

    def test_checksum_error_in_wrapper_stops_before_raw_fallback(self):
        self.registry = builtins()
        body = bytearray(micron())
        body[0x570+32] ^= 1
        for blob in (body, PREFIX+body+SUFFIX):
            result = self.extract(blob)
            self.assertEqual(result['artifacts'][0]['extraction_issues'][0]['reason'], 'integrity_failure')
            self.assertFalse(result['modules'])

    def test_compact_samsung_directory_only_consumes_its_declared_span(self):
        for version in (1, 2, 3, 4):
            data, _ = samsung(version)
            body = data[:0x1c000]
            self.assertEqual(embedded_updates(PREFIX+body+SUFFIX, builtins()),
                             [(len(PREFIX), len(PREFIX)+0x1c000)])
            if version == 1:
                # Both 0x200 and 0x800 yield a consistent table after extra padding.
                self.assertRaises(ValueError, embedded_updates, PREFIX+body+b'?'*0x4000, builtins())

    def test_member_limit_does_not_consume_skipped_bytes(self):
        body = package(elf())
        blob = PREFIX+body+SUFFIX
        result = self.extract(blob, max_files=1)
        self.assertEqual(result['artifacts'][0]['extraction_issues'][0]['reason'], 'member_limit')
        self.assertEqual(result['unplaced'], [dict(module='m000', offset=0, size=len(blob))])

    def test_bad_specs_or_unverified_extents_do_not_match(self):
        for marker in (b'', b'hi', b'\xff'*8, b'ABC'*50, 'TEST'):
            self.assertRaises(ValueError, Framing, marker, 0, size)
        self.assertRaises(ValueError, Framing, b'TEST', -1, size)
        self.assertRaises(ValueError, Registry, formats=[Format('one', example, (None,))])
        for data in (b'TEST', package(bytes(64))[:-1], b'TEST'+bytes(4), b'TEST'+b'\xff'*8):
            self.assertEqual(embedded_updates(PREFIX+data, self.registry), [])
        self.assertEqual(embedded_updates(package(elf()), self.registry), [])

    def test_crossing_intervals_cannot_choose_one_reader(self):
        blob = PREFIX + package(b'..'+package(b'1234')[:-2]) + b'34'
        result = self.extract(blob)
        self.assertEqual(len(result['artifacts']), 1)
        self.assertEqual(result['artifacts'][0]['extraction_issues'][0]['reason'], 'invalid_directory')

    def test_raw_and_framed_package_trailers(self):
        for body, kind in ((core_package(), 'nvm_core_records'), (serial_package(), 'serial_boot_records')):
            self.assertEqual(parse(body).container, kind)
            self.assertEqual(embedded_updates(PREFIX+body+SUFFIX, builtins()), [(len(PREFIX), len(PREFIX)+len(body))])
            for bad in (body[:-1], body[:-1]+bytes([body[-1]^1])):
                with self.subTest(kind=kind), self.assertRaises(IntegrityError):
                    parse(bad)
        bad = bytearray(serial_package())
        bad[1024+64] ^= 1  # Stored record, covered only by the outer byte sum.
        self.assertRaises(IntegrityError, embedded_updates, PREFIX+bad+SUFFIX, builtins())

    def test_validated_bc_directory_in_wrapper(self):
        for tag in (b'EBCP\x15\x01\x15\x20', b'EBINCEP2'):
            blob = bytes(hynix(tag))
            self.assertEqual(embedded_updates(PREFIX+blob+SUFFIX, builtins()), [(len(PREFIX), len(PREFIX)+len(blob))])
            changed = bytearray(blob)
            changed[76] ^= 1
            self.assertRaises(IntegrityError, embedded_updates, PREFIX+changed+SUFFIX, builtins())
