import bz2
import gzip
import lzma
import re
import tempfile
import unittest
from pathlib import Path
import zlib

from atlas_re.dossier.artifacts import artifact_coverage, artifact_records, verify_artifact_bytes, verify_records
from atlas_re.common import digest
from atlas_re.containers.streams import header_offsets
from atlas_re.triage import Extractor
from support import elf


class CompressedPackageTests(unittest.TestCase):
    def setUp(self):
        import lz4.frame
        from atlas_re.containers.streams import zstd
        self.compressors = {'bzip2': bz2.compress, 'zstd': zstd.compress, 'gzip': gzip.compress,
                            'xz': lzma.compress, 'lz4': lz4.frame.compress}
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_magic_and_concatenated_frames_inside_vendor_image(self):
        payload = elf()
        for kind, compress in self.compressors.items():
            with self.subTest(kind=kind):
                image = self.root / (kind + '.dat')
                image.write_bytes(compress(payload[:80]) + compress(payload[80:]))
                result = Extractor(self.root / kind, {}).run(image)
                self.assertEqual(result['artifacts'][0]['container'], kind)
                self.assertEqual([Path(m['path']).read_bytes() for m in result['modules']], [payload])
                image.write_bytes(b'FLUF Format 002\nCreated sample\x1a'+compress(payload))
                result = Extractor(self.root / (kind+'-wrapped'), {}).run(image)
                self.assertEqual([Path(m['path']).read_bytes() for m in result['modules']], [payload])
                self.assertGreater(result['modules'][0]['offset'], 0)

    def test_output_budget_and_truncation_apply_to_the_whole_object(self):
        for kind, compress in self.compressors.items():
            ext = Extractor(self.root / kind, {'max_file_bytes': 256})
            frame = compress(b'Z' * 160)
            for raw in (frame + frame, frame[:-1], frame + frame[:-1]):
                with self.subTest(kind=kind, length=len(raw)), self.assertRaises(ValueError):
                    ext.decompress(raw, kind)

    def test_native_header_search_consumes_exact_extent_and_rechecks_output(self):
        payload = elf()
        for kind, stream in [('lzma', lzma.compress(payload, format=lzma.FORMAT_ALONE)),
                             ('zlib', zlib.compress(payload)), ('zlib-small', zlib.compress(payload, wbits=10))]:
            for prefix in (bytes(range(1,38)), b'FLUF Format 002\nCreated sample\x1a'):
                with self.subTest(kind=kind, prefix=prefix):
                    image = self.root/'opaque.bin'
                    raw = prefix + stream + b'not part of the stream'
                    image.write_bytes(raw)
                    result = Extractor(self.root/(kind+str(len(prefix))), {}).run(image)
                    module, = result['modules']
                    self.assertEqual((module['method'],module['offset']), (kind.split('-')[0],len(prefix)))
                    self.assertEqual(Path(module['path']).read_bytes(),payload)
                    coverage = artifact_coverage(result, ())
                    records = artifact_records(result, coverage, ())
                    verify_records(records, {}, digest(raw))
                    verify_artifact_bytes(result, digest(raw))
                    self.assertEqual(records[-1]['encoded_extent'], dict(size=len(stream), sha256=digest(stream)))
                    records[-1]['encoded_extent']['size'] += 1024
                    self.assertRaises(ValueError, verify_records, records, {}, digest(raw))
                    self.assertRaises(ValueError, verify_artifact_bytes, result, digest(raw))

    def test_first_frame_cannot_hide_following_input(self):
        payload = elf()
        for kind, compress in {**self.compressors, 'zlib':zlib.compress}.items():
            with self.subTest(kind=kind):
                image = self.root/'firmware.bin'
                first = compress(b'header notes'*12)
                raw = first + payload
                image.write_bytes(raw)
                result = Extractor(self.root/kind, {}).run(image)
                module, = result['modules']
                self.assertEqual((module['method'], module['offset']), ('trailing_extent', len(first)))
                self.assertEqual(Path(module['path']).read_bytes(), payload)
                verify_artifact_bytes(result, digest(raw))

    def test_bad_headers_and_other_formats_cannot_spend_the_whole_search(self):
        image = self.root/'mixed.bin'
        payload = elf()
        false_gzip = b'\x1f\x8b\x08\xff' * 40
        for i, (prefix, kind, stream) in enumerate((
                (b'x\x9c' * 760, 'zlib', zlib.compress(payload)),
                (false_gzip, 'gzip', gzip.compress(payload)),
                (false_gzip, 'xz', lzma.compress(payload)),
                (gzip.compress(b'notes' * 30), 'zlib', zlib.compress(payload)))):
            with self.subTest(format=kind, index=i):
                header = b'wrapper' + prefix
                raw = header + stream
                image.write_bytes(raw)
                result = Extractor(self.root/str(i), {}).run(image)
                module, = result['modules']
                self.assertEqual((module['method'], module['offset']), (kind, len(header)))
                self.assertEqual(Path(module['path']).read_bytes(), payload)
                verify_artifact_bytes(result, digest(raw))

    def test_bounded_search_counts_a_header_crossing_a_chunk_once(self):
        marker = b'BZh'
        prefix = marker * 7
        raw = prefix + marker + bytes(65534)
        matches = header_offsets(re.compile(marker), raw, 4)
        self.assertEqual(matches, [0, 3, 18, len(prefix)])

    def test_bad_zlib_checksum_and_lzma_truncation_are_not_members(self):
        for i, frame in enumerate((zlib.compress(elf()), lzma.compress(elf(), format=lzma.FORMAT_ALONE))):
            image = self.root/'firmware.bin'
            image.write_bytes(b'FLUF Format 002\nCreated sample\x1a' + frame[:-1])
            result = Extractor(self.root/str(i), {}).run(image)
            self.assertFalse(any(r['method'] in ('zlib','lzma') for r in result['artifacts']))

    def test_zero_header_does_not_move_the_firmware_start(self):
        image = self.root/'raw.bin'
        image.write_bytes(bytes(128) + bytes(range(128)))
        result = Extractor(self.root/'raw', {}).run(image)
        self.assertNotIn('container', result['artifacts'][0])
        self.assertEqual(len(result['artifacts']), 1)

    def test_sparse_table_is_not_a_compressed_payload(self):
        prefix = b'FLUF Format 002\nCreated sample\x1a'
        image = self.root/'raw.bin'
        table = bytes.fromhex('0000000001000f000000000000') + bytes(256)
        # A finite LZMA-alone size makes the standard decoder accept this
        # metadata fragment even though there is no end-of-stream marker.
        self.assertEqual(lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(table), bytes(3840))
        image.write_bytes(prefix + table)
        result = Extractor(self.root/'sparse', {}).run(image)
        self.assertFalse(any(r['method'] == 'lzma' for r in result['artifacts']))
        packed = lzma.compress(elf(), format=lzma.FORMAT_ALONE)
        image.write_bytes(prefix + packed[:5] + len(elf()).to_bytes(8, 'little') + packed[13:])
        result = Extractor(self.root/'marked', {}).run(image)
        module, = result['modules']
        self.assertEqual(Path(module['path']).read_bytes(), elf())
