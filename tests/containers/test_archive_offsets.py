from io import BytesIO
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from atlas_re.containers.archive_offsets import iso_offsets, stored_zip_offset
from atlas_re.dossier.artifacts import verify_artifact_bytes, verify_records
from atlas_re.common import digest
from atlas_re.scan import inspect_source
from atlas_re.triage import Extractor


def dual(value, size=4):
    return value.to_bytes(size, 'little') + value.to_bytes(size, 'big')


def record(sector, size, directory=False):
    data = bytearray(34)
    data[0] = 34
    data[2:10] = dual(sector)
    data[10:18] = dual(size)
    data[25] = 2 if directory else 0
    data[28:32] = dual(1, 2)
    data[32:] = bytes([1, 0 if directory else 65])
    return data


def iso_image(payload, duplicate=False):
    data = bytearray(23*2048)
    pvd = 16*2048
    data[pvd:pvd+7] = b'\1CD001\1'
    data[pvd+80:pvd+88] = dual(23)
    data[pvd+128:pvd+132] = dual(2048, 2)
    root = 18*2048
    data[pvd+156:pvd+190] = record(18, 2048, True)
    data[root:root+34] = record(18, 2048, True)
    data[root+34:root+68] = record(19, 2048, True)
    data[19*2048:19*2048+34] = record(21, len(payload))
    # A byte search would mistakenly return the earlier, unlisted copy.
    for block in (20, 21):
        data[2048*block:2048*block+len(payload)] = payload
    if duplicate:
        data[root+68:root+102] = record(20, len(payload))
    return bytes(data)


class ArchiveOffsets(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_nested_iso_directory_requires_matching_endian_fields_and_unique_file(self):
        data = iso_image(b'firmware')
        self.assertEqual(iso_offsets(data), {digest(b'firmware'): 21*2048})
        self.assertEqual(iso_offsets(iso_image(b'firmware', duplicate=True)), {})
        for pos in (16*2048+80, 16*2048+130, 16*2048+156, 18*2048+34+2, 19*2048+17, 19*2048+26):
            malformed = bytearray(data)
            malformed[pos] ^= 128
            self.assertEqual(iso_offsets(malformed), {}, pos)

    def test_extracted_member_must_reach_the_original_record(self):
        raw = iso_image(b'firmware')
        image = self.root/'update.iso'
        image.write_bytes(raw)
        output = [b'Path = one.bin\nSize = 8\nFolder = -\n', b'firmware']
        with patch('atlas_re.triage.command', side_effect=output), patch('atlas_re.triage.shutil.which', return_value='7z'):
            triage = Extractor(self.root/'work', {}).run(image)
        member = triage['artifacts'][1]
        self.assertEqual((member['method'], member['offset']), ('iso_file', 21*2048))
        verify_artifact_bytes(triage, digest(raw))
        member['offset'] -= 2048
        self.assertRaisesRegex(ValueError, 'ISO file', verify_artifact_bytes, triage, digest(raw))

    def test_stored_zip64_local_header_with_utf8_name_and_compressed_sibling(self):
        path = self.root/'package.zip'
        with ZipFile(path, 'w') as archive:
            with archive.open('прошивка.bin', 'w', force_zip64=True) as f:
                f.write(b'one body')
            archive.writestr('compressed', b'different'*50, compress_type=ZIP_DEFLATED)
        raw = path.read_bytes()
        with ZipFile(path) as archive:
            first, second = archive.infolist()
            self.assertEqual(stored_zip_offset(raw, first), raw.index(b'one body'))
            self.assertEqual(stored_zip_offset(raw, second), 0)
            self.assertEqual(stored_zip_offset(raw[:10], first), 0)
            self.assertEqual(stored_zip_offset(raw[:8]+b'\x08\x00'+raw[10:], first), 0)
        result = inspect_source(path, {})
        records = {r['name']: r for r in result['artifacts']}
        self.assertEqual(records['прошивка.bin']['location']['parent_file_offset'], raw.index(b'one body'))
        self.assertEqual(records['compressed']['location'], dict(kind='extracted_member'))
        records['прошивка.bin']['location']['parent_file_offset'] = 1
        self.assertRaises(ValueError, verify_records, result['artifacts'], {}, digest(raw))

    def test_identical_payloads_cannot_swap_local_header_positions(self):
        data = BytesIO()
        with ZipFile(data, 'w') as z:
            for name in ('one.bin', 'two.bin'):
                item = ZipInfo(name)
                item.extra = struct.pack('<HH4s', 0x9999, 4, b'test')
                z.writestr(item, b'unique data')
        path = self.root/'test.zip'
        path.write_bytes(data.getvalue())
        result = Extractor(self.root/'work', {}).run(path)
        root, member = result['artifacts']
        self.assertEqual(member['method'], 'zip_stored')
        verify_artifact_bytes(result, digest(data.getvalue()))
        alias, = root['member_aliases']
        alias['offset'] = member['offset']
        self.assertRaisesRegex(ValueError, 'ZIP coordinates', verify_artifact_bytes, result, digest(data.getvalue()))
