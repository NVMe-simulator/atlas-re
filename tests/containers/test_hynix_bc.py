"""Independent synthetic envelopes for the two BC sector table variants."""
import struct
import hashlib
import tempfile
import unittest
from pathlib import Path

from atlas_re.dossier.artifacts import verify_artifact_bytes, verify_records
from atlas_re.common import IntegrityError
from atlas_re.containers.hynix_layout import directory_crc, hynix_sections
from atlas_re.scan import inspect_source
from atlas_re.triage import Extractor


def checksum(data):
    reg = 0xffffffff
    for byte in data:
        reg ^= byte << 24
        for _ in range(8):
            reg = ((reg << 1) & 0xffffffff) ^ (0x04c11db7 if reg >> 31 else 0)
    return reg


def seal_prefixes(out, end):
    struct.pack_into('<I', out, 76, checksum(out[:76]))
    for field in (end+1248, end+1576):
        struct.pack_into('<I', out, field-8, checksum(out[:field-8]))
        out[field:field+32] = hashlib.sha256(out[:field]).digest()


def example(magic, *, tag=0x1234, padding=0, tags=None):
    align = 16 if magic == b'EBINCEP2' else 8

    def wrap(kind, sections, trailer, alignment):
        out = bytearray(80 + 4*len(sections))
        out[:8] = kind + magic[1:]
        out[48:56] = b'12345678'
        origin = len(out)
        for i, section in enumerate(sections):
            out.extend(bytes(-len(out) % alignment))
            struct.pack_into('<I', out, 80+4*i, len(out) - origin)
            out.extend(section)
        out.extend(bytes(-len(out) % 8))
        struct.pack_into('<I', out, 12, len(out))
        struct.pack_into('<I', out, 24, len(sections))
        struct.pack_into('<I', out, 36, len(out) - origin)
        struct.pack_into('<I', out, 44, trailer)
        end = len(out)
        out.extend(bytes(trailer))
        if kind == b'P':
            struct.pack_into('<I', out, end+8, checksum(out[:end+8]))
            out[end+16:end+48] = hashlib.sha256(out[:end+16]).digest()
        else:
            seal_prefixes(out, end)
        return out

    header = bytearray(48)
    if tags is None:
        tags = [tag]
    header[:16] = b'I'+magic[1:]+b'FTL_COD\xcc'
    size = 512*len(tags)
    struct.pack_into('<4I', header, 16, size-padding, padding, 0x123400, size)
    struct.pack_into('<II8s', header, 32, 3, 5, b'ABC12345')
    body = bytes(range(256))*2*len(tags)
    group = wrap(b'P', [header+body+struct.pack(f'<{len(tags)}I', *tags)], 0x150, 1)
    return wrap(b'E', [group], 0x774, align)


class BcTests(unittest.TestCase):
    def test_crc_variant_and_separate_bc501_scopes(self):
        self.assertEqual(directory_crc(b'123456789'), 0x0376e6e7)
        section = bytearray(48+512+4)
        section[:16] = b'IKSSCHEPFTL_COD\0'
        struct.pack_into('<4I', section, 16, 512, 0, 0x20000, 512)
        group = bytearray(48) + section + bytes(260)
        group[:8] = b'PKSSCHEP'
        struct.pack_into('<3I', group, 12, 1, len(section), checksum(section))
        struct.pack_into('<I', group, 36, 260)
        image = bytearray(48) + group + b'END!'
        image[:8] = b'EKSSCHEP'
        image[36:44] = b'12345678'

        def seal_header(buf):
            struct.pack_into('<3I', buf, 12, 1, len(buf)-48, checksum(buf[48:]))
            struct.pack_into('<I', buf, 8, checksum(buf[12:48]))

        seal_header(image)
        checks = hynix_sections(image)['verification']
        self.assertEqual(checks, dict(group_crc_count=1, package_crc_count=2))
        for pos in (8, 24, 144, len(image)-1):
            changed = image.copy()
            changed[pos] ^= 1
            if pos == 144:
                seal_header(changed)
            with self.subTest(pos=pos), self.assertRaises(IntegrityError):
                hynix_sections(changed)

    def test_alignment_and_tags(self):
        for magic, kind in [(b'EBCP\x15\x01\x15\x20', 'hynix_ebcp'), (b'EBINCEP2', 'hynix_ebincep2')]:
            data = example(magic)
            layout = hynix_sections(bytes(data))
            row, = layout['directory']
            self.assertEqual((row['member'], row['size'], row['tag_max']), ('FTL_COD', 564, 0x1234))
            self.assertEqual(data[row['data_offset']:row['tags_offset']], bytes(range(256))*2)
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'input'
                path.write_bytes(data)
                result = inspect_source(path, {})
                root, child = result['artifacts']
                self.assertEqual(root['container'], kind)
                self.assertEqual(root['transport_metadata']['group_sha256_count'], 1)
                self.assertEqual(root['transport_metadata']['prefix_sha256_count'], 2)
                self.assertFalse(root.get('signed_ranges'))
                self.assertEqual((child['method'], child['size']), ('hynix_sectors', 512))
                self.assertEqual(child['transport_address'], 0x123400)
                target, = result['targets']
                self.assertEqual((target['member'], target['section_group'], target['transport_address'],
                                  target['parent_file_offset']), ('FTL_COD', 5, 0x123400, row['data_offset']))
                self.assertEqual(row['tags_sha256'], hashlib.sha256(struct.pack('<I', 0x1234)).hexdigest())
                triage = Extractor(Path(tmp)/'work', {}).run(path)
                verify_artifact_bytes(triage, root['sha256'])
                triage['artifacts'][0]['transport_metadata']['prefix_sha256_count'] = 1
                with self.assertRaisesRegex(ValueError, 'digests differ'):
                    verify_artifact_bytes(triage, root['sha256'])
                triage['artifacts'][0]['directory'][0]['section_group'] = 7
                with self.assertRaisesRegex(ValueError, 'tags differ'):
                    verify_artifact_bytes(triage, root['sha256'])
                root.pop('boundary')
                child.pop('boundary')
                verify_records(result['artifacts'], {}, root['sha256'])
                root['transport_metadata']['group_sha256_count'] += 1
                with self.assertRaisesRegex(ValueError, 'digest counts'):
                    verify_records(result['artifacts'], {}, root['sha256'])
                root['transport_metadata']['group_sha256_count'] -= 1
                child['location']['parent_file_offset'] += 1
                with self.assertRaisesRegex(ValueError, 'coordinates differ'):
                    verify_records(result['artifacts'], {}, root['sha256'])

    def test_each_digest_guards_its_original_range(self):
        data = example(b'EBINCEP2')
        outer_end = len(data)-0x774
        # A corrupt group must fail even when both enclosing digests match.
        group_end = outer_end-0x150
        for field, failure in ((data.index(b'IBINCEP2')+100, 'CRC'), (group_end+16, 'SHA-256')):
            data = example(b'EBINCEP2')
            data[field] ^= 1
            seal_prefixes(data, outer_end)
            with self.assertRaisesRegex(IntegrityError, failure):
                hynix_sections(data)
        for field in (outer_end+1248, outer_end+1576):
            data = example(b'EBINCEP2')
            data[field] ^= 1
            if field == outer_end+1248:
                struct.pack_into('<I', data, outer_end+1568, checksum(data[:outer_end+1568]))
                data[outer_end+1576:outer_end+1608] = hashlib.sha256(data[:outer_end+1576]).digest()
            with self.assertRaisesRegex(IntegrityError, 'SHA-256'):
                hynix_sections(data)

    def test_invalid_length_revision_and_foreign_padding(self):
        data = example(b'EBINCEP2')
        group = data.index(b'PBINCEP2')
        start = data.index(b'IBINCEP2')
        for field in (12, 24, 36, 44, 80, 84, group, group+12, group+44, group+48, group+80,
                      start, start+28, start+16):
            altered = data.copy()
            altered[field] ^= 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                hynix_sections(altered)
        for altered in (data[:-1], data+b'X'):
            with self.assertRaises(ValueError):
                hynix_sections(altered)
