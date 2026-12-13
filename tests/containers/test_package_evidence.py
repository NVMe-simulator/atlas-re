from hashlib import sha256
import lzma
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

from atlas_re.containers.archives import binary_cpio_members, cpio_header, sevenzip_extent
from atlas_re.containers.hynix_layout import hynix_sections
from atlas_re.analysis.nvme_landmarks import queue_field_sites, called_prologues, identity_copy_sites
from atlas_re.triage import Extractor, is_system_member


def binary_cpio(order, name, data):
    encoded = name.encode() + b'\0'
    size = len(data)
    header = struct.pack(order + '13H', 0o70707, 0, 0, stat.S_IFREG | 0o644, 0, 0, 1, 0,
                         0, 0, len(encoded), size >> 16, size & 0xffff)
    return header + encoded + bytes(len(encoded) % 2) + data + bytes(size % 2)


class PackageEvidenceTests(unittest.TestCase):
    def test_binary_cpio_size_alignment_and_names_in_both_orders(self):
        body = b'X' * 65539
        for order in ('<','>'):
            archive = (binary_cpio(order, '../bad', b'123') + binary_cpio(order, 'disk.bin', body)
                       + binary_cpio(order, 'TRAILER!!!', b''))
            self.assertTrue(cpio_header(archive))
            found = list(binary_cpio_members(archive, 1 << 20))
            self.assertEqual(len(found), 1)
            name, start, size = found[0]
            self.assertEqual((name,archive[start:start+size]), ('disk.bin', body))
            self.assertFalse(list(binary_cpio_members(archive, 10)))
            with self.assertRaises(ValueError):
                list(binary_cpio_members(archive[:start+100], 1 << 20))
        self.assertFalse(cpio_header(b'\xc7\x71' + bytes(60)))

    def test_only_syslinux_boot_assets_are_ancillary(self):
        self.assertTrue(is_system_member('ISOLINUX/bootlogo', 1))
        self.assertTrue(is_system_member('syslinux/text.fnt', 1))
        self.assertFalse(is_system_member('isolinux/controller.bin', 1))
        self.assertFalse(is_system_member('bootlogo', 0))

    def test_embedded_sevenzip_extent_checks_both_crcs(self):
        directory = b'\x01\x00'
        start = struct.pack('<QQI', 4, len(directory), zlib.crc32(directory))
        suite = b'7z\xbc\xaf\x27\x1c\x00\x04' + struct.pack('<I', zlib.crc32(start)) + start + b'data' + directory
        self.assertEqual(sevenzip_extent(b'xx' + suite + b'end', 2), 2 + len(suite))
        for at in (8, 12, len(suite)-1):
            damaged = bytearray(suite)
            damaged[at] ^= 1
            self.assertIsNone(sevenzip_extent(damaged, 0))

    def test_native_stream_check_does_not_require_external_programs(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'controller.bin'
            body = b'target operation\n' * 16
            prefix = bytes(range(1, 38))
            stream = lzma.compress(body, format=lzma.FORMAT_ALONE)
            with patch('atlas_re.triage.command', side_effect=AssertionError('unexpected process')):
                p.write_bytes(prefix + stream[:-1])
                self.assertEqual(len(Extractor(Path(tmp)/'broken', {}).run(p)['artifacts']), 1)
                p.write_bytes(prefix + stream)
                _, child = Extractor(Path(tmp)/'intact', {}).run(p)['artifacts']
                self.assertEqual((child['method'], child['offset']), ('lzma', len(prefix)))
                self.assertEqual(Path(child['path']).read_bytes(), body)

    def test_hynix_nested_tables_and_section_size_mirror(self):
        def table(magic, payload):
            root = bytearray(48)
            root[:8] = magic
            struct.pack_into('<II', root, 12, 1, len(payload))
            return root + payload
        sectors = bytes(range(256)) * 4
        tags = struct.pack('<2I', 0x1234, 0xabcd)
        item = bytearray(48) + sectors + tags
        item[:16] = b'IKSSCHEPFTL_COD\0'
        struct.pack_into('<4I', item, 16, 992, 32, 0x40400000, 1024)

        def wrap(section):
            image = table(b'EKSSCHEP', table(b'PKSSCHEP', section))
            image[36:44] = b'80020C00'
            return image

        image = wrap(item)
        layout = hynix_sections(image)
        self.assertEqual(layout['header_offsets'],[0,48])
        entry, = layout['directory']
        self.assertEqual(entry, dict(member='FTL_COD',header_offset=48,table_offset=92,
                         offset=96,size=len(item),transport_address=0x40400000,sector_count=2,
                         section_word=0, section_group=0, section_id_hex='00'*8, tags_sha256=sha256(tags).hexdigest(),
                         data_offset=144, tags_offset=1168, tag_max=0xabcd, declared_length=992, padding_bytes=32))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'package.bin'
            path.write_bytes(image)
            result = Extractor(Path(tmp) / 'extract', {}).run(path)
            payload, = [r for r in result['artifacts'] if r['method'] == 'hynix_sectors']
            self.assertEqual((payload['offset'], Path(payload['path']).read_bytes()), (144, sectors))
        for malformed in (item[:-1], item[:-8], item+b'X'):
            with self.assertRaisesRegex(ValueError, 'sector'):
                hynix_sections(wrap(malformed))
        self.assertEqual(hynix_sections(wrap(item[:-4] + struct.pack('<I', 0x10000)))
                         ['directory'][0]['tag_max'], 0x10000)
        for at in (16,44,48,48+44,96+16,96+28):
            bad = bytearray(image)
            bad[at] ^= 1
            with self.assertRaises(ValueError):
                hynix_sections(bad)
        self.assertIsNone(hynix_sections(b'PKSSCHEP'))

    def test_queue_field_prologue_requires_valid_flow_destination(self):
        writer = bytes.fromhex('08f50070 6621 4423 0170 4370')
        # Relative Thumb BL at zero targets a PUSH {r4,lr} at 16.
        data = bytes.fromhex('00f006f8') + bytes(12) + bytes.fromhex('10b5 00bf') + writer
        self.assertEqual(list(queue_field_sites(data)),[20])
        self.assertEqual(called_prologues(data,[20]),[16])
        self.assertFalse(called_prologues(bytes(4)+data[4:],[20]))
        for altered in ('08f500706621442301708370','08f500716621442301704370','08f580706621442301704370'):
            self.assertFalse(list(queue_field_sites(bytes.fromhex(altered))))

    def test_identity_copy_addresses_and_call_destination_must_agree(self):
        code = bytes.fromhex('1422 4146 201d 00f02bf8 2822 09a9 04f11800 00f025f8 03a9 04f14000 00f020f8')
        self.assertEqual(list(identity_copy_sites(code)), [(0,4,6,10,14,18,24,28)])
        for pos in (0,10,14,24,30):
            bad = bytearray(code)
            bad[pos] ^= 1
            self.assertFalse(list(identity_copy_sites(bad)))
