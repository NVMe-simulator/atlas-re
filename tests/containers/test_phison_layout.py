import struct
import unittest

from atlas_re.dossier.artifacts import verify_records
from atlas_re.containers.phison_layout import block_crc, phison_layout


SECTOR = 512
MAGIC = b'CODE BLOCK\x55\xaa\xaa\x55\x00\xff'


def serial_crc(data):
    """Direct bit-by-bit implementation independent of zlib and the reader."""
    reg = 0
    for byte in data:
        for i in range(8):
            high = (reg >> 31) ^ (byte >> i & 1)
            reg = reg << 1 & 0xffffffff
            if high:
                reg ^= 0x04c11db7
    return reg


def seal(block):
    """Build the synthetic descriptor and, where present, its header checksum."""
    struct.pack_into('<I', block, 0x9c, 0)
    struct.pack_into('<I', block, 0x9c, serial_crc(block[0x80:512]))
    struct.pack_into('<I', block, 0x2c, 0)
    if not block[0x2b]:
        struct.pack_into('<I', block, 0x2c, serial_crc(block[:512]))
    return block


def header(version, member, marker, tag, sectors, count, trailer=False):
    buf = bytearray(SECTOR)
    buf[:16] = MAGIC
    buf[16:20] = version
    buf[20:24] = bytes.fromhex('0000050d' if version in (b'M003', b'P003') else '00000513')
    buf[24:30] = b'PS5025' if version == b'P003' else b'PS5027'
    buf[0x2b] = int(trailer)
    buf[0x80:0x90] = member.ljust(16, b'\0')
    buf[0x90:0x94] = marker + b'000'
    buf[0x94:0x96] = tag
    struct.pack_into('<I', buf, 0x98, sectors)
    struct.pack_into('<HH', buf, 0xa0, 1, count)
    return buf


def parts(version, name, tag, counts, trailer=False):
    buf = header(version, name, b'p', tag, 1+sum(counts), len(counts), trailer)
    for index, count in enumerate(counts):
        struct.pack_into('<H', buf, 0x100+2*index, count)
        buf.extend(bytes([0x40+index]) * count * SECTOR)
    if trailer:
        buf.extend(b'T' * (5*SECTOR))
    return seal(buf)


def members(version, name, tag, children, trailer=False):
    sectors = 1 + sum(len(child)//SECTOR for _, _, child in children)
    buf = header(version, name, b'm', tag, sectors, len(children), trailer)
    for index, (member, type_id, child) in enumerate(children):
        struct.pack_into('<16sIII4s', buf, 0x100+32*index, member, len(buf)//SECTOR,
                         len(child)//SECTOR, serial_crc(child) if child[:16] == MAGIC else 0, type_id)
        buf.extend(child)
    if trailer:
        buf.extend(b'T' * (5*SECTOR))
    return seal(buf)


def p003():
    inner = parts(b'P003', b'BANK', b'\xff\0', [2, 3], trailer=True)
    inner[SECTOR:SECTOR+16] = MAGIC
    group = members(b'P003', b'OS', b'OF', [(b'BANK', b'\xff\0\1\0', inner)])
    config = parts(b'P003', b'PARAM', b'IC', [1])
    return members(b'P003', b'UPDATE', b'CZ', [(b'OS', b'OF', group), (b'PARAM', b'IC', config)],
                   trailer=True)


def m003():
    config = parts(b'P006', b'PARAM', b'BC', [1])
    group = members(b'P00A', b'OS', b'OF', [(bytes(range(16)), b'GB', b'X' * (2*SECTOR))])
    buf = bytearray(24 * SECTOR)
    buf[:30] = header(b'M003', b'', b'm', b'CZ', 0, 0)[:30]
    buf[0xae:0xb2] = (18*SECTOR).to_bytes(4, 'big')
    for ordinal, sector in enumerate((1, 9), start=1):
        package = members(b'P00A', b'UPDATE', b'CZ', [(b'PARAM', b'BC', config), (b'OS', b'OF', group)])
        package[0xfb] = ordinal
        struct.pack_into('<I', package, 0xfc, ordinal*8*SECTOR)
        start = sector * SECTOR
        buf[start:start+len(package)] = package
    return buf


def r001():
    def make(kind, label, role, count, size):
        data = header(kind, label, role[:1], role[1:], size, count, kind == b'R001')
        data[20:30] = (b'\0\0\5\x0b' if data[43] else b'\0\0\5\x0d') + b'PS5031'
        return data

    def add(data, index, label, tag, body):
        struct.pack_into('<16sIII4s', data, 256+32*index, label, len(data)//SECTOR, len(body)//SECTOR,
                         serial_crc(body), tag)
        data.extend(body)

    ident = b'TEST1234\x03\0\0\x02'
    root = make(b'R001', ident, b'mCZ', 5, 0)
    root[0xf0:0xf8] = b'12345678'
    for i, tag in enumerate((b'IC', b'BC', b'IM', b'BM')):
        name = b'EV'+tag+b'TEST0000-001'
        raw = bytes([i])*SECTOR
        h = make(b'F001' if i < 2 else b'R001', name, b'p'+tag, 1, 2)
        struct.pack_into('<IH', h, 0xfc, serial_crc(raw), 1)
        child = seal(h)+raw
        if i >= 2:
            child += b'R001'+bytes(5*SECTOR-4)
        add(root, i, name, tag, child)
    outer = make(b'F001', b'EVOF'+ident, b'mOF', 3, 4)
    for i, tag in enumerate((b'FW', b'BL', b'KS')):
        add(outer, i, b'EV'+tag+ident, tag, bytes([i+4])*SECTOR)
    add(root, 4, b'EVOF'+ident, b'OF\1', outer)
    struct.pack_into('<I', root, 0x98, len(root)//SECTOR)
    root += bytes(9*SECTOR)
    root[-96:-83] = b'SsdBinTagNVMe'
    root[-40:-24] = b'TEST123 12345678'
    return root


class PhisonLayoutTests(unittest.TestCase):
    def test_r001_keeps_three_raw_spans_separate_from_configurations(self):
        data = r001()
        layout = phison_layout(data)
        self.assert_partition(data, layout)
        self.assertEqual(layout['checks'], dict(descriptor_crc_count=2, header_crc_count=2,
                                               member_crc_count=4, payload_crc_count=4))
        parts = [r for r in layout['regions'] if r['kind'] == 'payload']
        self.assertEqual([r['member'] for r in parts[-3:]], ['EVFWTEST1234', 'EVBLTEST1234', 'EVKSTEST1234'])
        self.assertEqual([data[r['offset']] for r in parts], list(range(7)))
        self.assertEqual([r['offset'] for r in layout['regions'] if r['kind']=='trailer'],
                         [7*SECTOR, 14*SECTOR, 23*SECTOR])
        block = layout['header_offsets'][-1]
        for at in (0x98, 0x118, 0x19e, 2*SECTOR, 7*SECTOR, block+0x98, block+0x10e,
                   block+0x130, block+0x15c, -1024, -96, -40, -32):
            bad = data.copy()
            bad[at] ^= 1
            with self.subTest(at=at), self.assertRaises(ValueError):
                phison_layout(bad)

    def test_crc_order_and_distinct_scopes(self):
        for data in (b'123456789', bytes(range(256)), b'\x01', b'\x80', bytes(512)):
            self.assertEqual(block_crc(data), serial_crc(data))
        image = p003()
        layout = phison_layout(image)
        self.assertEqual(layout['checks'], dict(descriptor_crc_count=4, header_crc_count=2,
                                               member_crc_count=3, payload_crc_count=0))
        for row in layout['directory']:
            pos = row['table_offset'] + 24
            self.assertEqual(row['phison_crc32'], f'{int.from_bytes(image[pos:pos+4], "little"):08x}')
        for pos, failed in ((0x9c, 'descriptor'), (0x1f0, 'descriptor'),
                            (SECTOR+0x70, 'header'), (SECTOR+0x2c, 'header'),
                            (2*SECTOR+0xc0, 'descriptor'), (3*SECTOR+17, 'member'),
                            (8*SECTOR+32, 'member')):
            damaged = image.copy()
            damaged[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, failed+' CRC mismatch'):
                phison_layout(damaged)
        # An absent reference must not silently turn off the whole check.
        image[SECTOR+0x2c:SECTOR+0x30] = bytes(4)
        with self.assertRaisesRegex(ValueError, 'header CRC mismatch'):
            phison_layout(image)

    @staticmethod
    def p502_root():
        pair = members(b'P022', b'XXOF0123456789AB', b'OF', [
            (b'XXFW0123456789AB', b'FW', b'F' * 3 * SECTOR),
            (b'XXBL0123456789AB', b'BL', b'B' * SECTOR)])
        pair[20:30] = bytes.fromhex('0000050d') + b'PS5031'
        seal(pair)
        pair += bytes(8 * SECTOR)
        package = members(b'P502', b'UPDATE', b'CZ', [(b'XXOF0123456789AB', b'OF', pair)])
        package[20:30] = bytes.fromhex('00000530') + b'PS5031'
        package[0x2b] = 1
        return seal(package)

    def test_p502_raw_fw_and_bl_have_separate_trailers_and_names(self):
        package = self.p502_root()
        tail = bytearray(9 * SECTOR)
        tail[:4] = b'P502'
        tail[0xc04:0xc0a] = b'PHISON'
        package += tail
        layout = phison_layout(package)
        self.assert_partition(package, layout)
        self.assertEqual([(r['kind'], r['size']//SECTOR) for r in layout['regions']],
                         [('header', 1), ('header', 1), ('payload', 3), ('payload', 1),
                          ('trailer', 8), ('trailer', 9)])
        for at in (0x2b, SECTOR+0x98, SECTOR+0x102, SECTOR+0x13c, -len(tail), -len(tail)+0xc04):
            bad = package.copy()
            bad[at] ^= 1
            with self.subTest(at=at), self.assertRaises(ValueError):
                phison_layout(bad)

    def test_p502_context_key_and_entire_prefix_are_checked(self):
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
        from atlas_re.common import IntegrityError
        from atlas_re.decoders import builtins
        from atlas_re.decoders.framing import embedded_updates
        from atlas_re.containers.signed_ranges import check_rows, phison_ranges

        key = MLDSA87PrivateKey.generate()
        package = self.p502_root()
        pos = len(package)
        tail = bytearray(0x3000)
        tail[:4] = b'P502'
        tail[8:0xa28] = key.public_key().public_bytes_raw()
        struct.pack_into('<I6s', tail, 0xc00, 6, b'PHISON')
        tail[0xe00:0x2013] = key.sign(bytes(package+tail[:0xe00]), b'PHISON')
        package += tail
        layout = phison_layout(package)
        row, = phison_ranges(package, layout)
        self.assertEqual((row['algorithm'], row['key_offset'], row['size'], row['signature_context']),
                         ('ML-DSA-87', pos+8, pos+0xe00, 'PHISON'))
        record = dict(container='phison_code_blocks', signed_ranges=[row], size=len(package))
        check_rows(record)
        for field in ('key_size', 'size', 'signature_context', 'signature_offset', 'signature_size'):
            changed = dict(row)
            changed[field] = 'OTHER' if field == 'signature_context' else changed[field]+1
            self.assertRaises(ValueError, check_rows, dict(record, signed_ranges=[changed]))
        for at in (0x30, pos-8, pos+8, pos+0xc00, pos+0xc04, pos+0xe00, pos+0x2012, len(package)-1):
            bad = package.copy()
            bad[at] ^= 1
            with self.subTest(at=at), self.assertRaises(IntegrityError):
                phison_ranges(bad, layout)
        raw = bytes(package)
        self.assertEqual(embedded_updates(b'abc'+raw+b'z', builtins()), [(3, len(raw)+3)])

    def test_single_code_block_requires_length_id_table_and_trailer(self):
        from atlas_re.containers.package_layout import vendor_envelope
        for controller, version, field, sectors in [
                (b'PS5019', b'M006\x00\x00\x03\x01', 0x92, 3),
                (b'PS5021', b'M007\x00\x00\x03\x01', 0x92, 3),
                (b'PS5921', b'M003\x00\x00\x05\x0d', 0xae, 5)]:
            data = bytearray((1+10+sectors)*512)
            data[:30] = MAGIC+version+controller
            data[field:field+4] = (10*512).to_bytes(4, 'big')
            data[512:514] = b'ID'
            struct.pack_into('<256H', data, 0x600, *range(256))
            if sectors == 5:
                data[11*512:11*512+4] = b'P000'
            self.assertEqual(vendor_envelope(data), ('phison_code_blocks', [0]))
            layout = phison_layout(data)
            self.assert_partition(data, layout)
            self.assertEqual([r['size'] for r in layout['regions']], [512, 5120, 512*sectors])
            for off in (field, 512, 0x600, 11*512 if sectors == 5 else -1):
                bad = data.copy()
                bad[off] ^= 1
                with self.subTest(controller=controller, off=off), self.assertRaises(ValueError):
                    phison_layout(bad)

    def test_p007_flagged_gb_and_dense_zero_padding(self):
        label = struct.pack('<6HI', 1, 2, 3, 4, 5, 15, 0)
        group = members(b'P007', b'OS', b'OF', [(label, b'GB', b'Z'*(21*SECTOR))])
        group[20:24] = bytes.fromhex('0000050d')
        image = members(b'P007', b'UPDATE', b'CZ', [(b'OS', b'OF', seal(group))], trailer=True)
        image[20:24] = bytes.fromhex('0000050d')
        image[-5*SECTOR:-5*SECTOR+4] = b'P007'
        image += bytes(3*SECTOR)
        layout = phison_layout(image)
        self.assert_partition(image, layout)
        self.assertEqual(layout['regions'][-1]['kind'], 'gap')
        self.assertEqual(layout['directory'][-1]['gb_sector_counts'], [1,2,3,4,5])
        image[-1] = 1
        with self.assertRaises(ValueError):
            phison_layout(image)

    def assert_partition(self, image, layout):
        end = 0
        for region in layout['regions']:
            self.assertEqual(region['offset'], end)
            self.assertGreater(region['size'], 0)
            end += region['size']
        self.assertEqual(end, len(image))

    def test_p003_recursive_members_parts_and_trailers(self):
        image = p003()
        layout = phison_layout(image)
        self.assert_partition(image, layout)
        self.assertEqual(layout['controller'], 'PS5025')
        self.assertEqual(layout['header_offsets'], [n*SECTOR for n in (0, 1, 2, 13)])
        self.assertEqual([row['member'] for row in layout['directory']], ['OS', 'PARAM', 'BANK'])
        spans = [(r['kind'], r['offset']//SECTOR, r['size']//SECTOR) for r in layout['regions']]
        self.assertEqual(spans, [('header', 0, 1), ('header', 1, 1), ('header', 2, 1),
                                 ('payload', 3, 2), ('payload', 5, 3), ('trailer', 8, 5),
                                 ('header', 13, 1), ('payload', 14, 1), ('trailer', 15, 5)])

    def test_m003_group_links_keep_gaps_and_trailer_separate(self):
        image = m003()
        layout = phison_layout(image)
        self.assert_partition(image, layout)
        self.assertEqual(layout['controller'], 'PS5027')
        self.assertEqual(layout['header_offsets'], [n*SECTOR for n in (0, 1, 2, 4, 9, 10, 12)])
        spans = [(r['kind'], r['offset']//SECTOR, r['size']//SECTOR) for r in layout['regions']
                 if r['kind'] in ('gap', 'trailer') or r.get('member') == 'GB']
        self.assertEqual(spans, [('payload', 5, 2), ('gap', 7, 2), ('payload', 13, 2),
                                 ('gap', 15, 4), ('trailer', 19, 5)])

    def test_optional_gb_accounting_is_not_a_bank_map(self):
        def fixture(words, total, extra):
            label = struct.pack('<6H4s', *words, total, b'abcd')
            gb = b'X' * (SECTOR * (sum(words) + extra))
            group = members(b'P00A', b'OS', b'OF', [(label, b'GB', gb)])
            return members(b'P00A', b'UPDATE', b'CZ', [(b'OS', b'OF', group)])

        for words, total, extra, match in [([1, 2, 3, 4, 5], 15, 6, True),
                                          ([1, 2, 3, 4, 5], 16, 6, False),
                                          ([1, 2, 3, 4, 5], 15, 5, False),
                                          ([0, 3, 3, 4, 5], 15, 6, False)]:
            with self.subTest(words=words, total=total, extra=extra):
                layout = phison_layout(fixture(words, total, extra))
                row, = (r for r in layout['directory'] if r['member'] == 'GB')
                if match:
                    self.assertEqual(row['gb_sector_counts'], words)
                    self.assertEqual(row['gb_sector_total'], total)
                else:
                    self.assertNotIn('gb_sector_counts', row)
                    self.assertNotIn('gb_sector_total', row)
                self.assertEqual(len([s for s in layout['regions'] if s['kind']=='payload']), 1)

    def test_detached_gb_accounting_rejects_inconsistent_metadata(self):
        entry = dict(offset=512, size=21*512, table_offset=256, member='GB', type_hex='47420000',
                     gb_sector_counts=[1, 2, 3, 4, 5], gb_sector_total=15)
        row = dict(id='m000', parent=None, method='input', name='sample', sha256='0'*64,
                   size=22*512, location={'kind':'input'}, role='unknown', status='container',
                   container='phison_code_blocks', transport_metadata={'controller':'PS5027'})
        def check(**changes):
            verify_records([dict(row, directory=[dict(entry, **changes)])], {}, row['sha256'])
        check()
        from atlas_re.representation import targets
        child = dict(id='m001', parent='m000', method='after_block_header', name='part.bin', sha256='1'*64,
                     status='opaque', size=entry['size'], location={'parent_file_offset':512})
        parent = dict(row, directory=[entry], transport_regions=[dict(entry, kind='payload')])
        target, = targets([parent, child])
        self.assertEqual(target['gb_layout']['status'], 'hypothesis')
        self.assertEqual(target['gb_layout']['parts'], [dict(offset=a*512, size=b*512)
                                                        for a, b in zip([1, 2, 4, 7, 11], range(1,6))])
        parent['transport_metadata'] = dict(controller='PS5029')
        self.assertNotIn('gb_layout', targets([parent, child])[0])
        for change in (dict(gb_sector_counts=[True,2,3,4,5]), dict(gb_sector_total=16),
                       dict(table_offset=500), dict(size=20*512), dict(member='OF'),
                       dict(gb_sector_counts=[1,2,3,4,4,1])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(**change)

    def test_m007_p006_outer_and_inner_tails_are_separate(self):
        label=struct.pack('<6HI',1,2,3,4,5,15,0)
        group=members(b'P006',b'OS',b'OF',[(label,b'GB',b'Z'*(21*SECTOR))])
        group[20:24] = bytes.fromhex('0000050d')
        inner=members(b'P006',b'UPDATE',b'CZ',[(b'OS',b'OF',seal(group))],trailer=True)
        inner[20:24] = bytes.fromhex('0000050d')
        inner[-5*SECTOR:-5*SECTOR+4]=b'P006'
        hdr=header(b'M007',b'',b'm',b'CZ',1,0,trailer=True)
        hdr[20:24]=bytes.fromhex('0000030d')
        hdr[0xae:0xb2]=(len(inner)+SECTOR).to_bytes(4,'big')
        image=hdr+inner+bytes(SECTOR)+b'M007'+bytes(5*SECTOR-4)
        layout=phison_layout(image); self.assert_partition(image, layout)
        gb,=(r for r in layout['directory'] if r['member']=='GB')
        self.assertEqual(gb['gb_sector_counts'],[1,2,3,4,5])
        self.assertEqual([r['size'] for r in layout['regions'] if r['kind']=='trailer'],[2560,2560])
        for pos in (0x2b,0xae,SECTOR+0x2b,2*SECTOR+23,len(image)-5*SECTOR,
                    len(image)-6*SECTOR,len(image)-11*SECTOR):
            bad=image[:];bad[pos]^=1
            with self.subTest(pos=pos), self.assertRaises(ValueError):phison_layout(bad)

    def test_unrelated_and_unsupported_layout(self):
        self.assertIsNone(phison_layout(b''))
        self.assertIsNone(phison_layout(MAGIC + bytes(500)))
        with self.assertRaisesRegex(ValueError, 'stand-alone Phison body CRC'):
            phison_layout(parts(b'P003', b'PARAM', b'IC', [1]))
        image = p003()
        image[24:30] = b'PS0000'
        self.assertIsNone(phison_layout(image))

    def test_isolated_part_still_validates_checksums_and_exact_size(self):
        from atlas_re.containers.package_layout import vendor_envelope
        image = parts(b'P003', b'PARAM', b'IC', [2, 1])
        struct.pack_into('<I', image, 0xfc, serial_crc(image[512:]))
        seal(image)
        self.assertEqual(vendor_envelope(image), ('phison_code_blocks', [0]))
        layout = phison_layout(image)
        self.assertEqual(layout['checks'], dict(descriptor_crc_count=1, header_crc_count=1,
                                               member_crc_count=0, payload_crc_count=1))
        self.assertEqual([r['size'] for r in layout['regions']], [512, 1024, 512])
        for off in (0x78, 0xaa, 0xfc, 0x100, -1):
            bad = image.copy()
            bad[off] ^= 1
            with self.subTest(off=off), self.assertRaises(ValueError):
                phison_layout(bad)
        with self.assertRaises(ValueError):
            phison_layout(image+bytes(512))
        group = p003()[SECTOR:13*SECTOR]
        self.assertEqual(phison_layout(group)['checks']['member_crc_count'], 1)

    def test_recognized_p003_requires_entire_consistent_tree(self):
        # Child offsets and tags, nested header identity, count and length of
        # parts, and the five-sector suffix independently constrain the layout.
        for offset, new_value in [(0x130, 1), (0x11c, ord('X')), (SECTOR+0x80, ord('X')),
                                  (2*SECTOR+0xa2, 129), (2*SECTOR+0x100, 1), (2*SECTOR+0x2b, 0),
                                  (0x98, 1), (0xa0, 2), (0xa2, 9)]:
            with self.subTest(offset=offset):
                image = p003()
                image[offset] = new_value
                with self.assertRaises(ValueError):
                    phison_layout(image)
        for bad in (p003()[:32], p003()[:-SECTOR], p003()[:-1]):
            with self.assertRaises(ValueError):
                phison_layout(bad)

    def test_m003_link_sequence_raw_type_and_gap_validation(self):
        for offset, new_value in [(0xae, 0x40), (SECTOR+0xfe, 0xff), (9*SECTOR+0xfb, 1),
                                  (4*SECTOR+0x11c, ord('X')), (8*SECTOR, 7), (15*SECTOR, 7)]:
            with self.subTest(offset=offset):
                image = m003()
                image[offset] = new_value
                with self.assertRaises(ValueError):
                    phison_layout(image)
