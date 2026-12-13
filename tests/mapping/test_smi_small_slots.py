"""Repeated resident callbacks can pin sparse CL1 Thumb overlays."""
import struct
import unittest

from atlas_re.mapping.smi_dispatch import initial_slot, small_slot, sparse_slot
from atlas_re.mapping.smi_slots import compact_slots, overlay_size
from decoders.test_smi_extension import local, put
from mapping.test_smi_overlay import thumb_call

BASE = 0x8000


def cl1_slots():
    data = bytearray(0x114000)
    data[3] = 0xea
    put(data, 0x12c, b'SM1234XT-RrTable')
    for page, tag in enumerate((b' BOOT', b'7 00 BiCS4', b' BOOT1', b' BOOT2', b' ISP', b' NVME', b' SMIVU'), 2):
        put(data, page*0x10000-16, (b'A1234B'+tag).ljust(16))
    put(data, 0x80000, b'0'*16)
    put(data, 0x8fff0, b'0'*16)
    for i, tag in enumerate((b' ISP', b' NVME', b' SMIVU', b' ERRHDL')):
        put(data, 0x93ff0+0x4000*i, (b'A1234B'+tag).ljust(16))
        put(data, 0xb7ff0+0x8000*i, b'B1225A SECBASE '+bytes([48+i]))
    put(data, 0xedff0, b'SM2262SecAPI1010')
    put(data, 0xf0000, b'SM2263AABTA1')
    put(data, 0xf17f0, b'SM2263AABOOTTail')
    put(data, 0xf4790, b'SM2263AAExtTail\0')
    put(data, 0xf4800, b'\xff'*0xb800)
    put(data, 0x100000, b'ISP Rev:')
    put(data, 0x100018, b'CUS-')
    put(data, 0x100024, b'202503120000')
    put(data, 0x110000, bytes(range(256)))
    return data


class CL1FramingTests(unittest.TestCase):
    def test_extend_only_through_a_complete_recognized_suffix(self):
        data = cl1_slots()
        self.assertEqual(overlay_size(b'abc'+data+b'outside', 3), len(data))
        for pos in (0xb7ff0, 0xcffff, 0xedff0, 0xee120, 0xf0000, 0xf17f0,
                    0xf4790, 0xf4800, 0x100004, 0x100018, 0x100024, 0x101abc, 0x110100, 0x113fff):
            bad = data.copy()
            bad[pos] ^= 0x40
            with self.subTest(pos=pos):
                self.assertEqual(overlay_size(b'start'+bad, 5), 0xa0000)
        self.assertEqual(overlay_size(data[:-1], 0), 0xa0000)


def stubs():
    resident = bytearray(4096)
    for i, site in enumerate((0x100, 0x10c, 0x118, 0x12a, 0x13c)):
        linked = i in (2, 3)
        if linked:
            put(resident, site, b'\x80\xb5')
            put(resident, site+14, b'\x00\x20\x02\xbd')
            site += 2
        literal = (0x148-((site+6) & ~3)) // 4
        put(resident, site, bytes((0x12+i, 0x20, literal, 0x49, 0xa1, 0xf8, 0xac, 0)))
        jump = bytearray(thumb_call(site+8, 0x300))
        if not linked:
            jump[3] &= ~0x40
        put(resident, site+8, jump)
    for off in (0x300, 0x400, 0x500):
        put(resident, off, b'\x10\xb5\x10\xbd')
    return resident


def first_page():
    resident = stubs()
    struct.pack_into('<3I', resident, 0x20, BASE, BASE+32, BASE+96)
    body = bytearray(4096)
    a, b, c, d, e = 0x100, 0x10c, 0x118, 0x12a, 0x13c
    table = [0,0,0,a,a,a,0,a,b,b,0,0,0,0,0,0,*([b]*7),c,0,d,d,e,e]
    for i, index in enumerate((10,11,12,13,14,15,0,1,2,6,24)):
        at, target, external = 116+32*i, 0x500+16*i, 0x400+16*i
        table[index] = BASE+at
        put(resident, external, b'\x10\xb5\x10\xbd')
        put(body, at, b'\x10\xb5'+thumb_call(BASE+at+2, external)
            + thumb_call(BASE+at+6, BASE+target)+b'\x10\xbd')
        put(body, target, b'\x10\xb5\x10\xbd')
    struct.pack_into('<29I', body, 0, *[p+1 for p in table])
    return body, resident


class FirstPageTests(unittest.TestCase):
    def test_confirm_initial_boot_page_against_resident_and_in_isolation(self):
        body, resident = first_page()
        inferred = initial_slot(body)
        self.assertEqual(inferred['base'], BASE)
        self.assertEqual(inferred['code_scope'], 'boot_loader')
        self.assertNotIn('linked_bank', inferred)
        placed = initial_slot(body, BASE, resident)
        self.assertEqual(placed['linked_bank']['base'], 0)
        self.assertEqual(placed['seeds'], inferred['seeds'])
        self.assertIsNone(initial_slot(body, BASE+4096, resident))
        for at in (0x20, 0x24, 0x100):
            bad = resident.copy()
            bad[at:at+4] = bytes(4)
            self.assertIsNone(initial_slot(body, BASE, bad))
        for i in range(5):
            put(body, 118+32*i, thumb_call(BASE+118+32*i, 0x400))
        self.assertIsNone(initial_slot(body, BASE, resident))

    def test_reject_shifted_callback_or_few_local_destinations(self):
        body, _ = first_page()
        for at in (4*3, 4*10, 116):
            bad = body.copy()
            bad[at:at+4] = bytes(4)
            self.assertIsNone(initial_slot(bad))
        body[0x500:] = bytes(len(body)-0x500)
        self.assertIsNone(initial_slot(body))


def compact():
    body = bytearray(4096)
    table = [0x100]*8 + [BASE+0x200] + [0x10c]*14 + [0x118, 0x12a, 0x12a, 0x12a, 0x13c, 0x13c]
    struct.pack_into('<29I', body, 0, *[p+1 for p in table])
    put(body, 116, b'\x10\xb5'+thumb_call(BASE+118, 0x400)+b'\x10\xbd')
    put(body, 0x200, b'\x7c\xb5\x04\x46'+thumb_call(BASE+0x204, 0x500)
        + thumb_call(BASE+0x208, 0x400)+b'\x7c\xbd')
    local(body, 0x300, at=0x500)
    return body


def boot(ordinal):
    body = bytearray(4096)
    table = [0x100]*45 + [0x10a]*2 + [BASE+0x280] + list(range(0x410, 0x410+46*8, 8))
    table[ordinal] = BASE+0x200
    struct.pack_into('<94I', body, 0, *[p+1 for p in table])
    put(body, 0x200, b'\xf0\xb5')
    put(body, 0x280, b'\x2d\xe9\xf0\x47\x82\xb0')
    local(body, 0x300, at=0x500)
    return body


class CompactTests(unittest.TestCase):
    def test_require_linked_resident_stubs_and_branch_targets(self):
        body, resident = compact(), stubs()
        proposal = small_slot(body, BASE, resident)
        self.assertEqual(proposal['base'], BASE)
        self.assertEqual(proposal['entry'], BASE+0x200)
        for offset in (0x100, 0x102, 0x107, 0x108, 0x118, 0x126, 0x13c, 0x301, 0x401):
            with self.subTest(offset=offset):
                bad = resident.copy()
                bad[offset] ^= 0x80
                self.assertIsNone(small_slot(body, BASE, bad))
        self.assertIsNone(small_slot(body, BASE+4096, resident))
        put(body, 0x208, b'\x7c\xbd')
        self.assertIsNone(small_slot(body, BASE, resident))

    def test_require_one_placement_without_a_peer(self):
        for body, loader, offsets in ((compact(), False, [0, 32, 116, 118, 0x200, 0x204]),
                                     (boot(0), True, [0, 8, 4*45, 4*47, 0x200, 0x280]),
                                     (boot(1), True, [4, 8, 4*45, 4*47, 0x200, 0x280])):
            proposal = sparse_slot(body)
            self.assertEqual(proposal['base'], BASE)
            self.assertEqual(proposal.get('code_scope') == 'boot_loader', loader)
            for offset in offsets:
                with self.subTest(loader=loader, offset=offset):
                    bad = body.copy()
                    bad[offset:offset+4] = bytes(4)
                    self.assertIsNone(sparse_slot(bad))
            twin = body.copy()
            if not loader:
                # The second prologue must also lead to a lower valid address.
                put(body, 118, thumb_call(BASE+118, 0x1400))
            self.assertIsNone(sparse_slot(body + twin))
            self.assertIsNone(sparse_slot(body[:0x600]))

    def test_spacer_and_revision_matched_footers(self):
        stride, end = 0x4000, 0x8000
        stop = end+2*stride
        buf = bytearray(stop+2*stride)
        buf[3] = 0xea
        put(buf, 0x134-8, b'SM1234XT-RrTable')
        for off, tag in ((end, b'A1234B BOOT'), (end+stride, b'A1234B7 00 BiCS4'),
                         (stop, b'A1234B NVME')):
            put(buf, off-16, tag.ljust(16))
        put(buf, stop, b'0'*16)
        put(buf, stop+stride-16, b'0'*16)
        starts = [stop+stride+i*4096 for i in range(4)]
        for off, tag in zip(starts, (b'ISP', b'NVME', b'SMIVU', b'ERRHDL')):
            put(buf, off+4096-16, (b'A1234B '+tag).ljust(16))
        self.assertEqual(compact_slots(buf, end, stride, stop), starts)
        self.assertEqual(overlay_size(b'pre'+buf+b'post', 3), len(buf))
        self.assertEqual(overlay_size(buf[:-1], 0), stop)
        for pos in (stop, stop+stride-1, starts[2]-16, -1):
            bad = buf.copy()
            bad[pos] ^= 1
            self.assertEqual(overlay_size(bad, 0), stop)
