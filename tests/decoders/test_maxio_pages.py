"""Independent ARM encodings in a small V001 directory, with no vendor bytes."""
import io
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

from atlas_re.dossier.artifacts import verify_artifact_bytes
from atlas_re.common import digest
from atlas_re.decoders.maxio import PAGE, archived, linked
from atlas_re.mapping.literal_pools import literal_bank
from atlas_re.triage import Extractor
from mapping.test_smi_overlay import thumb_call, word


BASE = 0x20000
PUSH_RETURN = bytes.fromhex('10b510bd')


def make_pair():
    peer = bytearray(1 << 16)
    peer[:32] = bytes.fromhex('18f09fe5')*8
    for i in range(8):
        word(peer, 32+4*i, 0x100+i*4)
        peer[0x100+i*4:0x104+i*4] = bytes.fromhex('10402de9')
    page = bytearray(PAGE)
    page[:4] = b'B00\0'
    for i in range(12):
        at, target = 0x200+4*i, 0x400+8*i
        peer[at:at+4] = thumb_call(at, BASE+target)
        peer[target:target+4] = PUSH_RETURN
        word(peer, 0x600+4*i, target+1)
        page[at:at+4] = thumb_call(BASE+at, target)
        page[target:target+4] = PUSH_RETURN
    return bytes(peer), bytes(page)


def package():
    peer, page = make_pair()
    slots = page + b'B01\0' + page[4:]
    image = bytearray(4096)
    image[:16] = b'MAS09_FWTAG_V001'
    word(image, 18, 3)
    word(image, 0x420, 3)
    first = 0
    for i, (va, body) in enumerate(((0, peer), (BASE, page), (BASE, slots))):
        end = first+len(body)//PAGE
        struct.pack_into('<HHIII', image, 0x70+16*i, first, end-1, len(body), va, len(image))
        struct.pack_into('<II', image, 0x430+8*i, va, len(body))
        image.extend(body)
        first = end
    return bytes(image)


def extract(raw, root):
    (root/'sample').write_bytes(raw)
    result = Extractor(root/'work', {}).run(root/'sample')
    verify_artifact_bytes(result, digest(raw))
    return result


class MaxioPageTests(unittest.TestCase):
    def test_primary_and_repeated_pages_share_a_va(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = extract(package(), Path(tmp))
        modules = result['modules']
        self.assertEqual([m['analysis']['candidates'][0]['base'] for m in modules], [0, BASE, BASE])
        self.assertEqual([m['method'] for m in modules], ['fwtag_section', 'fwtag_section', 'format_bank'])
        self.assertEqual((modules[2]['offset'], modules[2]['size']), (PAGE, PAGE))
        self.assertIn('incoming', modules[2]['analysis']['candidates'][0]['reason'])

    def test_slot_mirror_and_numbering_are_independent_requirements(self):
        for off in (-PAGE*2+10, -PAGE+2):
            raw = bytearray(package())
            raw[off] ^= 1
            with self.subTest(off=off), tempfile.TemporaryDirectory() as tmp:
                result = extract(bytes(raw), Path(tmp))
                self.assertEqual(len(result['modules']), 2)

    def test_calls_both_ways_and_their_mode_must_agree(self):
        peer, page = make_pair()
        self.assertEqual(archived(peer, page)['base'], BASE)
        self.assertIsNone(linked(page, BASE+PAGE, peer, 0))
        damaged = bytearray(page)
        damaged[0x200:0x230] = bytes(48)
        self.assertIsNone(archived(peer, bytes(damaged)))
        for i in range(12):
            word(damaged, 0x200+i*4, 0xeb000000 | ((-BASE+0x200+4*i-8)//4 & 0xffffff))
        self.assertIsNone(archived(peer, bytes(damaged)))

    def test_anonymous_siblings_recheck_peer_address(self):
        peer, page = make_pair()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as archive:
            archive.writestr('1', page)
            archive.writestr('2', peer)
            archive.writestr('3', b'B01\0'+page[4:])
        with tempfile.TemporaryDirectory() as tmp:
            raw = buffer.getvalue()
            result = extract(raw, Path(tmp))
            slots = [m for m in result['modules'] if m.get('transport_metadata', {}).get('address_peer')]
            self.assertEqual(len(slots), 2)
            slots[1]['analysis']['candidates'][0]['base'] += PAGE
            with self.assertRaisesRegex(ValueError, 'sibling ARM'):
                verify_artifact_bytes(result, digest(raw))

    def test_local_callbacks_do_not_hide_independent_cross_bank_calls(self):
        from atlas_re.mapping.callbacks import callback_bank
        peer, body = make_pair()
        page = bytearray(body)
        for i in range(12):
            at, target = 0x300+4*i, 0x400+8*i
            page[at:at+4] = thumb_call(at, target)
            word(page, 0x600+4*i, BASE+target+1)
        self.assertEqual(callback_bank(bytes(page))['base'], BASE)
        for bias in (BASE, BASE+PAGE):
            for i in range(12):
                word(page, 0x600+4*i, bias+0x400+8*i+1)
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, 'w') as archive:
                archive.writestr('1', page)
                archive.writestr('2', peer)
            with tempfile.TemporaryDirectory() as tmp:
                result = extract(buffer.getvalue(), Path(tmp))
                candidate = result['artifacts'][1]['analysis']['candidates'][0]
                self.assertEqual(candidate['base'], bias)
                self.assertEqual('linked_bank' in candidate, bias == BASE)

    def test_detached_service_uses_its_own_extent_and_a_unique_verified_resident(self):
        from decoders.test_ymtc import vectors
        from atlas_re.decoders.maxio import archived_service
        image, rows = vectors(True)
        boot, resident = image[:4096], image[4096:]
        resident.extend(bytes(65536 - len(resident)))
        base = rows[1]['transport_address']
        struct.pack_into('<3I', boot, 140, 0xf57ff04f, 0xee010f10, 0xf57ff06f)
        for i in range(12):
            entry, call = 1536 + i*16, 1024 + i*4
            word(resident, entry, 0xe92d4030)
            word(resident, call, 0xeb000000 | ((entry-call-8)//4))
            word(resident, 256+4*i, base+entry)
        service = bytearray(0x8000)
        origin = base-0x20000
        service[0x20:0x24] = thumb_call(0x20, 0x500)
        service[0x40:0x48] = bytes.fromhex('204b214a21492248')
        service[0x48:0x4c] = thumb_call(0x48, 0x500)
        struct.pack_into('<3I', service, 0xc4, len(service), origin+len(service), origin)
        for i in range(40):
            at, target, external = 0x100+i*4, 0x500+i*8, 0x1000+i*8
            service[at:at+4] = thumb_call(at, target)
            service[target:target+4] = PUSH_RETURN
            resident[external:external+4] = PUSH_RETURN
            service[at+256:at+260] = thumb_call(origin+at+256, base+external)
        candidate = archived_service(bytes(resident), bytes(service))
        self.assertEqual(candidate['base'], origin)
        self.assertEqual(candidate['linked_bank'], dict(base=base, sha256=digest(resident)))
        for pos in (0x20, 0xc8, 0x200):
            bad = service.copy()
            bad[pos:pos+128] = bytes(128)
            self.assertIsNone(archived_service(bytes(resident), bytes(bad)))
        for include_reset in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, 'w') as archive:
                    archive.writestr('1', service)
                    archive.writestr('2', resident)
                    if include_reset:
                        archive.writestr('3', boot)
                result = extract(buf.getvalue(), Path(tmp))
                selected = result['artifacts'][1]['analysis']['candidates'][0]
                self.assertEqual(selected['base'], origin)
                self.assertEqual('linked_bank' in selected, include_reset)
                if include_reset:
                    self.assertEqual(result['artifacts'][1]['transport_metadata']['address_peer'], 'm002')
                    selected['linked_bank']['base'] += 4
                    with self.assertRaisesRegex(ValueError, 'sibling ARM'):
                        verify_artifact_bytes(result, digest(buf.getvalue()))

    def test_claimed_size_and_two_call_sites(self):
        body = bytearray(4096)
        body[0x20:0x24] = thumb_call(0x20, 0x500)
        body[0x40:0x48] = bytes.fromhex('204b214a21492248')
        body[0x48:0x4c] = thumb_call(0x48, 0x500)
        struct.pack_into('<3I', body, 0xc4, 4096, BASE+4096, BASE)
        for i in range(16):
            p, target = 0x100+i*4, 0x500+i*8
            body[p:p+4] = thumb_call(p, target)
            body[target:target+4] = PUSH_RETURN
        self.assertEqual(literal_bank(body)['base'], BASE)
        for off in (0x20, 0x42, 0xc4, 0xc8, 0xcc):
            damaged = body.copy()
            damaged[off] ^= 1
            self.assertIsNone(literal_bank(damaged))
