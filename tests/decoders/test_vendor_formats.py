"""Synthetic bank fixtures. No downloaded image or Ghidra session required."""
from pathlib import Path
import struct
import tempfile
import unittest

from atlas_re.dossier.artifacts import artifact_coverage, artifact_records, verify_artifact_bytes, verify_records
from atlas_re.common import digest
from atlas_re.decoders import Bank, Layout, builtins
from atlas_re.decoders.api import swap32
from atlas_re.decoders.hiur import HIUR
from atlas_re.decoders.micron import MICRON_WORD_SUM
from atlas_re.decoders.nvm import NVM_RECORDS
from atlas_re.decoders.smi import SMI_DUAL
from atlas_re.mapping.load_map import normalize
from atlas_re.triage import Extractor
from mapping.test_smi_overlay import arm_branch, thumb_call, word


def vectors(base=0, *, nvm=False):
    data = bytearray(1024)
    reserved = 0xe320f000 if nvm else 0xeafffffe
    struct.pack_into('<8I', data, 0, *([0xe59ff018]*5), reserved, 0xe59ff014, 0xe59ff014)
    targets = [60, 101, 112, 128, 144, 160, 176]
    struct.pack_into('<7I', data, 32, *(base + t for t in targets))
    if nvm:
        struct.pack_into('<4I', data, 60, 0xeb000008, 0xe321f0d1, 0, 0xe321f0d2)
    else:
        data[60:64] = bytes.fromhex('3c0f19ee')
    for i in range(6):
        word(data, 256+i*4, base+321+i*8)
        word(data, 320+i*8, 0xbd10b510)
    return data


def micron():
    data = bytearray(0x570)
    sections = [(5, vectors(0xffff0000)), (3, vectors()), (16, b''), (17, bytes(32))]
    for i, (tag, body) in enumerate(sections):
        checksum = -sum(w for w, in struct.iter_unpack('<I', body)) & 0xffffffff
        struct.pack_into('<8I', data, 48+i*32, len(data), len(body), tag, 0, 0, 0, 0, checksum)
        data += body
    data += b'\xa5'*48
    word(data, 12, len(data))
    word(data, 16, len(sections))
    word(data, 20, sum(1 << tag for tag, _ in sections))
    word(data, 24, 0x16)
    return data


def boot_record(kind, body, base=0):
    header = bytearray(struct.pack('<8I', kind, len(body)+1, len(body), 32, base, base, 0, 0))
    header[-1] = sum(header) & 255
    return header + body + bytes([sum(body) & 255])


def nvm(*, good=True):
    data = bytearray(4096)
    data[:8] = b'nvm\0\x00\x04\x00\x00'
    data[40:44] = b'RSA2'
    data += boot_record(0x5a, vectors(nvm=True), 0x100000)
    data += bytes(-len(data) % 512)
    local, high = vectors(nvm=True), bytearray(512)
    base = 0x400000
    for i in range(6):
        struct.pack_into('<2I', high, i*8, 0xe51ff004, 321+8*i if good else 1)
        word(high, 160+i*8, 0xbd10b510)
        word(local, 512+i*4, base+161+i*8)
    return data + boot_record(0x99, local) + boot_record(0x99, bytes(128), 0x80000) + boot_record(0x99, high, base)


def sm2508():
    size = 0x20000
    image = bytearray(2*size)
    tag = b'SM2508AC20260101'
    image[size-16:size] = image[-16:] = tag
    for i, target in enumerate([256, 96, 100, 104, 108, 20, 320, 112, 32]):
        word(image, i*4, arm_branch(i*4, target))
    word(image, 36, 320)
    struct.pack_into('<3I', image, 256, 0xe1a0000e, 0xe3a01000, 0xe3a02000)
    struct.pack_into('<2I', image, 320, 0xe24ee004, 0xe92d57ff)
    for i in range(18):
        entry = 512 + 8*i
        word(image, entry, 0xe92d4030)
        word(image, size+entry, 0xe92d4030)
        struct.pack_into('<2I', image, size+i*8, 0xe51ff004, entry)
        struct.pack_into('<2I', image, 2048+i*8, 0xe51ff004, 0x20000000+entry)
    return image


def hiur():
    body = bytearray(2048)
    body[:8] = bytes.fromhex('10b5124c2060d0f8')
    word(body, 0x54, 0x14081)
    word(body, 0x7c, 0x14059)
    word(body, 0x100, 0x14600)
    body[0x58:0x5c] = bytes.fromhex('06480068')
    word(body, 0x80, 0xbd10b510)
    for i in range(16):
        addr = 512+16*i
        site = 320+i*4
        word(body, addr, 0xbd10b510)
        body[site:site+4] = thumb_call(site, addr)
    tag = b'RCASP BLANK EROM SYNTHETIC'
    body[0x600:0x600+len(tag)] = tag
    data = bytearray(1024)
    data[:4] = b'HIUR'
    struct.pack_into('<2I', data, 4, len(data), len(body))
    word(data, 184, 19)
    struct.pack_into('<4I', data, 192, 512, len(body), 0x20200000, 0)
    data[510] = sum(body) & 255
    data[511] = sum(data[:510]) & 255
    return data + swap32(body), body


class BankFormats(unittest.TestCase):
    def test_synthetic_layouts_normalize_and_use_independent_addresses(self):
        for image, fmt, bases in [
            (micron(), MICRON_WORD_SUM, [0xffff0000, 0, None]),
            (nvm(), NVM_RECORDS, [0, 0, None, 0x400000]),
            (sm2508(), SMI_DUAL, [0, 0x20000000]),
            (hiur()[0], HIUR, [0x14000])
        ]:
            with self.subTest(format=fmt.id):
                layout = builtins().identify(bytes(image))
                self.assertEqual(layout, fmt.parse(bytes(image)))
                actual = [normalize(b.candidate, b.size)['base'] if b.candidate else None for b in layout.banks]
                self.assertEqual(actual, bases)

    def test_micron_checks_every_extent_even_unknown_data_and_padding(self):
        data = micron()
        for at in (12, 16, 48+32, 48+12, 0x570+500, -49, -1):
            with self.subTest(at=at), self.assertRaises(ValueError):
                bad = data.copy()
                bad[at] ^= 1
                MICRON_WORD_SUM.parse(bytes(bad))

    def test_no_high_bank_without_calls_back_to_this_local_program(self):
        self.assertIsNone(NVM_RECORDS.parse(bytes(nvm(good=False))).banks[-1].candidate)
        image = nvm()
        for at in (4096+31, 4096+32+64, -1):
            with self.subTest(at=at), self.assertRaises(ValueError):
                bad = image.copy()
                bad[at] ^= 1
                NVM_RECORDS.parse(bytes(bad))

    def test_boot_record_never_maps_opaque_tail_as_a_second_loader(self):
        body = vectors(0x6000)
        struct.pack_into('<5I', body, 0, 0xe51ff004, 0x6008, 0xe321f0d3, 0xe59fd000, 0xea000000)
        data = boot_record(0x1005a, body, 0x6000)
        data += bytes(-len(data) % 512)
        data += boot_record(0x2005a, body)
        data[-1] ^= 1
        layout = NVM_RECORDS.parse(bytes(data))
        self.assertEqual(layout.code_scope, 'boot_loader')
        self.assertEqual(len(layout.banks), 1)
        self.assertEqual(layout.banks[0].candidate['base'], 0x6000)

    def test_short_bootstrap_needs_matching_version_and_arm_to_thumb_transition(self):
        body = bytearray(512)
        struct.pack_into('<5I', body, 0, 0xe51ff004, 0x6008, 0xe321f0d3, 0xe59fd000, 0xea000000)
        struct.pack_into('<10I', body, 288, 0xe28f2020, 0xe3a03000, 0xe8920006, 0xe5801000,
                         0xe5802004, 0xe5c03008, 0xe12fff1e, 0xe59f0010, 0xe590001a, 0xe12fff1e)
        body[328:336] = body[380:388] = b'TESTREV1'
        word(body, 340, 0x6000+380)
        body[344:350] = bytes.fromhex('b0fbf1f07047')
        word(body, 96, 0xfa000000 | ((344-96-8) >> 2))
        def image(payload):
            package = boot_record(0x1005a, payload, 0x6000)
            for kind in (0x1005a, 0x2005a):
                package += bytes(-len(package) % 512)
                package += boot_record(kind, vectors(0x9000), 0x9000)
            return bytes(package) + bytes(8)
        first, _, tail = NVM_RECORDS.parse(image(body)).banks
        self.assertTrue(first.candidate['seed_modes'][str(0x6000+344)])
        self.assertFalse(first.candidate['seed_modes'][str(0x6000+24)])
        self.assertIsNone(tail.candidate)
        self.assertEqual(tail.size, 1025)
        for pos in (96, 340, 380, 344, 16):
            bad = body.copy()
            bad[pos] ^= 1
            with self.subTest(pos=pos):
                self.assertIsNone(NVM_RECORDS.parse(image(bad)).banks[0].candidate)

    def test_untrusted_or_unpaired_sm2508_bank_rejected(self):
        for at in (36, 320, 256, 0x20000-1, -1):
            with self.subTest(at=at):
                image = sm2508()
                image[at] ^= 1
                try:
                    self.assertIsNone(SMI_DUAL.parse(bytes(image)))
                except ValueError:
                    pass
        bad = sm2508()
        bad[0x20000:0x20000+18*8] = bytes(18*8)
        with self.assertRaisesRegex(ValueError, 'reciprocal'):
            SMI_DUAL.parse(bytes(bad))

    def test_word_swap_verifies_parent_and_retains_unplaced_bytes(self):
        image, logical = hiur()
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            path = root/'no-extension'
            path.write_bytes(image)
            result = Extractor(root/'work', {}).run(path)
            module, = result['modules']
            self.assertEqual(module['method'], 'swap32')
            self.assertEqual(Path(module['path']).read_bytes(), logical)
            verify_artifact_bytes(result, digest(image))
            mapping = {module['id']: normalize(module['analysis']['candidates'][0], module['size'])}
            coverage = artifact_coverage(result, mapping, load_map=mapping)
            records = artifact_records(result, coverage, mapping)
            child = records[1]
            self.assertEqual(child['location'], dict(kind='transformed_extent', parent_file_offset=1024, transform='swap32'))
            self.assertEqual(child['unplaced'][0]['offset'], mapping[module['id']]['regions'][0]['file_size'])
            verify_records(records, {module['id']:child}, digest(image))
            module['offset'] += 4
            with self.assertRaisesRegex(ValueError, 'word swap'):
                verify_artifact_bytes(result, digest(image))

    def test_transforms_are_bounded_and_require_a_map(self):
        for bank in (Bank(0, 4, 'x', transform='exec'), Bank(0, 6, 'x', {'a':1}, transform='swap32'),
                     Bank(0, 4, 'x', transform='swap32')):
            with self.assertRaises(ValueError):
                Layout('some', (bank,)).check(8)
        with self.assertRaises(ValueError):
            swap32(b'odd')
        for at in (4, 192, 1023, 1024):
            bad = hiur()[0]
            bad[at] ^= 1
            self.assertRaises(ValueError, HIUR.parse, bytes(bad))
