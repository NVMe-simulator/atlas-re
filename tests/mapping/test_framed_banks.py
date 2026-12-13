"""Freestanding A64 and MIPS callback arrays. Instructions have no headers or symbols."""
import random
import struct
import unittest

from atlas_re.mapping.load_map import normalize
from atlas_re.mapping.standalone_frames import framed_bank
from atlas_re.triage import raw_candidates


SITES = tuple(range(128, 512, 64))
TARGETS = (
    ('AARCH64:LE:64:v8A', 0x204028000), ('AARCH64:BE:64:v8A', 0x305000),
    ('MIPS:LE:32:default', 0x40000000), ('MIPS:BE:32:default', 0x81000000),
)


def image(language, base, *, separate=False):
    a64 = language.startswith('AARCH64:')
    order = '<' if ':LE:' in language else '>'
    code_order = '<' if a64 else order
    data = bytearray(1024)
    if a64:
        # Either pre/post indexed save/restore, or an explicit SUB/ADD pair.
        prologue = [0xd10083ff, 0xa9017bfd] if separate else [0xa9bf7bfd]
        epilogue = [0xa9417bfd, 0x910083ff, 0xd65f03c0] if separate else [0xa8c17bfd, 0xd65f03c0]
    else:
        prologue = [0x27bdffe8, 0xafbf0014]
        epilogue = [0x8fbf0014, 0x03e00008, 0x27bd0018]

    def emit(at, words):
        struct.pack_into(code_order+str(len(words))+'I', data, at, *words)

    def call(pc, dest):
        if a64:
            return [0x94000000 | ((dest-pc)//4 & 0x3ffffff)]
        return [0x0c000000 | ((base+dest)//4 & 0x3ffffff), 0]

    main = prologue.copy()
    for i, site in enumerate(SITES):
        main += call(4*len(main), site)
        op = 0x11000000 | (i+1) << 10 if a64 else 0x24840000 | (i+1)
        body = prologue + [op]
        body += call(site+4*len(body), 96)
        emit(site, body+[op]+epilogue)
    emit(0, main+epilogue)
    emit(96, [0x11000400, 0xd65f03c0] if a64 else [0x03e00008, 0x24820001])
    struct.pack_into(order+('6Q' if a64 else '6I'), data, 768, *(base+s for s in SITES))
    return data


class FrameTests(unittest.TestCase):
    def test_instruction_and_data_endianness(self):
        for language, base in TARGETS:
            for separate in ([False, True] if language.startswith('AARCH64') else [False]):
                with self.subTest(language=language, separate=separate):
                    data = image(language, base, separate=separate)
                    proposal, = raw_candidates(bytes(data))
                    candidate = normalize(proposal, len(data))
                    self.assertEqual(candidate['language'], language)
                    self.assertEqual(candidate['entry'], base)
                    self.assertEqual(candidate['base'], base)
                    self.assertEqual(candidate['pointer_targets'], [base+s for s in SITES])
                    self.assertEqual(raw_candidates(bytes(data), 0), [])

    def test_no_guess_from_frames_or_pointers_alone(self):
        for language, base in TARGETS:
            with self.subTest(language=language):
                data = image(language, base)
                self.assertIsNone(framed_bank(data[:768]))
                other = image(language, base+0x10000000)
                data[832:880] = other[768:816]
                self.assertIsNone(framed_bank(data))
                data = image(language, base)
                data[:96] = bytes(96)
                self.assertIsNone(framed_bank(data))

    def test_stack_slot_and_calls_must_match(self):
        for language, base in TARGETS:
            a64 = language.startswith('AARCH64:')
            with self.subTest(language=language):
                data = image(language, base)
                for pos in SITES:
                    offset = pos+(16 if a64 else 24)
                    data[offset:offset+4] = bytes(4)
                self.assertIsNone(framed_bank(data))
                data = image(language, base)
                width = 4 if a64 else 8
                data[width*3:width*7] = bytes(width*4)
                self.assertIsNone(framed_bank(data))

    def test_unrelated_data_and_padding(self):
        self.assertIsNone(framed_bank(random.Random(1717).randbytes(1 << 20)))
        self.assertIsNone(framed_bank(bytes.fromhex('fd7bbfa9c0035fd6')*4096))
        data = image(*TARGETS[0]) + bytes(1 << 20)
        self.assertEqual(framed_bank(data)['base'], TARGETS[0][1])
