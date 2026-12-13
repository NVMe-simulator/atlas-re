"""Word-summed section directories and the mixed ARM/Thumb banks in them."""
import struct

from .api import Bank, Format, Framing, Layout, Part
from . import micron_overlay, micron_program
from .micron_service import service
from ..common import IntegrityError
from ..mapping.arm_vectors import arm_candidate, literal_vectors, thumb_push, word_at

_LOOP = 0xeafffffe
_THUMB_START = bytes.fromhex('aff204000d49a1f10101a0eb01000c4a00eb02000047')
_THUMB_EARLY = bytes.fromhex('00a0a0f104000e49a1f10101a0eb01000c4a00eb02000047')


def _thumb_slot(body):
    if len(body) < 160:
        return None
    if body[80:102] == _THUMB_START:
        offset = 80
    elif body[76:100] == _THUMB_EARLY:
        offset = 76
    else:
        return None
    # The reset stub computes a relocation delta and branches via two
    # literals. Retain the linked address as a hypothesis, not a physical VA.
    reset, dest = struct.unpack_from('<II', body, 0x8c)
    base = reset - offset - 1
    vector = struct.unpack_from('<15I', body, 4)
    if (not 0 <= base <= 2**32-len(body) or base % 4 or reset != vector[0]
            or dest&1 != 1 or not thumb_push(body, dest-1-base)):
        return None
    traps = {w-1 for w in vector[1:] if w&1 and 100 <= w-1-base < 0x8c
             and body[w-1-base:w+3-base] == bytes.fromhex('01be7047')}
    if len(traps) < 6 or base % 4096 and (len(traps) < 8 or dest != base+0x95):
        return None
    seeds = [reset-1, dest-1, *sorted(traps)]
    return arm_candidate(base, dict.fromkeys(seeds, True), set(seeds),
                      'Relocatable Thumb reset stub, duplicate reset literal, linked entry and trap vectors', thumb=True)


def parse(data):
    if len(data) < 0x70 or data[:12] != bytes(12) or word_at(data, 24) != 0x16:
        return None
    start = word_at(data, 48)
    if (start, word_at(data, 56)) not in ((0x570, 5), (0x70, 1), (0x530, 1)):
        return None
    size, count = struct.unpack_from('<II', data, 12)
    if (size != len(data) or not 1 <= count <= (min(start, 0x530)-48)//32
            or start == 0x70 and count != 2 or start == 0x530 and count != 3):
        raise ValueError('bad section count or file length')
    cursor = start
    rows = []
    tags = set()
    for i in range(count):
        table = 48+32*i
        off, n, tag, a, b, c, d, checksum = struct.unpack_from('<8I', data, table)
        if (off != cursor or n % 16 or n > size-off or not 1 <= tag < 32 or tag in tags or a or b or c or d
                or not n and (tag != 16 or checksum)):
            raise ValueError('invalid section extent, tag or reserved field')
        tags.add(tag)
        if not n:
            continue
        body = memoryview(data)[off:off+n]
        if (sum(w for w, in struct.iter_unpack('<I', body)) + checksum) & 0xffffffff:
            raise IntegrityError('section word checksum mismatch')
        rows.append((table, off, n, tag))
        cursor += n
    if word_at(data, 20) != sum(1 << t for t in tags):
        raise IntegrityError('Micron section bitmap mismatch')
    if not rows or len(data)-cursor >= 4096 or data[cursor:] != b'\xa5' * (size-cursor):
        raise ValueError('unaccounted bytes after section directory')
    parts = {tag: memoryview(data)[off:off+n] for _, off, n, tag in rows}
    banks = []
    if start == 0x530 and [r[3] for r in rows] == [1, 2, 3] and len(parts[1]) == 0x210:
        pair_size = rows[1][1]+rows[1][2]-start
        if pair := micron_program.compact(memoryview(data)[start:start+pair_size]):
            banks.append(Bank(start, pair_size, 'reset_and_program.bin', pair, table_offset=48,
                              parts=tuple(Part(at, n, tag) for at, _, n, tag in rows[:2])))
            rows = rows[2:]
    joined_service = False
    program = micron_program.program(parts[1], parts[2]) if 1 in parts and 2 in parts else None
    for i, (table, off, n, tag) in enumerate(rows):
        if tag == 12 and joined_service:
            continue
        body = memoryview(data)[off:off+n]
        base = 0xffff0000 if tag == 5 else 0
        candidate = literal_vectors(body, base, _LOOP) or _thumb_slot(body)
        if not candidate and tag == 2:
            candidate = program
        if not candidate and tag == 15 and program:
            candidate = micron_overlay.linked(parts[2], body, program)
        if not candidate and tag == 14:
            candidate = micron_program.interworking(body, parts[2] if program else None)
        if not candidate and tag == 11 and i+1 < len(rows) and rows[i+1][3] == 12:
            if n == 512:
                candidate = service(body, other=parts[12])
            else:
                size = n + len(parts[12])
                pair = service(memoryview(data)[off:off+size], boundary=n)
                if pair:
                    banks.append(Bank(off, size, 'service.bin', pair, table_offset=table,
                                      parts=(Part(table, n, 11), Part(rows[i+1][0], len(parts[12]), 12))))
                    joined_service = True
                    continue
        nested = (start, tag) in ((0x570, 10), (0x70, 2)) and n >= 0x70 and body[:12] == bytes(12)
        banks.append(Bank(off, n, f'section_{tag}.bin', candidate, table_offset=table,
                          autodetect=nested and not candidate))
    return Layout('micron_word_sum', tuple(banks), directory=True)


def _size(data, at):
    if data[at:at+12] == bytes(12) and data[at+24:at+28] == struct.pack('<I', 0x16):
        return word_at(data, at+12)


MICRON_WORD_SUM = Format('micron_word_sum', parse, (
    Framing(struct.pack('<I', 0x570), 48, _size),
    Framing(struct.pack('<III', 2, 6, 0x16), 16, _size),
    Framing(struct.pack('<III', 3, 14, 0x16), 16, _size)))
