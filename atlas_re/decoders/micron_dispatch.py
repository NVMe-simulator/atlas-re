"""Recover two indexed Thumb dispatches in separated Micron programs.

Two literal loads address distinct arrays in initialized data. An entry
in the first array is the function containing the second indexed load.
The low addresses in both arrays must agree on one code relocation.
"""
import re
import struct

from ..mapping.arm_vectors import branch, thumb_push, word_at


_INIT = struct.pack('<4I', 1, 0x901, 0xe1, 0)
_VECTOR = bytes.fromhex('dff800f0')
_INDEX = bytes.fromhex('51f82220')  # LDR.W r2,[r1,r2,LSL #2]
_END = struct.pack('<5I', 0x24, 0x38, 0xffffffff, 0, 0)
# LDRB r2,[r1,#0x11] / LDR r2,[r3,r2,lsl #2] / BX r2
_TAIL = bytes.fromhex('1120d1e5022193e712ff2fe1')


def _bounds(data):
    """Two LDR PC veneers, optional word padding, init records, slot descriptor."""
    at = data.find(_INIT)
    if at < 32 or at % 8 or data.find(_INIT, at+1) >= 0:
        return None
    size = at-4 if not word_at(data, at-4) else at
    if data[size-16:size-12] != _VECTOR or data[size-8:size-4] != _VECTOR:
        return None
    final = data.rfind(_END, max(at+8, len(data)-36))
    if final < 0 or final % 4:
        return None
    end = final+len(_END)
    if len(data)-end >= 16 or any(data[end:]):
        return None
    return size, at, end


def _data_base(init):
    # Three pointers to consecutive records of lengths 32 and 16 followed
    # by the third record. The first object starts directly after the array.
    rows = struct.unpack('<'+str(len(init)//4)+'I', init)
    choices = set()
    for i, a in enumerate(rows[:-15]):
        if rows[i+1] == a+32 and rows[i+2] == a+48:
            base = a-4*i-12
            if 0 < base < 1 << 32 and base % 4096 == 0:
                choices.add(base)
    if len(choices) == 1:
        return choices.pop()


def _table(init, pos):
    """Follow a run of word-aligned high routines and low Thumb callbacks."""
    if pos < 0 or pos % 4:
        return [], []
    targets, high = [], []
    for at in range(pos, min(pos+256, len(init)-3), 4):
        word = word_at(init, at)
        if word % 4 == 0 and 0x20000000 <= word < 0x21000000:
            high.append(word)
        elif word & 1 and word <= 0x20000:
            targets.append(word-1)
        else:
            break
    return targets, high


def _indexed(low, init, va):
    for hit in re.finditer(re.escape(_INDEX), low):
        at = hit.start()-4
        if at < 0 or at % 2 or at+16 > len(low):
            continue
        load, byte, mov1, mov0, blx = struct.unpack_from('<HH4xHHH', low, at)
        if (load >> 8 != 0x49 or byte & 0xf807 != 0x7802 or mov1 & 0xff87 != 0x4601
                or mov0 & 0xff87 != 0x4600 or blx != 0x4790):
            continue
        pc = ((at+4) & ~3) + 4*(load & 255)
        if pc+4 <= len(low):
            table = word_at(low, pc)-va
            pointers, high = _table(init, table)
            if pointers and len(high) >= 6:
                yield at, table, pointers


def separated(data):
    bounds = _bounds(data)
    if not bounds:
        return None
    size, offset, end = bounds
    low, init = data[:size], data[offset:end]
    va = _data_base(init)
    if va is None:
        return None
    sites = list(_indexed(low, init, va))
    if len(sites) != 2:
        return None
    (first, table1, entries), (second, table2, checks) = sites
    if table1 == table2 or low[second+14:second+16] != b'\x70\xbd':
        return None
    # The second BLX is immediately followed by POP {r4-r6,pc}.
    # Match the corresponding PUSH and check another callback independently.
    layouts = []
    for pos in range(max(first+16, second-96), second, 2):
        if low[pos:pos+2] != b'\x70\xb5':
            continue
        for address in entries:
            base = address-pos
            if not 0 < base <= 65536 or base % 4 or base+size > va:
                continue
            if not all(base <= ptr < base+size-4 for ptr in entries+checks):
                continue
            if not any((ptr-base >= second+16 and (
                    thumb_push(low, ptr-base) or low[ptr-base:ptr-base+2] == b'\x00\xb5'))
                       for ptr in checks):
                continue
            layouts.append((base, address, size, offset, len(init), va))
    if len(layouts) == 1:
        return layouts[0]


def _save(word):
    return word == 0xe52de004 or word & 0xffffe000 == 0xe92d4000 and word & 0xfff != 0


def _entry(bank, at):
    """Validate short A32 callbacks in addition to the ones that save LR."""
    word = word_at(bank, at)
    if word >> 24 == 0xea:
        dest = branch(word, at)
        return 0 <= dest <= len(bank)-4 and _save(word_at(bank, dest))
    if word & 0xffff0000 == 0xe59f0000:  # LDR rN,[pc,#imm] followed by access through rN
        literal = at+8+(word & 4095)
        access = word_at(bank, at+4)
        if literal % 4 or literal+4 > len(bank):
            return False
        return access & 0xffb00000 == 0xe5900000 and (access >> 16) & 15 == (word >> 12) & 15
    return word == 0xe3a00000 and word_at(bank, at+4) == 0xe12fff1e


def arm_callbacks(resident, bank, base):
    """Require a self-consistent resident and an independently placed A32 bank.

    Both LDR.W dispatches must mix Thumb and A32 destinations. BLX selects
    the instruction set through bit 0 of each table entry.
    """
    if not 1024 <= len(resident) <= 2 << 20 or base % 4:
        return set()
    data = bytes(resident)
    layout = separated(data)
    if not layout:
        return set()
    _, _, length, offset, size, va = layout
    init = data[offset:offset+size]
    addresses = set()
    sites = list(_indexed(data[:length], init, va))
    for _, pos, _ in sites:
        addresses.update(_table(init, pos)[1])
    # Two distinct tail calls in the high bank use exactly the same table
    # as the second BLX in the resident.
    tails = saves = 0
    for ptr in addresses:
        at = ptr-base
        if not 0 <= at <= len(bank)-8:
            return set()
        word = word_at(bank, at)
        if word & 0xfffff000 == 0xe59f3000 and bank[at+4:at+16] == _TAIL:
            literal = at+8+(word & 4095)
            if literal % 4 or literal+4 > len(bank) or word_at(bank, literal) != sites[1][1]+va:
                return set()
            tails += 1
        elif _save(word):
            saves += 1
        elif not _entry(bank, at):
            return set()
    return addresses if tails >= 2 and saves >= 6 else set()
