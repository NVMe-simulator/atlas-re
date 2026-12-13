"""Thumb boot extensions carried by SM2268XT and SM2269XT section tables.

The same callback and two data references move together across revisions.
The larger variant instead points into a packed array of 48-byte records.
All candidate programs remain subject to the normal Ghidra probe.
"""
from collections import defaultdict
import re
import struct

from .api import Bank, Format, Layout
from ..mapping.arm_vectors import arm_candidate, thumb_callees, thumb_push, word_at
from ..mapping.load_map import region

_CALLBACK = bytes.fromhex('01480168416070470c010031')
_TAIL = b'STExtTail\0'
_MUTABLE = b'SM2268XT2MutTail'


def _literals(data, start, stop):
    """Absolute values read by Thumb LDR T1 and positive LDR.W literal instructions."""
    references = defaultdict(list)
    for site in range(start, stop-3, 2):
        ins, arg = struct.unpack_from('<HH', data, site)
        if ins & 0xf800 == 0x4800:
            displacement = (ins & 0xff)*4
        elif ins == 0xf8df and arg >> 12 != 15:
            displacement = arg & 0xfff
        else:
            continue
        pos = ((site+4) & ~3) + displacement
        if start <= pos <= stop-4:
            references[word_at(data, pos)].append(site)
    return references


def _extension(data, start, stop, refs):
    # The Thumb pointer loaded at startup must land exactly on a function
    # which mirrors a register. The address is not a transport field.
    callback = data.find(_CALLBACK, start, stop)
    if callback < 0 or callback % 4 or data.count(_CALLBACK, start, stop) != 1:
        return None
    bases = {p-1-callback for p, sites in refs.items() if p & 1 and p > callback
             and (p-1-callback+start) % 4096 == 0x70 and min(sites) < start+256}
    if len(bases) != 1:
        return None
    base = bases.pop()
    if start:
        marker = b'SM2268AB CIDPAGE\0'
        positions = struct.pack('<12H', *range(0x1cc, 0x35a, 36))
        sequence = bytes.fromhex('0504030201000f0e0d0c0b0a')
    else:
        marker = b'SM2269AA CIDPAGE\0'
        positions = bytes.fromhex('320156017a01c201e6010a0252027602')
        sequence = bytes.fromhex('0d080704030601')
    at = data.find(marker, start, stop)
    table = at-len(positions)
    permutation = data.find(sequence, at+len(marker), min(stop, at+80))
    if (table < start or data[table:at] != positions or permutation < 0 or
            b'SMISSDRetryTable\0' not in data[at:permutation] or base+permutation not in refs or
            not any(base+q in refs for q in (table-2, table))):
        return None
    return base, [base+callback], 'Thumb callback, position table and byte permutation around CIDPAGE'


def _large(data, start, stop, refs):
    """Look for 32 triplets (u32 kind, number of words, pointer)."""
    tag = data.find(_MUTABLE, start, stop)
    record = struct.Struct('<III')
    first = data.find(struct.pack('<II', 1, 12), tag+16, min(tag+512, stop))
    array = first + 96*record.size
    if first < start or first % 4 or array+64*48+4 > stop:
        return None
    base = word_at(data, first+8) - array
    if base < 0 or base % 4096:
        return None
    cursor = base + array
    for i, (kind, words, ptr) in enumerate(record.iter_unpack(data[first:array])):
        if i % 3 < 2:
            if (kind, words, ptr) != (1, 12, cursor):
                return None
            cursor += 48
        elif (kind, words, ptr) != ((1, 1, base+array+64*48) if i == 2 else (1, 0, 0)):
            return None
    strings = {p for p in refs if array+64*48 <= p-base < stop-8 and
               re.match(rb'[ -~]{8,99}\n?\0', data[p-base:p-base+101])}
    callbacks = {p-1 for p in refs if p&1 and cursor < p < base+stop and thumb_push(data, p-1-base)}
    if len(strings) < 3 or cursor not in refs or not callbacks:
        return None
    return base, sorted(callbacks)[:8], 'Thumb literal string references and 96 descriptors of a contiguous 48-byte array'


def parse(data):
    if not 4096 <= len(data) <= 0x10000 or len(data) % 16:
        return None
    if data.startswith(b'68ABBOOTSVN') and data.endswith((b'SM2268' + _TAIL, _MUTABLE)):
        start, stop = 0x70, len(data)-16
    elif data[-80:-64] == b'SM2269' + _TAIL and not any(data[-64:]):
        start, stop = 0, len(data)-80
    else:
        return None
    if not any(thumb_push(data, start+i) for i in (0, 2, 4)):
        return None
    refs = _literals(data, start, stop)
    # A mutable boot image can also be its own section. Only a marker
    # inside the backed area introduces the large descriptor table.
    proof = (_large(data, start, stop, refs) if data.find(_MUTABLE, start, stop) >= 0
             else _extension(data, start, stop, refs))
    if not proof:
        return None
    base, callbacks, reason = proof
    if base + len(data) > 2**32:
        return None
    callees = thumb_callees(data, base, start, stop)
    if len(callees) < 16:
        return None
    entries = dict.fromkeys([base+start, *callbacks, *sorted(callees)[:96]], True)
    candidate = arm_candidate(base+start, entries, callees | set(callbacks),
                              reason + ', local BL targets with PUSH', thumb=True)
    candidate['regions'] = [region(start, stop-start, base+start)]
    return Layout('smi_boot', (Bank(0, len(data), 'extension.bin', candidate),), code_scope='boot_loader')


SMI_BOOT = Format('smi_boot', parse)
