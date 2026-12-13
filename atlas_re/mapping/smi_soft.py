"""SMI soft-decode pages on two different ARM layouts.

Library placement comes from PC-relative loads of a version label and
adjacent tables. Additional pages require their own incoming calls. Keep
each page separate because its low callees can belong to a different core.
"""
import re
import struct

from .arm_vectors import arm_candidate, thumb_callees, thumb_entry, thumb_push, word_at
from ..decoders.smi_boot import _literals

_JUMP = b'\xdf\xf8\x00\xf0'  # LDR.W PC,[PC,#0]
_RESET_TAG = b' Reset code Tag '
_LIB_TAG = b' Soft Decode Lib Tag'
_SHORT = b'Soft Dec Lib Tag'
_GLOBAL = b'Soft Dec Glo Tag'
_ERROR = b'ErrHdlCore1Tag  '


def _veneer_targets(data):
    return {word_at(data, m.start()+4)-1 for m in re.finditer(_JUMP, data)
            if not m.start() % 4 and m.start()+8 <= len(data) and word_at(data, m.start()+4) & 1}


def _run(data):
    pos = 0
    while pos+8 <= len(data) and data[pos:pos+4] == _JUMP:
        pos += 8
    return pos


def _candidate(data, base, entries, reason, *, minimum=5):
    local = thumb_callees(data, base, _run(data), len(data))
    if len(local) < minimum:
        return None
    seeds = dict.fromkeys([*sorted(entries), *sorted(local)[:64]], True)
    if len(seeds) > 128:
        return None
    return arm_candidate(base, seeds, local | entries, reason + f', {len(local)} local Thumb BL targets', thumb=True)


def library(data):
    """Infer an isolated library VA from its own literals. The footer is outside the bank."""
    if not 4096 <= len(data) <= 16384 or data[:4] != _JUMP or len(data) % 4:
        return None
    start = _run(data)
    if start not in (16, 24) or not thumb_push(data, start):
        return None
    labels = [m.start() for m in re.finditer(rb'SDflowAPI[A-Z]\d{4}[A-Z]\d', data)]
    if len(labels) != 1 or labels[0] % 4 or labels[0]+32 > len(data):
        return None
    label = labels[0]
    refs = _literals(data, start, len(data))
    # Table offsets differ across builds. The first table starts immediately
    # after the 16-byte version. Require two more distinct nearby addresses.
    origins = {p-label for p in refs if p > label and (p-label) % 0x2000 == 0
               and p-label+len(data) <= 2**32 and p+16 in refs
               and sum(p+delta in refs for delta in range(20, 72, 4)
                       if label+delta < len(data)) >= 2}
    if len(origins) != 1:
        return None
    base = origins.pop()
    return _candidate(data, base, {base+start}, 'Literals address SDflowAPI and three adjacent table positions')


def reset_shape(body):
    return (len(body) == 0x2000-len(_RESET_TAG) and 32*8 <= _run(body) <= 96*8
            and len(_veneer_targets(body)) >= 24)


def linked_reset(overlay, body):
    """The ISP table and two long branches independently reference this reset page."""
    if not reset_shape(body) or not 4096 <= len(overlay) <= 128 << 10:
        return None
    table = struct.unpack_from('<64I', overlay)
    addresses = _veneer_targets(overlay)
    start = _run(body)
    candidates = []
    for ptr in set(table):
        if not ptr & 1 or ptr < 1 << 20:
            continue
        base = ptr & ~0x1fff
        if not thumb_push(body, ptr-base-1):
            continue
        entries = set()
        for address in addresses:
            off = address-base
            if start <= off <= len(body)-8:
                # A MOVW/CMP stub or two successive literal loads are also
                # valid destinations in these pages, with no PUSH prefix.
                if (thumb_entry(body, off) or body[off:off+6] == b'\x4f\xf6\xff\x71\x88\x42'
                        or body[off:off+2] == body[off+4:off+6] == b'\xdf\xf8'):
                    entries.add(address)
        if len(entries - {ptr-1}) >= 2:
            candidates.append((base, entries | {ptr-1}))
    if len(candidates) == 1:
        base, entries = candidates[0]
        return _candidate(body, base, entries, 'Reset slot with dispatch pointer and two ISP veneer targets')


def paired_pages(data, start, boot, resident, overlays):
    """Reset + library on the two-bank layout. Check both bases separately."""
    end = start+0x4000
    if (end > len(data) or data[end-len(_LIB_TAG):end] != _LIB_TAG
            or data[start+0x2000-len(_RESET_TAG):start+0x2000] != _RESET_TAG):
        return []
    part = data[start+0x2000:end-len(_LIB_TAG)]
    lib = library(part)
    if not lib or not any(thumb_entry(part, p-lib['base']) for p in _veneer_targets(boot)):
        return []
    result = []
    reset = data[start:start+0x2000-len(_RESET_TAG)]
    if sum(thumb_entry(resident, p) for p in _veneer_targets(reset)) >= 12:
        for pos, length, _ in overlays:
            proof = linked_reset(data[pos:pos+length], reset)
            if proof and proof['base'] + 0x2000 == lib['base']:
                result.append((start, len(reset), proof))
                break
    return result + [(start+0x2000, len(part), lib)]


def _error_bank(body, base, peer):
    back = {p for p in _veneer_targets(body) if thumb_entry(peer, p)}
    entries = {p for p in _veneer_targets(peer) if thumb_entry(body, p-base)}
    if len(back) < 12 or len(entries) < 2:
        return None
    return _candidate(body, base, entries, f'Error page with {len(entries)} incoming and {len(back)} return veneers')


def _tail_bank(body, base, boot):
    # The second area uses the first boot bank. Confirm the start of the
    # record array via its own literal and a reference from boot.
    table = bytes.fromhex('00000000004000000000004000000000004000000000b400')
    at = body.find(table)
    if (at < 0 or at % 4 or body.count(table) != 1 or base+at not in _literals(body, 0, len(body))
            or struct.pack('<I', base+at) not in bytes(boot)):
        return None
    entries = set()
    for ptr in _veneer_targets(boot):
        off = ptr-base
        if 0 <= off < at and (thumb_entry(body, off)
                             or body[off:off+2] == b'\x01\x00' and thumb_push(body, off+2)):
            entries.add(ptr)
    if len(entries) < 2 or sum(thumb_entry(boot, p) for p in _veneer_targets(body)) < 12:
        return None
    return _candidate(body, base, entries, 'Error page with absolute array pointer and reciprocal boot veneers')


def error_pages(data, start, boot, resident):
    """The four-bank layout puts a global area between the library and error pages."""
    end = start+0x2100
    if end > len(data) or data[end-16:end] != _SHORT:
        return []
    body = data[start:end-16]
    lib = library(body)
    if not lib or sum(thumb_entry(body, p-lib['base']) for p in _veneer_targets(boot)) < 2:
        return []
    result = [(start, len(body), lib)]
    first = end + 0xb00
    if data[first-16:first] != _GLOBAL:
        return result
    last = data.find(_ERROR, first, min(len(data), first+65536))
    if last < 0 or last % 4 or lib['base']+last-start > 2**32:
        return result
    # A long run of padding ends precisely at a new table of veneers.
    boundaries = [pos for pos in range(first+4096, last-4095, 256)
                  if data[pos:pos+4] == _JUMP and not any(data[pos-512:pos]) and _run(data[pos:pos+128]) >= 64]
    if len(boundaries) != 1:
        return result
    split = boundaries[0]
    for a, end, parser, peer in [(first, split, _error_bank, resident), (split, last, _tail_bank, boot)]:
        if candidate := parser(data[a:end], lib['base']+a-start, peer):
            result.append((a, end-a, candidate))
    return result
