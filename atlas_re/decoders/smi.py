"""Two tagged 128 KiB reset banks and, where independently linked, high code.

The same VA can refer to different bytes on the two processors. Keep the
programs separate, retain source offsets and leave the rest of the file open.
"""
from collections import defaultdict
import re
import struct

from .api import Bank, Format, Framing, Layout
from .smi_extension import prefix as boot_prefix, suffix
from . import smi_multi, smi_service
from ..mapping.arm_vectors import arm_candidate, branch_vector, thumb_push, word_at
from ..mapping.smi_overlay import _boot, _resident
from ..mapping.smi_tagged import dual

_SLOT = 0x20000
_SIZE = _SLOT - 48
_FOOTER = re.compile(rb'SM[0-9]{4}[A-Z]{2}(?:[0-9]{8}|_ISPTAG_)|[A-Z][A-Z0-9]{5} BOOT {5}')
_VECTORS = bytes.fromhex('98f09fe5') * 5


def _tag(data, end, marker):
    return data[end-32:end] == (bytes([marker])*5 + bytes(11))*2


def _veneers(data, limit):
    """Absolute A32 LDR PC,[PC,#-4] followed immediately by the target."""
    return {word_at(data, at+4) for at in range(0, min(len(data)-7, limit), 4)
            if word_at(data, at) == 0xe51ff004}


def _arm_entry(data, address):
    if address < 160 or address % 4 or address > len(data)-4:
        return False
    word = word_at(data, address)
    return word >> 16 == 0xe92d and bool(word & 0x4000) and bool(word & 0xfff)


def branch_startup(arm):
    """Relative vectors and exception return stubs. The origin still needs proof."""
    vectors = branch_vector(arm, 0)
    if (len(vectors) != 40 or len(set(vectors[8:])) < 16 or vectors[5] != 20
            or not 160 <= vectors[0] <= len(arm)-56):
        return None
    if struct.unpack_from('<14I', arm, vectors[0]) != (*(0xe3a00000 | r << 12 for r in range(13)), 0xee110f10):
        return None
    if sum(word_at(arm, a) == 0xe92d0003 and struct.unpack_from('<II', arm, a+16) == (0xe8bd0003, 0xe25ef004)
           for a in set(vectors[8:]) if 160 <= a <= len(arm)-24) < 8:
        return None
    return vectors


def _branch_bank(arm, back):
    vectors = branch_startup(arm)
    if not vectors or len(back) < 3:
        return None
    return arm_candidate(0, dict.fromkeys([0, *vectors, *sorted(back)[:48]], False), back,
                      'A32 branch vectors, IRQ returns, SCTLR startup and absolute calls from the high bank')


def _linked_banks(data, start, family):
    low = memoryview(data)[start:start+_SIZE]
    arm = memoryview(data)[start+_SLOT:start+_SLOT+_SIZE]
    high = start + 2*_SLOT
    # The next tagged boundary precedes a run of absolute calls back into
    # the branch-vector bank. Infer the other direction independently.
    for off in range(high+_SLOT, min(len(data)-_SIZE+1, high+9*_SLOT), _SLOT):
        if _tag(data, off, 0x22) and data[off-48:off-40] == family:
            break
    else:
        return []
    far = memoryview(data)[off:off+_SIZE]
    back = set()
    for i in range(0, 512, 8):
        if word_at(far, i) != 0xe51ff004:
            break
        ptr = word_at(far, i+4)
        if _arm_entry(arm, ptr):
            back.add(ptr)
    second = _branch_bank(arm, back)
    if not second:
        return []
    links = _veneers(arm, len(arm))
    groups = defaultdict(set)
    for ptr in links:
        if ptr >= off-high:
            groups[ptr & ~(_SLOT-1)].add(ptr)
    candidates = []
    for base, group in groups.items():
        if len(group) < 3 or (base-(off-high)) % (1 << 20):
            continue
        targets = {p for p in group if _arm_entry(far, p-base)}
        if len(targets) >= 3:
            candidates.append((base, targets))
    if len(candidates) != 1:
        return []
    base, targets = candidates[0]
    high_base = base - (off-high)
    part = memoryview(data)[high:off-48]
    # Require both PC-relative veneers and a larger set of independent Thumb
    # pointers. A previous bank's size or tag alone never establishes this VA.
    pointers = {w-1 for w, in struct.iter_unpack('<I', low)
                if w & 1 and thumb_push(part, w-1-high_base)}
    direct = {p-1 for p in _veneers(low, len(low)) if p & 1 and p-1 in pointers}
    if len(direct) < 2 or len(pointers-direct) < 8:
        return []
    seeds = sorted(direct) + sorted(pointers-direct)
    primary_far = arm_candidate(high_base, dict.fromkeys(seeds[:64], True), pointers,
                             'Thumb targets of A32 veneers and independent pointers from the literal bank', thumb=True)
    secondary_far = arm_candidate(base, dict.fromkeys(sorted(targets), False), targets,
                               'Reciprocal absolute A32 calls between low and high banks')
    # Leave filler and footer outside the last verified code region.
    size = (len(bytes(far).rstrip(b'\xff'))+3) & ~3
    return [Bank(start+_SLOT, _SIZE, 'branch.bin', second),
            Bank(high, len(part), 'literal_high.bin', primary_far),
            Bank(off, size, 'branch_high.bin', secondary_far)]


def has_header(data):
    """Distinguish a known transport prefix from arbitrary aligned bytes before the banks."""
    if len(data) < 44:
        return False
    fields = struct.unpack_from('<3I', data)
    if fields == (0, 0x200, 0x20000):
        return struct.unpack_from('<4I', data, 28) == (96, 96, 1, 0x2508)
    return (fields in ((6, 0xa1, 0x10000), (0, 0x1000, 0))
            and struct.unpack_from('<3I', data, 28) == (64, 64, 1))


def _paired_arm(data, starts):
    """SM2508 has an IRQ mirror and a long run of inter-bank veneers instead of two reset slots."""
    for start in starts:
        if data[start+3] != 0xea:
            continue
        high = start + _SLOT
        tag = data[high-16:high]
        if not re.fullmatch(rb'SM2508[A-Z]{2}[0-9]{8}', tag):
            continue
        low = memoryview(data)[start:high-16]
        vectors = branch_vector(low, 0)
        if (len(vectors) != 9 or vectors[5] != 20 or vectors[8] != 32 or word_at(low, 36) != vectors[6]
                or not 40 <= vectors[6] <= len(low)-8 or not 40 <= vectors[0] <= len(low)-12
                or struct.unpack_from('<2I', low, vectors[6]) != (0xe24ee004, 0xe92d57ff)
                or struct.unpack_from('<3I', low, vectors[0]) != (0xe1a0000e, 0xe3a01000, 0xe3a02000)):
            raise ValueError('inconsistent ARM reset sequence or IRQ mirror')
        for end in range(high+_SLOT, min(len(data), high+16*_SLOT)+1, _SLOT):
            if data[end-16:end] == tag:
                break
        else:
            raise ValueError('missing high bank boundary')
        body = memoryview(data)[high:end-16]
        back = {v for v in _veneers(body, 2048) if _arm_entry(low, v)}
        links = _veneers(low, len(low))
        bases = {p & 0xff000000 for p in links}
        if len(bases) != 1 or len(back) < 4:
            raise ValueError('missing reciprocal veneer addresses')
        base = bases.pop()
        direct = {p for p in links if _arm_entry(body, p-base)}
        if base < _SLOT or len(direct) < 16:
            raise ValueError('missing high bank ARM entries')
        local = arm_candidate(0, dict.fromkeys([0, *vectors, *sorted(back)[:80]], False), back | {vectors[6]},
                           'A32 branch vectors, absolute IRQ mirror and calls from paired code')
        entries = sorted(direct)[::max(1, len(direct)//80)][:96]
        remote = arm_candidate(base, dict.fromkeys(entries, False), direct,
                            'SM2508 matching bank tags and reciprocal absolute A32 calls')
        extra = []
        size = 0x8000
        if (data[end+size-16:end+size] == b'SM2508SecBaseTag'
                and (slot := smi_service.linked(bytes(body), data[end:end+size]))
                and slot['linked_bank']['base'] == base):
            extra.append(Bank(end, size, 'service_slot.bin', slot))
        return Layout('smi_paired_arm', (*boot_prefix(data, start),
                                         Bank(start, len(low), 'local.bin', local),
                                         Bank(high, len(body), 'high.bin', remote),
                                         *extra,
                                         *smi_service.banks(data, end)), directory=True)
    return None


def parse(data):
    if len(data) < 2*_SLOT:
        return None
    # Scan only possible sector boundaries in the first MiB. Require a second
    # matching footer at the predicted stride before invoking disassembly.
    starts = range(0, min(1 << 20, len(data)-2*_SLOT+1), 512) if has_header(data) else (0,)
    for start in starts:
        mid = start + _SLOT
        tag = data[mid-48:mid-32]
        if (not _FOOTER.fullmatch(tag) or data[mid+_SIZE:mid+_SIZE+16] != tag
                or not (data.startswith(_VECTORS, start) or data.startswith(_VECTORS, mid))):
            continue
        left = memoryview(data)[start:start+_SIZE]
        right = memoryview(data)[mid:mid+_SIZE]
        if tag.endswith(b' BOOT     '):
            boot, resident = _boot(left, table_end=len(left)), _resident(right)
            if not boot or not resident:
                raise ValueError('inconsistent BOOT vector pair or dispatch table')
            banks = [Bank(start, len(left), 'boot.bin', boot), Bank(mid, len(right), 'resident.bin', resident)]
            for pos, size, candidate in dual(data, mid, tag[:6], left):
                banks.append(Bank(pos, size, f'slot_{pos:x}.bin', candidate))
        else:
            if not (_tag(data, mid, 0x11) and _tag(data, mid+_SLOT, 0x11)):
                raise ValueError('invalid reset bank tags')
            primary = _resident(left, allow_literal_prefix=True)
            if not primary:
                raise ValueError('inconsistent literal vectors, IRQ mirror or startup transfer')
            banks = [Bank(start, len(left), 'literal.bin', primary), *_linked_banks(data, start, tag[:8])]
        end = banks[-1].offset+banks[-1].size
        extra = suffix(data, end)
        extra.extend(smi_multi.banks(data, end))
        extra.sort(key=lambda bank: bank.offset)
        resident = next((b for b in banks if b.name == 'literal_high.bin'), None)
        if resident:
            body = data[resident.offset:resident.offset+resident.size]
            for slot in extra:
                if slot.candidate and (linked := smi_service.linked(body, data[slot.offset:slot.offset+slot.size])):
                    if linked['linked_bank']['base'] == resident.candidate['base']:
                        slot.candidate.update(linked)
        return Layout('smi_dual', (*boot_prefix(data, start), *banks, *extra), directory=True)
    return _paired_arm(data, starts)


def _literal_size(data, start):
    """Delimit a group of labelled banks, without assuming that it is the entire update."""
    end = start+2*_SLOT
    tag = data[start+_SIZE:start+_SIZE+16]
    if (end > len(data) or not _FOOTER.fullmatch(tag) or not tag.startswith(b'SM')
            or data[end-48:end-32] != tag or not _tag(data, start+_SLOT, 0x11) or not _tag(data, end, 0x11)):
        return None
    seen_high = False
    for stop in range(end+_SLOT, min(end+16*_SLOT, len(data))+1, _SLOT):
        if _tag(data, stop, 0x22) and data[stop-48:stop-40] == tag[:8]:
            seen_high = True
        if seen_high and _tag(data, stop, 0x33):
            return stop-start
    return 2*_SLOT


def _paired_size(data, start):
    tag = data[start+_SLOT-16:start+_SLOT]
    if not re.fullmatch(rb'SM2508[A-Z]{2}[0-9]{8}', tag):
        return None
    for stop in range(start+2*_SLOT, min(start+17*_SLOT, len(data))+1, _SLOT):
        if data[stop-16:stop] == tag:
            return stop-start


def _boot_size(data, start):
    tag = data[start+_SIZE:start+_SIZE+16]
    if (tag.endswith(b' BOOT     ') and _FOOTER.fullmatch(tag)
            and data.startswith(tag, start+_SLOT+_SIZE)):
        return 2*_SLOT


SMI_DUAL = Format('smi_dual', parse, (Framing(_VECTORS, 0, _literal_size),
                                      Framing(_VECTORS, _SLOT, _boot_size),
                                      Framing(b'SM2508', _SLOT-16, _paired_size)))
