"""Small SMI dispatch pages. Never put external callbacks in a local seed list."""
from collections import Counter
import re

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

from .arm_vectors import arm_candidate, thumb_branches, thumb_callees, thumb_entry, thumb_push
from .smi_dispatch import _calls, front_table
from .smi_slots import _content


PAGE = 0x4000
_ROLES = (b'ISP', b'NVME', b'SMIVU', b'ERRHDL', b'ISP2')


def _jump(body, base, site):
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True
    ins = next(cs.disasm(body[site:site+4], base+site), None)
    if ins and ins.mnemonic == 'b.w':
        dest = ins.operands[0].imm
        if 0 <= dest < base:
            return dest


def _defaults(body, base, first, second):
    """Two stub variants use one common branch target or the same literal."""
    a, b = first-base, second-base
    if not 0 <= a < b <= len(body)-12:
        return False
    if body[a:a+2] == b'\x5a\x20' and body[b:b+2] == b'\x56\x20':
        dest = _jump(body, base, a+2)
        return b-a == 6 and dest is not None and _jump(body, base, b+2) == dest
    # LDR R1,literal / MOVS R0,#index. Both paths write STRH R0,[R1].
    if (body[a+1:a+4] != b'\x49\x12\x20' or body[b+1:b+6] != b'\x49\x13\x20\x08\x80'
            or (body[a+4:b] != b'\x01\xe0' and
                not re.fullmatch(rb'\x08\x80.\x21\x03\xe0', body[a+4:b], re.S))):
        return False
    ptr = ((a+4) & ~3) + body[a]*4
    return ptr == ((b+4) & ~3) + body[b]*4 and b+6 <= ptr <= len(body)-4


def _candidate(body, base, table, anchors, description):
    start = len(table)*4
    hits = {p for p in table if p >= base+start and thumb_entry(body, p-base)}
    callees = thumb_callees(body, base, start, len(body))
    if not hits or len(callees) < 2:
        return None
    entries = dict.fromkeys([*sorted(hits | anchors), *sorted(callees)[:64]], True)
    return arm_candidate(base, entries, hits | anchors | callees, description, thumb=True)


def local_page(body):
    """A repeated pair of nearby defaults in the same 16 KiB dispatch page."""
    if not 1024 <= len(body) <= PAGE or len(body) % 4:
        return None
    table = front_table(body)
    if not 32 <= len(table) <= 64 or table.count(table[0]) < 8:
        return None
    first = table[0]
    base = first & -PAGE
    if not PAGE <= base < 1 << 20 or first-base < 4*len(table):
        return None
    for delta in (6, 10):
        second = first+delta
        if table.count(second) >= 2 and _defaults(body, base, first, second):
            return _candidate(body, base, table, {first, second},
                              'Thumb dispatch page, paired local default stubs, callback and local BL callees')


def trap_page(body, base, boot):
    """A different build puts the five defaults in the first reset bank."""
    table = front_table(body)
    if not 32 <= len(table) <= 64:
        return None
    first = min(table)
    lower = [p for p in table if p < base]
    if (len(lower) < 16 or set(lower) != set(range(first, first+10, 2))
            or boot[first:first+10] != b'\xfe\xe7'*5):
        return None
    local = {p for p in table if p >= base+len(table)*4 and thumb_entry(body, p-base)}
    if not local or not _calls(body, local, base, boot):
        return None
    return _candidate(body, base, table, set(),
                      'Thumb dispatch page, five external trap defaults and two direct BL targets in boot bank')


def tagged(data, start, revision, footer, *, base, boot=None):
    """Revision-labelled pages and a possible dispatch slot between two labels."""
    found = []
    for pos in range(start, min(start+16*PAGE, len(data)-PAGE+1), PAGE):
        end = pos+PAGE
        tag = data[end-footer:end]
        if (boot is not None and not any(tag) and pos >= start+PAGE and end+PAGE <= len(data)
                and data[pos-footer:pos] == (revision+b' SMIVU').ljust(16)+bytes(footer-16)
                and data[end+PAGE-footer:end+PAGE] == (revision+b' ERRHDL').ljust(16)+bytes(footer-16)):
            body = _content(data, pos, end, footer)
            # Some revisions leave only defaults here. Require a local callback,
            # five trap targets, calls back to boot, and the same table width.
            tables = [front_table(data[p:p+PAGE]) for p in (pos-PAGE, pos, end)]
            if (len({len(t) for t in tables}) == 1 and len({min(t) for t in tables if t}) == 1
                    and (candidate := trap_page(body, base, boot))):
                found.append((pos, len(body), candidate))
            continue
        if (tag[:6] != revision or tag[6:7] != b' ' or
                tag[6:16].strip(b' \0') not in _ROLES or any(tag[16:])):
            continue
        body = _content(data, pos, end, footer)
        candidate = trap_page(body, base, boot) if boot is not None else local_page(body)
        if candidate and candidate['base'] == base:
            found.append((pos, len(body), candidate))
    return found


def _isolated_layout(body, table, low, repeated):
    start = len(table)*4
    if len(table) <= 64:
        # Five consecutive halfword defaults and a single group of callbacks
        # aligned to a 16 KiB slot. External targets cannot be verified here.
        traps = set(range(min(low), min(low)+10, 2))
        local = low-traps
        if (len(body) > PAGE or not repeated <= traps or not traps < low or
                not thumb_push(body, start) or len({p & -PAGE for p in local}) != 1):
            return
        base = min(local) & -PAGE
        hits = {p for p in local if p >= base+start and thumb_entry(body, p-base)}
        if (base > max(traps) and hits and
                all(p >= base+start and body[p-base:p-base+2] == b'\x70\x47' for p in local-hits)):
            yield base, hits
    elif len(table) >= 96:
        # All callbacks above the repeated defaults must agree. Discard
        # competing page-aligned placements, including partial suffixes.
        top = {p for p in low if p > max(repeated)}
        for base in range((max(repeated)+4096) & -4096, max(low)+1, 4096):
            local = {p for p in top if p >= base}
            if (len(local) >= 2 and start <= min(local)-base <= 2048
                    and all(thumb_entry(body, p-base) for p in local)):
                yield base, local


def isolated_page(body):
    """Sparse dispatch with two repeated defaults and independent local calls."""
    if not 1024 <= len(body) <= 0x14000 or len(body) % 4:
        return None
    table = front_table(body)
    if len(table) < 32:
        return None
    low = {p for p in table if p < 1 << 20}
    repeated = {p for p, n in Counter(table).items() if p in low and n >= 8}
    if len(repeated) < 2:
        return None
    placements = list(_isolated_layout(body, table, low, repeated))
    if len(placements) != 1:
        return None
    base, entries = placements[0]
    start = len(table)*4
    lower, local = set(), set()
    for _, dest in thumb_branches(body, base, start, len(body)):
        if dest < base:
            lower.add(dest)
        elif dest >= base+start and thumb_push(body, dest-base):
            local.add(dest)
    if len(lower) < 8 or len(local) < (6 if len(table) <= 64 else 12):
        return None
    seeds = dict.fromkeys([*sorted(entries), *sorted(local)[:64]], True)
    return arm_candidate(base, seeds, entries | local,
                         f'Unique sparse Thumb table placement, {len(local)} local callees and '
                         f'{len(lower)} distinct lower BL targets (external bytes unverified)', thumb=True)
