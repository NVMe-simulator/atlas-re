"""SMI service programs and mutually exclusive ARM slots.

The service header and terminal exception-return sequence delimit a program.
An independent table of Thumb addresses, direct calls and prologues establish
the load hypothesis. Reused addresses always belong to separate programs.
"""
from itertools import chain, groupby
import re

from .api import Bank, Format, Layout
from ..mapping.arm_links import references, targets
from ..mapping.arm_vectors import arm_candidate, thumb_entry, thumb_interworking, thumb_links, word_at
from ..mapping.callbacks import _arm_save
from ..common import digest
from ..mapping.load_map import region

_HEADER = re.compile(rb'SM(?:ISECNVME[A-Z0-9]{6}|SECPCIE[A-Z0-9]{7}|SEC[A-Z0-9 ]{11})')
_SPLIT = re.compile(rb'(?:NC|PB)SECU[A-Z0-9]{6}....[0-9a-f]{8}(?:DEBUGXXX|NORMALXX)', re.DOTALL)
_END = bytes.fromhex('f7fffffafdffffeafeffffea0ef0b0e1')
_VENEER = b'\xdf\xf8\x00\xf0'
_ROLE = re.compile(rb'[A-Z][A-Z0-9]{5} SEC(?:BASE [0-9? ]| (?:BOOT |BOOT2|NVME |ISP  |MUVU ))')
_PAGE = 0x4000
_SMALL, _WIDE = 2*_PAGE, 4*_PAGE


def _program(data):
    if (not _PAGE <= len(data) <= 8*_PAGE or len(data)%4 or not _HEADER.fullmatch(data[:16])
            or not data.endswith(_END)):
        return None
    entries = []
    for pos in range(16, 0x400, 4):
        value = word_at(data, pos)
        if not value:
            break
        if not value & 1 or len(entries) >= 64:
            return None
        entries.append(value-1)
    if len(set(entries)) < 16 or len(set(entries)) != len(entries):
        return None
    # The first KiB holds the directory. Test all aligned bases that
    # accommodate every entry. Reject a second plausible placement.
    fits = []
    for base in range(min(entries) & ~(_PAGE-1), max(0, max(entries)-len(data)), -_PAGE):
        if base+len(data) > 2**32 or min(entries)-base < 0x400:
            continue
        hits = [p for p in entries if thumb_entry(data, p-base)]
        if len(hits)*2 >= len(entries) and len(hits) >= 8:
            fits.append((base, hits))
    if len(fits) != 1:
        return None
    base, hits = fits[0]
    calls = {target for _, target in thumb_links(data, base, 0x400, len(data))}
    if len(calls) < 32:
        return None
    proposal = arm_candidate(base, dict.fromkeys(hits, True), hits,
                             'SMI service header, ARM return sequence, Thumb callbacks and local BL', thumb=True)
    proposal['regions'] = [region(0x400, len(data)-0x400, base+0x400)]
    return proposal


def _split_program(data):
    """A table precedes a separate settings area and a long erased gap.

    Recover the first code byte from the end of the gap. A word-aligned
    table and an all-odd table denote different instruction sets here.
    """
    if (not _PAGE <= len(data) <= 16*_PAGE or len(data)%4 or not _SPLIT.match(data)
            or not data.endswith(_END[-8:])):
        return None
    fill = data.find(b'\xff'*4096, 0x400)
    if fill < 0:
        return None
    start = len(data)-len(data[fill:].lstrip(b'\xff'))
    if start%4096 != 0x400 or len(data)-start < _PAGE:
        return None
    values = []
    for pos in range(32, 0x124, 4):
        value = word_at(data, pos)
        if not value:
            break
        values.append(value)
    if not 16 <= len(values) <= 64 or len(set(values)) != len(values):
        return None
    thumb = bool(values[0] & 1)
    if any(v & 1 != thumb or not thumb and v%4 for v in values):
        return None
    entries = [v & ~1 for v in values]
    check = thumb_entry if thumb else _arm_save
    fits = []
    for base in range((min(entries)-start) & ~4095, max(-1, max(entries)-len(data)), -4096):
        if base+len(data) > 2**32:
            continue
        hits = [p for p in entries if check(data, p-base)]
        if len(hits)*4 >= len(entries)*3:
            fits.append((base, hits))
    if len(fits) != 1:
        return None
    base, hits = fits[0]
    body = bytes(data[start:])
    local = targets(references(body), base+start, body, base+start, relative_only=True)
    if sum(mode == thumb for mode in local.values()) < 32:
        return None
    proposal = arm_candidate(base, dict.fromkeys(hits, thumb), hits,
                             'SMI split service, absolute handlers and local calls after erased gap', thumb=thumb)
    proposal['regions'] = [region(start, len(body), base+start)]
    return proposal


def _veneers(data, start):
    """Two or more successive LDR.W PC,[PC,#0] with distinct absolute destinations."""
    first = word_at(data, start+4)
    return (data.startswith(_VENEER, start) and data.startswith(_VENEER, start+8)
            and first and word_at(data, start+12) not in (0, first))


def _tables(data, lower, limit):
    """An aligned list of distinct Thumb addresses into the final mapped page."""
    run = []
    end = limit & ~3
    for pos in range(lower, end+4, 4):
        value = word_at(data, pos) if pos < end else 0
        if value & 1 and 0x10000000 <= value < 0xf0000000:
            run.append(value-1)
        else:
            if 16 <= len(run) <= 64 and len(set(run)) == len(run):
                origin = min(run) & ~(_PAGE-1)
                start = pos-4*len(run)
                base = origin-lower
                if max(run)-base < start:
                    hits = [p for p in run if thumb_entry(data, p-base)]
                    if len(hits) >= 8 and 2*len(hits) >= len(run):
                        yield start, base, hits
            run = []


def _cross(data, split, stop):
    """The upper page also calls functions in the low part of the same slot."""
    targets = set()
    for _, dest, thumb in thumb_interworking(data, 0, split, stop):
        if dest+4 > split:
            continue
        if thumb:
            if thumb_entry(data, dest) or data.startswith(_VENEER, dest):
                targets.add(dest)
        elif dest%4 == 0 and word_at(data, dest) >> 16 == 0xe92d:
            targets.add(dest)
    return len(targets) >= 5


def _slot(data):
    size = len(data)
    if size not in (_SMALL, _WIDE):
        return None
    split = size-_PAGE
    first = data.find(_VENEER, 0, 68)
    if first not in (0, 36, 64):
        return None
    if first == 36 and (size != _WIDE or word_at(data, 0) != 0x20082040 or any(data[28:36])):
        return None
    if not _veneers(data, first) or not _veneers(data, split):
        return None
    if size == _SMALL:
        end = size-16
    else:
        end = len(data.rstrip(b'\x00'))-16
    if end <= split or end%4 or not _ROLE.fullmatch(data[end:end+16]):
        return None
    tables = list(_tables(data, split, end))
    if len(tables) != 1:
        return None
    stop, base, hits = tables[0]
    if base%size or not _cross(data, split, stop):
        return None
    # The wide variant stores the same label before the trailing fill.
    # Omit the gap between the two pages, the label and trailing padding.
    low = (len(data[:split].rstrip(b'\x00'))+3) & ~3
    high = (len(data[:end].rstrip(b'\x00'))+3) & ~3
    if low <= first or high <= stop:
        return None
    proposal = arm_candidate(base, dict.fromkeys(hits, True), hits,
                             'SMI labelled slot, local Thumb callbacks and cross-page BL/BLX', thumb=True)
    proposal['regions'] = [region(first, low-first, base+first), region(split, high-split, base+split)]
    if b' SEC BOOT' in data[end:end+16]:
        proposal['code_scope'] = 'boot_loader'
    return proposal


def _short(data):
    """Single callback page followed by erased bytes in a 32 KiB slot."""
    if len(data) != _SMALL or not _veneers(data, 0):
        return None
    end = len(data.rstrip(b'\xff'))
    if not 512 <= end <= _PAGE:
        return None
    tables = list(_tables(data, 0, end))
    if len(tables) != 1:
        return None
    stop, base, hits = tables[0]
    if base%_SMALL or stop < 512 or len(hits) < 12:
        return None
    lower = {dest for _, dest, thumb in thumb_interworking(data, base, 0, stop)
             if thumb and 0 < base-dest <= 0x80000}
    if len(lower) < 12:
        return None
    proposal = arm_candidate(base, dict.fromkeys(hits, True), hits,
                             'SMI erased slot tail, absolute veneers and local Thumb callback table', thumb=True)
    proposal['regions'] = [region(0, (end+3)&~3, base)]
    return proposal


def _tagged(data):
    """A32 slot with a local table, calls to lower addresses and an end tag."""
    if (len(data) != _SMALL or not data.endswith(b'SM2508SecBaseTag')
            or word_at(data, 0) != 0xe51ff004 or word_at(data, 4) >= 0x20000):
        return None
    end = len(data[:-16].rstrip(b'\xff'))
    if not 4096 <= end <= _PAGE or end%4 or data[end-32:end] != b'2'*32:
        return None
    words = (word_at(data, i) for i in range(0, end, 4))
    tables = []
    for base, values in groupby(words, lambda v: v & ~(_SMALL-1)):
        if base < 0x10000000:
            continue
        run = list(values)
        if (not 24 <= len(run) <= 64 or len(set(run)) != len(run)
                or any(v%4 or v-base >= end for v in run)):
            continue
        hits = [v for v in run if _arm_save(data, v-base)]
        if len(hits) >= 12 and len(hits)*3 >= len(run):
            tables.append((base, hits))
    if len(tables) != 1:
        return None
    base, hits = tables[0]
    body = bytes(data[:end])
    internal = targets(references(body), base, body, base, relative_only=True)
    if sum(not mode for mode in internal.values()) < 8:
        return None
    proposal = arm_candidate(base, dict.fromkeys(hits, False), hits,
                             'SM2508 tagged A32 slot, local handler table and direct calls')
    proposal['regions'] = [region(0, end, base)]
    return proposal


def linked(resident, slot):
    """Prove that a standalone short slot calls into this particular resident."""
    if (0x20000 <= len(resident)+16 <= 0x200000 and (len(resident)+16)%0x20000 == 0
            and (proposal := _tagged(slot))):
        base = proposal['base']
        origin = base-len(resident)-16
        if origin < 0 or origin%0x1000000:
            return None
        code = bytes(slot[:proposal['regions'][0]['file_size']])
        calls = targets(references(code), base, resident, origin, relative_only=True)
        if sum(not mode for mode in calls.values()) >= 12:
            proposal['linked_bank'] = dict(base=origin, sha256=digest(resident))
            return proposal
        return None
    if not 0x10000 <= len(resident) <= 0x80000 or not (proposal := _short(slot)):
        return None
    base = proposal['base']
    if base % 0x100000 != 0x80000:
        return None
    origin = base-0x80000
    destinations = {target for _, target, thumb in thumb_interworking(
        slot, base, 0, proposal['regions'][0]['file_size'])
        if thumb and thumb_entry(resident, target-origin)}
    if len(destinations) >= 8:
        proposal['linked_bank'] = dict(base=origin, sha256=digest(resident))
        return proposal


def parse(data):
    if candidate := _program(data) or _split_program(data) or _slot(data) or _short(data) or _tagged(data):
        return Layout('smi_service', (Bank(0, len(data), 'service.bin', candidate),),
                      code_scope=candidate.get('code_scope'))


def banks(data, begin=0):
    """Look only in an already established SMI region, keeping all offsets local."""
    results = []
    headers = ((match, _END, _program, 8*_PAGE) for match in _HEADER.finditer(data, begin))
    split = ((match, _END[-8:], _split_program, 16*_PAGE) for match in _SPLIT.finditer(data, begin))
    for index, (match, marker, parse_main, limit) in enumerate(chain(headers, split)):
        if index >= 8:
            return []
        at = match.start()
        tail = data.find(marker, at+_PAGE-len(marker), at+limit)
        if tail < 0:
            continue
        end = tail+len(marker)
        if (end+4096 > len(data) or data[end:end+4096] != b'\xff'*4096
                or not (main := parse_main(data[at:end]))):
            continue
        results.append(Bank(at, end-at, 'service.bin', main))
        # A family may leave one or more slots unused. The service
        # address is never assigned to these preceding programs.
        for size in (_SMALL, _WIDE):
            for start in range(at-size, max(begin-1, at-16*size-1), -size):
                if data.find(_VENEER, start, start+68) < 0:
                    continue
                slot = data[start:start+size]
                candidate = _slot(slot)
                if start+size == at and not candidate:
                    candidate = _short(slot)
                if candidate:
                    results.append(Bank(start, size, f'slot_{start:x}.bin', candidate))
    results.sort(key=lambda b: b.offset)
    if any(a.offset+a.size > b.offset for a, b in zip(results, results[1:])):
        return []
    return results


SMI_SERVICE = Format('smi_service', parse)
