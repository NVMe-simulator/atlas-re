"""SMI multi-hd service programs and optional ECH pages in a vector-bank gap."""
from collections import defaultdict
import re
import struct

from .api import Bank, Format, Layout
from .smi_ech import _STAMP
from ..mapping.arm_links import references, targets
from ..mapping.arm_vectors import arm_candidate, thumb_entry, thumb_links, word_at
from ..mapping.callbacks import _arm_save
from ..mapping.literal_pools import _literals
from ..mapping.load_map import region


_HEADER = b'@(#)0000multi-hd'
_FOOTER = (b'\x55'*5+bytes(11))*2
_SLOT = 0x4000
_SIZES = (0x20000, 0x40000)
_PAGE = re.compile(rb'ECH[0-9]{4}TCGBASEFW')


def _main(data):
    if (len(data) not in _SIZES or not data.startswith(_HEADER, 16)
            or not data.startswith(b'@(#)SecAPI ', 0x30)
            or not re.fullmatch(rb'SM[0-9]{4}[A-Z]{2}[0-9]{8}', data[-48:-32])
            or not data.endswith(_FOOTER) or word_at(data, len(data)-52) != 1):
        return None
    version, previous, base, settings = struct.unpack_from('<4I', data)
    split = settings-base
    if (not previous or version != previous+1 or not base or base%0x10000 or base+len(data) > 2**32
            or split%4 or not _SLOT <= split < len(data)-64 or not data.startswith(b'OPALH', split)):
        return None
    # The first nonempty entry points directly past the header. Check every
    # remaining entry against the same code span before testing prologues.
    calls = [v for v, in struct.iter_unpack('<I', data[0x54:0x400]) if v]
    if not 16 <= len(calls) <= 64 or calls[0] & ~1 != base+0x400 or len(set(calls)) != len(calls):
        return None
    thumb = bool(calls[0] & 1)
    if any(v & 1 != thumb or not thumb and v%4 or not base+0x400 <= v < settings for v in calls):
        return None
    check = thumb_entry if thumb else _arm_save
    entries = [v & ~1 for v in calls]
    hits = [v for v in entries if check(data, v-base)]
    if len(hits) < 5 or hits[0] != entries[0]:
        return None
    code = bytes(data[0x400:split])
    local = targets(references(code), base+0x400, code, base+0x400, relative_only=True)
    if sum(mode == thumb for mode in local.values()) < 32:
        return None
    candidate = arm_candidate(base, dict.fromkeys(hits, thumb), hits,
                              'SMI multi-hd header, absolute callbacks, settings pointer and local calls', thumb=thumb)
    candidate['regions'] = [region(0x400, len(code), base+0x400)]
    return candidate


def _page(data):
    if (len(data) != _SLOT or not _PAGE.match(data) or not data.endswith(_STAMP)
            or word_at(data, 16) != 0xf000f8df or not thumb_entry(data, 24)):
        return None
    end = (len(data[:-32].rstrip(b'\0'))+3) & ~3
    if end < 1024:
        return None
    # Each active page publishes its *own* callbacks via PC-relative LDR.
    # A tag also occurs on an erased page, so it cannot establish a map.
    groups = defaultdict(set)
    for site, literal, value in _literals(data[:end]):
        base = value & ~(_SLOT-1)
        if (value & 1 and base >= 0x10000000 and 16 < site < literal and
                16 <= value-1-base < literal and thumb_entry(data, value-1-base)):
            groups[base].add(value-1)
    valid = [(base, hits) for base, hits in groups.items() if 4 <= len(hits) <= 64]
    if len(valid) != 1:
        return None
    base, hits = valid[0]
    local = {target for _, target in thumb_links(data, base, 16, end)}
    if len(local) < 3:
        return None
    entries = [base+24, *sorted(hits | set(sorted(local)[:32]))]
    candidate = arm_candidate(base, dict.fromkeys(entries, True), hits,
                              'ECH service page with local PC-relative callback references and direct BL', thumb=True)
    candidate['regions'] = [region(16, end-16, base+16)]
    return candidate


def parse(data):
    if candidate := _main(data) or _page(data):
        return Layout('smi_multi', (Bank(0, len(data), 'multi.bin', candidate),))


def banks(data, begin=0):
    pos = data.find(_HEADER, begin+16)
    if pos < 0:
        return []
    start = pos-16
    for size in _SIZES:
        end = start+size
        if end > len(data) or not (candidate := _main(data[start:end])):
            continue
        result = [Bank(start, size, 'multi.bin', candidate)]
        for at in range(end, min(len(data)-_SLOT+1, end+32*_SLOT), _SLOT):
            page = data[at:at+_SLOT]
            if not _PAGE.match(page) or not page.endswith(_STAMP):
                break
            if item := _page(page):
                result.append(Bank(at, _SLOT, f'multi_{at:x}.bin', item))
        return result
    return []


SMI_MULTI = Format('smi_multi', parse)
