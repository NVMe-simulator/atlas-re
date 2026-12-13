"""Version-matched Thumb overlays following SMI reset banks.

The distance between reset vectors can include padding. A later dispatch
table can reuse the same address range as part of the preceding program.
Use separate modules for those ranges, preserving their source coordinates.
"""
import re
from collections import Counter

from .arm_vectors import arm_candidate, thumb_callees, thumb_entry, word_at
from ..containers.package_layout import arm_banks
from .smi_dispatch import dispatch_slot, front_table, refine_banks
from .smi_pages import PAGE, tagged
from .smi_slots import _BOOT_FOOTER, _content


_WIDE_BOOT = re.compile(rb'([A-Z][A-Z0-9]{5})    BOOT\x00{50}')
_WIDE_BOARD = re.compile(rb'[A-Z0-9 ]{4}[A-Z0-9]{4}\x00\x00')
_ROLES = (b'BOOT2', b'ISP', b'ISP2', b'NVME', b'SMIVU', b'MUVU', b'SPDM', b'RPMB')


def _tag(revision, role):
    return revision + role.rjust(8) + bytes(50)


def _low(data, start, stride, revision, resident, footer):
    banks = []
    pos = start
    for _ in range(16):
        end = pos+stride
        if end > len(data):
            break
        tag = data[end-footer:end]
        role = tag[6:16].strip(b' \0')
        expected = (_tag(revision, role) if footer == 64 else
                    (revision+b' '+role).ljust(16))
        # A blank revision is only accepted for RPMB after a matching SPDM
        # slot. Both tables must independently call back into this resident.
        blank = (banks and banks[-1][0] == pos-stride and footer == 64
                 and tag == _tag(b' '*6, b'RPMB') and data[pos-64:pos] == _tag(revision, b'SPDM'))
        if role not in _ROLES or (tag != expected and not blank):
            break
        body = _content(data, pos, end, footer)
        if candidate := dispatch_slot(body, stride, resident):
            banks.append((pos, len(body), candidate))
        pos = end
    return banks, pos


def dual(data, mid, revision, boot):
    """Two 128 KiB reset banks, then 64 KiB overlays and 16 KiB pages."""
    stride = 0x10000
    resident = memoryview(data)[mid:mid+stride-16]
    if data[mid+stride-16:mid+stride-10] != revision:
        return []
    main, stop = _low(data, mid+2*stride, stride, revision, resident, 16)
    if main:
        main.extend(tagged(data, stop, revision, 48, boot=boot, base=2*stride-PAGE))
    return main


def _distant(body, resident):
    """Local high callbacks plus absolute Thumb LDR PC veneers into low code."""
    table = front_table(body)
    if not table or not any(count >= 8 and resident[p:p+4] == b'\x00\xbf\x70\x47'
                            for p, count in Counter(table).items()):
        return None
    origins = {p & ~0xffff for p in table if 0x10100000 <= p < 0x10200000}
    if len(origins) != 1:
        return None
    base = origins.pop()
    start = len(table)*4
    local = {p for p in table if p >= base+start and thumb_entry(body, p-base)}
    if not local:
        return None
    back = set()
    for at in range(start, len(body)-7, 4):
        if word_at(body, at) == 0xf000f8df:
            dest = word_at(body, at+4)
            if dest & 1 and thumb_entry(resident, dest-1):
                back.add(dest-1)
    callees = thumb_callees(body, base, start, len(body))
    if len(back) < 8 or len(callees) < 3:
        return None
    entries = dict.fromkeys([*sorted(local), *sorted(callees)[:64]], True)
    return arm_candidate(base, entries, local | callees,
                         f'High Thumb dispatch, resident default return, {len(back)} resident veneer targets '
                         'and local BL callees', thumb=True)


def _four(data, banks, revision):
    from .smi_soft import error_pages
    size = 0x28000
    if (len(banks) != 4 or [a for a,_,_ in banks] != list(range(0, 4*size, size))
            or data[2*size-64:2*size] != _tag(revision, b'BOOT1')
            or data[3*size-64:3*size] != _tag(revision, b'BOOT2')):
        return banks
    resident = memoryview(data)[3*size:4*size]
    result = list(banks)
    start = 4*size+0x10000
    origins = set()
    for i, role in enumerate((b'NVME', b'NVME2', b'SMIVU', b'SPDM')):
        pos = start+i*0x10000
        end = pos+0x10000
        if data[end-64:end] != _tag(revision, role):
            break
        body = _content(data, pos, end, 64)
        candidate = _distant(body, resident)
        if candidate:
            origins.add(candidate['base'])
            result.append((pos, len(body), candidate))
    if len(result) < 6 or len(origins) != 1:
        return banks
    pages = tagged(data, start+4*0x10000, revision, 64, base=size-PAGE)
    extra = error_pages(data, pages[-1][0]+PAGE, data[:size], resident) if pages else []
    return result + pages + extra


def _two(data, banks, revision):
    from .smi_soft import paired_pages
    stride = 0x14000
    mid = 0x30000
    if len(banks) != 2 or banks[1][0] != mid:
        return banks
    # Recompute the reset proof and every seed inside the corrected bounds.
    result = []
    for pos in (0, mid):
        bounded = arm_banks(data[pos:pos+2*stride], standalone=True)
        if not bounded:
            return result
        _, n, candidate = bounded[0]
        result.append((pos, n, candidate))
    if (any(data[2*stride:mid]) or data[mid+stride-16:mid+stride-10] != revision
            or not _WIDE_BOARD.fullmatch(data[mid+stride-10:mid+stride])
            or data[mid+2*stride-64:mid+2*stride] != _tag(revision, b'BOOT1')):
        return result
    resident = memoryview(data)[mid:mid+stride-16]
    first = _content(data, mid+stride, mid+2*stride, 64)
    if not dispatch_slot(first, stride, resident):
        return result
    main, stop = _low(data, mid+2*stride, stride, revision, resident, 64)
    extra = paired_pages(data, stop, data[:2*stride], resident, main)
    return result + main + extra + tagged(data, stop, revision, 64, base=2*stride-PAGE)


def tagged_banks(data, banks):
    if not banks or banks[0][0] or any(c['base'] for _,_,c in banks):
        return banks
    wide = _WIDE_BOOT.fullmatch(data[0x28000-64:0x28000])
    if wide:
        if len(banks) == 4:
            return _four(data, banks, wide[1])
        return _two(data, banks, wide[1])
    refined = refine_banks(data, banks)
    if len(refined) > len(banks):
        mid = banks[1][0]
        tag = _BOOT_FOOTER.fullmatch(data[mid-16:mid])
        end = mid+banks[1][1]
        if tag and end == mid*2:
            last = refined[-1][0]+mid//2
            refined.extend(tagged(data, last, tag[1], 16, base=mid-PAGE))
    return refined
