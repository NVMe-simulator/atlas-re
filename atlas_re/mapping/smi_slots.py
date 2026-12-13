"""Stored SMI slot geometry. These checks do not select an ISA or load map."""
import re

from .arm_vectors import word_at

_PAGE = 4096
_MAX_SLOT = 512 * 1024
_BOOT_FOOTER = re.compile(rb'([A-Z][A-Z0-9]{5}) BOOT {5}')
_BOARD = re.compile(rb'[A-Z0-9] [A-Z0-9]{2} [A-Za-z0-9_-]+ *')
_ROLE = re.compile(rb'(BOOT[0-9]|NVME|ISP|SMIVU|ERRHDL) *')
_ZERO_PAGE = re.compile(b'\x00{4096}')


def _odd_tables(data, start, end):
    """Aligned runs in the local 32-bit address space of these small banks."""
    run = []
    for offset in range(start, end - 3, 4):
        word = word_at(data, offset)
        if word & 1 and word <= 2 * _MAX_SLOT:
            run.append(word - 1)
        else:
            if len(run) >= 8:
                yield offset - 4 * len(run), run
            run = []
    if len(run) >= 8:
        yield (end & ~3) - 4 * len(run), run


def _content(data, start, end, footer=16):
    # Avoid mapping the transport footer or crossing a missing run to later
    # data at an unestablished address. Keep the final aligned literal word.
    pad = _ZERO_PAGE.search(data, start, end - footer)
    stop = (pad.start() + 3) & ~3 if pad else end - footer
    return memoryview(data)[start:stop]


def _slots(data, at):
    if (len(data)-at < _PAGE or data[at+3] != 0xea or
            not re.search(rb'SM[0-9]{4}[A-Z]{0,3}-RrTable', data[at:at+_PAGE])):
        return None
    ends = range(at+_PAGE, min(len(data), at+_MAX_SLOT) + 1, _PAGE)
    for boot_end in ends:
        boot_footer = _BOOT_FOOTER.fullmatch(data[boot_end - 16:boot_end])
        if boot_footer:
            break
    else:
        return None
    revision = boot_footer[1]
    for resident_end in range(boot_end + _PAGE, min(len(data), boot_end + _MAX_SLOT) + 1, _PAGE):
        footer = data[resident_end - 16:resident_end]
        if footer.startswith(revision) and _BOARD.fullmatch(footer[6:]):
            break
    else:
        return boot_end, None, boot_end
    stride = resident_end - boot_end
    stop = resident_end
    for start in range(resident_end, min(len(data), resident_end + 32 * stride), stride):
        end = start + stride
        if end > len(data):
            break
        footer = data[end - 16:end]
        if not footer.startswith(revision + b' ') or not _ROLE.fullmatch(footer[7:]):
            break
        stop = end
    return boot_end, resident_end, stop


def compact_slots(data, boot_end, stride, stop):
    """Four smaller, revision-matched overlays after a delimited spacer."""
    size = stride // 4
    revision = data[boot_end-16:boot_end-10]
    if (size < _PAGE or size % _PAGE or stop+2*stride > len(data)
            or data[stop:stop+16] != b'0'*16 or data[stop+stride-16:stop+stride] != b'0'*16):
        return []
    starts = range(stop+stride, stop+2*stride, size)
    for pos, role in zip(starts, (b'ISP', b'NVME', b'SMIVU', b'ERRHDL'), strict=True):
        if data[pos+size-16:pos+size] != (revision+b' '+role).ljust(16):
            return []
    return list(starts)


def overlay_size(data, at):
    slots = _slots(data, at)
    if slots and slots[1] and slots[2] > slots[1]:
        boot_end, resident_end, stop = slots
        stride = resident_end-boot_end
        if compact_slots(data, boot_end, stride, stop):
            stop += 2*stride
        if stop-at == 0xa0000 and _cl1_suffix(data, at):
            return 0x114000
        return stop-at


def _cl1_suffix(data, at):
    """SSSTC CL1, extending past the last compact overlay through the final padded page."""
    if at+0x114000 > len(data):
        return False
    revision = data[at+0xb7ff0:at+0xb7ff6]
    if not re.fullmatch(rb'[A-Z][A-Z0-9]{5}', revision):
        return False
    for i in range(4):
        pos = at+0xb8000+i*0x8000
        if data[pos-16:pos] != revision+b' SECBASE '+bytes([48+i]):
            return False
    return (re.fullmatch(rb'SM2262SecAPI[0-9]{4}', data[at+0xedff0:at+0xee000])
            and not any(data[at+0xee000:at+0xf0000])
            and data.startswith(b'SM2263AABTA', at+0xf0000)
            and data.startswith(b'SM2263AABOOTTail', at+0xf17f0)
            and data.startswith(b'SM2263AAExtTail\x00', at+0xf4790)
            and not data[at+0xf4800:at+0x100000].strip(b'\xff')
            and data.startswith(b'ISP Rev:', at+0x100000)
            and data.startswith(b'CUS-', at+0x100018)
            and data[at+0x100024:at+0x100030].isdigit()
            and not any(data[at+0x101000:at+0x110000])
            and len(set(data[at+0x110000:at+0x110100])) > 1
            and not any(data[at+0x110100:at+0x114000]))
