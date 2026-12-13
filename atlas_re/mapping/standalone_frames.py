"""Identify stripped AArch64 and MIPS32 programs with matching frames, calls and callbacks."""
import re
import struct

from .frame_tables import callback_tables


# Only run the frame checks at plausible, word-aligned starts. Count complete
# frames, including a corresponding restore and return in the same routine.
_A64 = re.compile(rb'\xfd\x7b[\x80-\xbf]\xa9|\xff.[\x00-\x3f]\xd1\xfd\x7b', re.S)
_MIPS = {
    'little': re.compile(rb'.[\x80-\xff]\xbd\x27..\xbf\xaf', re.S),
    'big': re.compile(rb'\x27\xbd[\x80-\xff].\xaf\xbf..', re.S),
}


def _a64(words, start):
    """Match STP x29,x30 with LDP and RET, with implicit or separate SP adjustment."""
    if len(words) < 4:
        return None
    separate = words[0] & 0xffc003ff == 0xd10003ff
    if separate:
        frame = (words[0] >> 10) & 0xfff
        save = words[1]
        slot = (save >> 15) & 127
        if save & 0xffc07fff != 0xa9007bfd or slot >= 64 or slot*8+16 > frame:
            return None
        restore = save | 0x00400000
        adjust = 0x910003ff | (frame << 10)
    else:
        if words[0] & 0xffc07fff != 0xa9807bfd:
            return None
        frame = (128 - ((words[0] >> 15) & 127)) * 8
        if frame > 504:
            return None
        restore = 0xa8c07bfd | ((frame//8) << 15)
    if not frame or frame % 16:
        return None
    calls = set()
    for i, word in enumerate(words):
        if word == 0xd65f03c0:
            previous = words[max(0, i-6):i]
            if restore not in previous or (separate and previous[-1] != adjust):
                return None
            return calls
        if i and (word & 0xffc07fff == 0xa9807bfd or word & 0xffc003ff == 0xd10003ff):
            break
        if word >> 26 == 0x25:
            # BL has a signed PC-relative displacement in units of four bytes.
            calls.add(start + 4*i + 4*((word & 0x1ffffff) - (word & 0x2000000)))


def _mips(words, start):
    """The saved RA slot must be restored before JR RA and its delay slot."""
    if len(words) < 5:
        return None
    frame = 0x10000 - (words[0] & 0xffff)
    if not 8 <= frame < 0x8000 or frame % 8 or words[1] != 0xafbf0000 + frame - 4:
        return None
    restore = 0x8fbf0000 + frame - 4
    adjust = 0x27bd0000 + frame
    calls = set()
    for i, word in enumerate(words[:-1]):
        if word == 0x03e00008:
            if restore not in words[max(0, i-5):i] or adjust not in (words[i-1], words[i+1]):
                return None
            return calls
        if i and word & 0xffff8000 == 0x27bd8000:
            break
        if word >> 26 == 3:
            calls.add((start + 4*i, (word & 0x3ffffff)*4))


def _frames(data, pattern, order, reader):
    starts, calls = set(), set()
    count = 0
    for hit in pattern.finditer(data):
        at = hit.start()
        if at % 4:
            continue
        count += 1
        if count > 2048:
            return set(), set()
        n = min(256, (len(data)-at)//4)
        words = struct.unpack_from(order + str(n) + 'I', data, at)
        linked = reader(words, at)
        if linked is not None:
            starts.add(at)
            calls.update(linked)
    return starts, calls


def _candidates(data, starts, calls, arch, endian):
    if len(starts) < 4 or len(calls) < 3:
        return
    width = 8 if arch == 'AARCH64' else 4
    language = arch + (':LE:' if endian == 'little' else ':BE:') + ('64:v8A' if width == 8 else '32:default')
    for base, hits in callback_tables(data, width, starts, endian).items():
        if arch == 'MIPS':
            # JAL takes the high four bits of the address of the delay slot.
            local = {(((base+site+4) & 0xf0000000) | low) - base for site, low in calls}
        else:
            local = calls
        shared = local & hits
        if len(shared) < 3:
            continue
        pointers = [base+v for v in sorted(hits)]
        seeds = list(dict.fromkeys([base+min(starts), *pointers, *(base+s for s in sorted(local & starts))]))[:96]
        yield dict(isa=arch, language=language, endian=endian, base=base, entry=seeds[0], seeds=seeds,
                   thumb=False, score=1, anchors=len(hits), pointer_targets=pointers[:96],
                   reason=f'{len(hits)} {arch} callback frames with balanced return address saves, '
                          f'{len(shared)} also reached by direct calls')


def framed_bank(data):
    if not 128 <= len(data) <= 8 << 20:
        return None
    candidates = []
    # A64 instruction words are little endian even when data is big endian.
    if b'\xc0\x03\x5f\xd6' in data:
        starts, calls = _frames(data, _A64, '<', _a64)
        for endian in ('little', 'big'):
            candidates.extend(_candidates(data, starts, calls, 'AARCH64', endian))
    for endian, pattern in _MIPS.items():
        if (0x03e00008).to_bytes(4, endian) in data:
            starts, calls = _frames(data, pattern, '<' if endian == 'little' else '>', _mips)
            candidates.extend(_candidates(data, starts, calls, 'MIPS', endian))
    return candidates[0] if len(candidates) == 1 else None
