"""Locate self-delimiting updates inside an otherwise unrecognised outer file."""
import re
import struct

from .api import Format, Framing, Layout
from .smi import _SLOT, _tag, has_header
from .smi_ech import extent as ech_extent
from ..common import IntegrityError
from ..containers.fluf_layout import fluf_bot_metadata, fluf_size
from ..containers.hynix_layout import hynix_sections
from ..containers.package_layout import arm_banks, digest_directory, mas_directory
from ..containers.phison_layout import phison_layout, single_header
from ..containers.signed_ranges import phison_ranges
from ..containers import smi_directory
from ..mapping.smi_overlay import smi_overlay_banks
from ..mapping.smi_slots import overlay_size


def _word(data, at):
    return struct.unpack_from('<I', data, at)[0]


def _ech_size(data, at):
    if not at%512 and has_header(data):
        return None  # The top-level vector reader owns the original coordinate system.
    stop = at+2*_SLOT
    if stop <= len(data) and _tag(data, at+_SLOT, 0x11) and _tag(data, stop, 0x11):
        return ech_extent(data, at)


def _digest_size(data, at):
    if (len(data)-at < 2048 or data[at:at+4] == b'nvm '
            or not re.fullmatch(rb'SM[0-9A-Z]{6}HEAD', data[at+244:at+256])):
        return None  # The RSA3 variant needs the mirror beyond the last section.
    end = 0
    for pos in range(at+256, at+2048, 64):
        if data[pos:pos+64] in (bytes(64), b'\xff'*64):
            break
        end = max(end, _word(data, pos+4)+_word(data, pos+8))
    return end


def _mas_size(data, at):
    if len(data)-at < 4096:
        return None
    primary, extra = struct.unpack_from('<HH', data, at+18)
    ymtc = data[at+0x400:at+0x410] == b'YMTC_AUTH_VER001'
    count = primary+extra if ymtc else primary
    if 1 <= count <= 32:
        return (8192 if ymtc else 4096) + sum(_word(data, at+0x74+16*i) for i in range(count))


def _hynix_size(data, at):
    if len(data)-at < 84:
        return None
    if data[at:at+8] == b'EKSSCHEP':
        first = 44+4*_word(data, at+12)
        if at+first+40 > len(data):
            return None
        suffix = 272 if _word(data, at+first+36) == 816 else 0
        return first + _word(data, at+16) + suffix
    end = _word(data, at+12)+_word(data, at+44)
    if data[at:at+4] == b'EBCP':
        padded = (end+1023) & ~1023
        if at+padded <= len(data) and not any(data[at+end:at+padded]):
            return padded
    return end


def _hynix_verify(blob):
    layout = hynix_sections(blob)
    return layout and layout['verification']


def _phison_size(data, at):
    if len(data)-at < 512:
        return None
    header = data[at:at+512]
    version = header[16:20]
    if single_header(header) and header[24:30] in (b'PS5019', b'PS5021'):
        return 2048 + int.from_bytes(header[0x92:0x96], 'big')
    if version in (b'M003', b'M007', b'M00B'):
        return 3072 + int.from_bytes(header[0xae:0xb2], 'big')
    if header[0x94:0x96] != b'CZ':
        return None
    body = _word(header, 0x98)*512
    if version == b'R001':
        tag = data.find(b'SsdBinTagNVMe', at+body+2560, at+body+32768)
        if tag >= 0:
            return tag+96-at
    if version == b'P003':
        return body+header[0x2b]*2560
    if version == b'P502':
        return body+0x3000
    if version == b'P007':
        end = body+2560
        padded = (end+0x3fff) & ~0x3fff
        if at+padded <= len(data) and not any(data[at+end:at+padded]):
            return padded
        return end


def _phison_verify(blob):
    layout = phison_layout(blob)
    return layout and phison_ranges(blob, layout)


def _fluf_verify(blob):
    return (fluf_bot_metadata(blob) or {}).get('signed_prefix_bytes')


_NATIVE = (
    *((Framing(marker, offset, smi_directory.extent), smi_directory.read)
      for marker, offset in ((smi_directory.CSS, 0), (smi_directory.SM2508, 0), (smi_directory.SM2263, 0x3ff0))),
    (Framing(b'-RrTable', 0x134, overlay_size), lambda blob: len(smi_overlay_banks(blob)) >= 2),
    (Framing(b'ECH INIT        ', _SLOT-48, _ech_size), lambda blob: len(arm_banks(blob)) == 2),
    (Framing(b'HEAD', 252, _digest_size), digest_directory),
    (Framing(b'MAS09_FWTAG_V001', 0, _mas_size), mas_directory),
    (Framing(b'CODE BLOCK\x55\xaa\xaa\x55\x00\xff', 0, _phison_size), _phison_verify),
    (Framing(b'FLUF Format 002\nCreated ', 0, fluf_size), _fluf_verify),
    *((Framing(tag, 0, _hynix_size), _hynix_verify)
      for tag in (b'EKSSCHEP', b'EBCP\x15\x01\x15\x20', b'EBINCEP2')),
)


def _readers(registry):
    yield from _NATIVE
    for fmt in registry.formats.values():
        if isinstance(fmt, Format):
            for spec in fmt.framing:
                yield spec, fmt.parse


def embedded_updates(data, registry):
    """Match only verified slices with a nonempty prefix. Normal readers handle offset zero."""
    found = set()
    invalid = {}
    budget = 128 << 20
    for spec, parse in _readers(registry):
        position = spec.offset+1
        for _ in range(32):
            marker = data.find(spec.marker, position)
            if marker == -1:
                break
            position = marker+1
            start = marker-spec.offset
            try:
                size = spec.size(data, start)
            except (ValueError, IndexError, struct.error):
                continue
            if (size is None or type(size) is not int or size < spec.offset+len(spec.marker)
                    or size > min(len(data)-start, 64 << 20)):
                continue
            budget -= size
            if budget < 0:
                raise ValueError('embedded verification byte budget reached')
            try:
                result = parse(data[start:start+size])
                if isinstance(result, Layout):
                    result.check(size)
            except IntegrityError as exc:
                invalid[start, start+size] = str(exc)
                continue
            except ValueError:
                continue
            if result:
                found.add((start, start+size))
    intervals = []
    for start, end in sorted(found | invalid.keys()):
        if intervals and start < intervals[-1][1]:
            if start == intervals[-1][0] or end > intervals[-1][1]:
                raise ValueError('ambiguous embedded update boundaries')
            continue  # The outer reader owns all nested updates.
        if (start, end) in invalid:
            raise IntegrityError(f'embedded offset {start}: {invalid[start, end]}')
        intervals.append((start, end))
    return intervals
