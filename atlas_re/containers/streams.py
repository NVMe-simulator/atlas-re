"""Bounded decoding with a precise input end, including adjacent standard frames."""
import bz2
from itertools import islice
import lzma
import re
import struct
import sys
import zlib

try:
    if sys.version_info >= (3, 14):
        from compression import zstd
    else:
        from backports import zstd
except ImportError:
    zstd = None  # The host launcher and standard-library formats work without this extra.

FRAME_MAGICS = {'zstd': b'\x28\xb5\x2f\xfd', 'bzip2': b'BZh', 'gzip': b'\x1f\x8b\x08',
                'xz': b'\xfd7zXZ\x00', 'lz4': b'\x04\x22\x4d\x18'}
WINDOW = {'gzip': 31, 'zlib': 15, 'deflate': -15}


def _zlib_headers(cmf):
    # CM=8, legal window, FCHECK, no preset dictionary.
    flags = [f for f in range(256) if not f & 32 and (cmf*256+f) % 31 == 0]
    return re.escape(bytes([cmf])) + b'[' + re.escape(bytes(flags)) + b']'


_ZLIB = (re.compile(_zlib_headers(0x78)),
         re.compile(b'|'.join(_zlib_headers(c) for c in range(8, 0x78, 16))))
_DICTS = {struct.pack('<I', s << n) for n in range(11, 27) for s in (2, 3) if s << n <= 128 << 20}
# Search from the nonzero byte. Matching every zero of a padded firmware
# image against the whole dictionary table would cost O(padding * formats).
_ALONE = tuple(re.compile(b'[' + re.escape(bytes(sorted({d[k] for d in _DICTS if d[k]}))) +
                          b']' + bytes(3-k) + rb'.{4}(?:\xff{4}|\x00{4})\x00', re.S)
               for k in (1, 2, 3))


def header_offsets(pattern, data, budget, start=0):
    """Keep both ends in file order if false signatures exhaust the probe budget."""
    head = [m.start() for m in islice(pattern.finditer(data, start), budget + 1)]
    if len(head) <= budget:
        return head
    head = head[:budget // 2]
    tail = []
    end = len(data)
    while len(tail) < budget - len(head) and end > head[-1] + 1:
        left = max(head[-1] + 1, end - 65536)
        # All signatures fit in 16 bytes. Read across chunk boundaries, but
        # count a match only in the chunk that owns its first byte.
        chunk = [m.start() for m in pattern.finditer(data, left, end + 16) if m.start() < end]
        tail.extend(reversed(chunk))
        end = left
    return head + tail[:budget - len(head)][::-1]


def embedded_headers(data):
    """Eligible zlib and LZMA-alone headers only. Each still needs a complete stream."""
    for pattern in _ZLIB:
        for pos in header_offsets(pattern, data, 512):
            yield pos, 'zlib'
    for index, pattern in enumerate(_ALONE, 1):
        for offset in header_offsets(pattern, data, 128):
            pos = offset-1-index
            if pos < 0 or data[pos] > 224 or data[pos+1:pos+5] not in _DICTS:
                continue
            size = int.from_bytes(data[pos+5:pos+13], 'little')
            if size == 2**64-1 or 32 <= size <= 512 << 20:
                yield pos, 'lzma'


def _decoder(kind):
    if kind in WINDOW:
        return zlib.decompressobj(WINDOW[kind])
    if kind in ('lzma', 'xz'):
        fmt = lzma.FORMAT_XZ if kind == 'xz' else lzma.FORMAT_ALONE
        return lzma.LZMADecompressor(format=fmt, memlimit=256 << 20)
    if kind == 'bzip2':
        return bz2.BZ2Decompressor()
    if kind == 'zstd' and zstd is not None:
        return zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 27})
    if kind == 'lz4':
        import lz4.frame
        return lz4.frame.LZ4FrameDecompressor()
    raise ValueError('unsupported stream: ' + kind)


def decode_frames(data, kind, limit, start=0):
    """Return decoded bytes and the exclusive end in data, including any framing."""
    if limit <= 0 or not 0 <= start < len(data):
        raise ValueError('invalid stream start or exhausted extraction budget')
    output = bytearray()
    cursor = start
    magic = FRAME_MAGICS.get(kind)
    errors = (OSError, EOFError, RuntimeError, zlib.error, lzma.LZMAError)
    if zstd is not None:
        errors += (zstd.ZstdError,)
    for _ in range(4096):
        decoder = _decoder(kind)
        initial = cursor
        while not decoder.eof:
            chunk = data[cursor:cursor + 65536]
            if not chunk:
                raise ValueError('incomplete ' + kind + ' frame')
            cursor += len(chunk)
            try:
                output.extend(decoder.decompress(chunk, max_length=limit-len(output)+1))
            except errors as exc:
                raise ValueError(f'invalid {kind} frame: {exc}') from exc
            if len(output) > limit:
                raise ValueError(kind + ' output exceeds extraction budget')
        cursor -= len(decoder.unused_data or b'')
        if cursor <= initial:
            raise ValueError('empty encoded extent')
        if not magic or not data.startswith(magic, cursor):
            return bytes(output), cursor
    raise ValueError(kind + ' frame count exceeds extraction budget')
