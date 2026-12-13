"""Synthetic versioned package with a reversed member and its logical SHA-256."""
import struct

from atlas_re.decoders.api import Bank, Format, Framing, Layout, Transform


HEADER = struct.Struct('<8sII32s')


def unpack(stored, limit):
    if len(stored) != limit:
        raise ValueError('unexpected member length')
    return stored[::-1]


def parse(data):
    if not data.startswith(b'LABIMAGE'):
        return None
    if len(data) < HEADER.size:
        raise ValueError('truncated LABIMAGE header')
    _, revision, length, checksum = HEADER.unpack_from(data)
    if revision not in (1, 2) or not length or length != len(data)-HEADER.size:
        raise ValueError('bad revision or extent')
    bank = Bank(HEADER.size, length, 'controller.bin', table_offset=12, autodetect=True,
                transform=Transform(length, checksum.hex(), unpack))
    return Layout('labimage', (bank,), directory=True)


def size(data, start):
    if start+HEADER.size <= len(data):
        return HEADER.size + HEADER.unpack_from(data, start)[2]


FAMILY = Format('labimage', parse, (Framing(b'LABIMAGE', 0, size),))
