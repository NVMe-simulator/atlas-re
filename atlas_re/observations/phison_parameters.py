"""Configuration words in Phison payloads. Keys and values have no inferred side effects."""
import re
import struct

from ..common import digest
from ..model import require

DESCRIPTION = ('Поле observations содержит пары чисел из конфигурации Phison в порядке файла. '
               'Потребитель и порядок применения неизвестны. Ключи нельзя считать адресами процессора.')
_LIMIT = 128
_FAMILIES = {'PS5025': ('EPFM5649', 8), 'PS5027': ('ERIC', 16), 'PS5029': ('ETIC', 16)}


def _sources(record):
    controller = record.get('transport_metadata', {}).get('controller')
    if controller not in _FAMILIES:
        return
    prefix, width = _FAMILIES[controller]
    for span in record.get('transport_regions', []):
        name = span.get('member', '')
        if (span['kind'] == 'payload' and isinstance(name, str) and name.startswith(prefix)
                and span['size'] >= 0x80):
            yield span['offset'], span['offset']+span['size'], width


def _pairs(raw, width):
    if not 4*width <= len(raw) <= _LIMIT*width or len(raw) % width:
        return None
    pairs = []
    for row in struct.iter_unpack('<II' if width == 8 else '<4I', raw):
        if width == 8:
            key, value = row
            if key >> 16 != 0x0310:
                return None
        else:
            tag, reserved, value, key = row
            if (tag, reserved) != (16, 0) or key >> 16 not in (0xf800, 0xf801):
                return None
        if key % 4:
            return None
        pairs.append(dict(key=key, value=value))
    if len({r['key'] for r in pairs}) == len(pairs):
        return pairs


def find_tables(data, record):
    grouped = {}
    for start, end, width in _sources(record):
        if width == 8:
            offset, count = struct.unpack_from('<HH', data, start+0x70)
            if offset < 0x80 or offset % 4 or not 4 <= count <= _LIMIT:
                continue
            at = start+offset
            stop = at + count*width
        else:
            at = stop = start+0x600
            while stop+width <= end and stop-at < _LIMIT*width and any(data[stop:stop+width]):
                stop += width
        if stop+width > end or any(data[stop:stop+width]):
            continue
        raw = bytes(data[at:stop])
        if _pairs(raw, width):
            grouped.setdefault((width, raw), []).append(at)
            if sum(map(len, grouped.values())) > 64:
                return []
    return [dict(stride=width, hex=raw.hex(), sha256=digest(raw), offsets=sites)
            for (width, raw), sites in grouped.items()]


def observations(record):
    tables = record['phison_parameters']
    require(isinstance(tables, list) and 0 < len(tables) <= 64, 'invalid Phison table count')
    seen, offsets, result = set(), set(), []
    sources = list(_sources(record))
    for table in tables:
        require(isinstance(table, dict) and table.keys() == {'stride', 'hex', 'sha256', 'offsets'}
                and type(table['stride']) is int and table['stride'] in (8, 16)
                and isinstance(table['hex'], str) and re.fullmatch('[a-f0-9]{64,4096}', table['hex']),
                'invalid Phison parameter bytes')
        width = table['stride']
        raw = bytes.fromhex(table['hex'])
        pairs = _pairs(raw, width)
        require(pairs and raw not in seen and digest(raw) == table['sha256'], 'invalid Phison parameter table')
        sites = table['offsets']
        # Recheck the transport coordinates and leave space for the zero terminator.
        require(isinstance(sites, list) and 0 < len(sites) <= 64-len(offsets)
                and all(type(p) is int and p % 4 == 0 and
                        any(w == width and (p-start >= 0x80 if w == 8 else p-start == 0x600)
                            and p+len(raw)+width <= end for start, end, w in sources) for p in sites)
                and sites == sorted(set(sites)) and offsets.isdisjoint(sites), 'invalid Phison table offsets')
        seen.add(raw)
        offsets.update(sites)
        result.append(dict(kind='phison_parameters', status='observed', scope='file_order',
                           artifact=record['id'], artifact_sha256=record['sha256'], file_offsets=sites,
                           span_sha256=table['sha256'], size=len(raw), stride=width, pairs=pairs))
    return result
