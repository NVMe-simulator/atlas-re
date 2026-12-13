"""Read the five-state NVMe descriptor pattern found in Phison configuration records.

These are package defaults whose use by the installed controller is unproven.
No code map, policy, transition probability or measured power follows from them.
"""
import struct

from ..common import digest
from ..model import require

DESCRIPTION = ('Поле observations содержит возможные дескрипторы состояний питания NVMe. '
               'Для моделирования это гипотеза. Применение конкретной таблицы, политика переходов '
               'и реальное потребление неизвестны.')

_PSD = struct.Struct('<HBBII4B16s')
_SIZE = 5 * _PSD.size
_LIMIT = 64


def decode(raw):
    """Conservative subset of the Identify Controller power state descriptor."""
    if len(raw) != _SIZE:
        return None
    states = []
    for i, (mp, reserved, flags, enlat, exlat, rrt, rrl, rwt, rwl, tail) in enumerate(_PSD.iter_unpack(raw)):
        # Reject truncated tables, undefined bits and records with optional
        # fields we cannot yet corroborate. A zero latency is unreported.
        if (not mp or reserved or flags & ~3 or bool(flags & 2) != (i >= 3)
                or (rrt, rrl, rwt, rwl) != (i,)*4 or any(tail)
                or (i < 3 and (enlat or exlat)) or (i >= 3 and not (enlat and exlat))):
            return None
        power = mp * (100 if flags & 1 else 10000)
        if states and power >= states[-1]['max_power_uw']:
            return None
        states.append(dict(id=i, operational=not bool(flags & 2), max_power_uw=power,
                           entry_latency_us=enlat or None, exit_latency_us=exlat or None,
                           relative_read_throughput=rrt, relative_read_latency=rrl,
                           relative_write_throughput=rwt, relative_write_latency=rwl))
    return states


def _spans(record):
    if 'transport_regions' in record:
        return [(r['offset'], r['offset']+r['size']) for r in record['transport_regions'] if r['kind']=='payload']
    headers = record.get('header_offsets', [])
    return [(lo+512, hi) for lo, hi in zip(headers, [*headers[1:], record['size']]) if hi > lo+512]


def find_tables(data, record):
    """Keep offsets relative to the parent, including duplicate configuration variants."""
    tables = {}
    count = 0
    for start, end in _spans(record):
        for config in range(start, end, 8192):
            if not data.startswith(b'PhIsOn', config):
                continue
            for delta in (0x600, 0x800):
                pos = config + delta
                if pos + _SIZE > end:
                    continue
                raw = bytes(data[pos:pos+_SIZE])
                if decode(raw) is not None:
                    if count >= _LIMIT:
                        return []  # Outside the supported geometry.
                    tables.setdefault(raw, []).append(pos)
                    count += 1
    return [dict(offsets=offsets, size=_SIZE, sha256=digest(raw), hex=raw.hex()) for raw, offsets in tables.items()]


def observations(record):
    """Reconstruct typed values from the portable bytes, including in detached validation."""
    if 'nvme_psd' not in record:
        return []
    tables = record['nvme_psd']
    require(record.get('container') == 'phison_code_blocks' and isinstance(tables, list)
            and 0 < len(tables) <= _LIMIT, 'invalid power descriptor source')
    spans = _spans(record)
    seen, offsets, results = set(), set(), []
    for table in tables:
        require(isinstance(table, dict) and table.keys() == {'offsets', 'size', 'sha256', 'hex'}
                and type(table['size']) is int and table['size'] == _SIZE and isinstance(table['hex'], str)
                and len(table['hex']) == _SIZE*2, 'invalid power descriptor bytes')
        raw = bytes.fromhex(table['hex'])
        states = decode(raw)
        require(states and digest(raw) == table['sha256'] and raw not in seen, 'invalid power descriptor table')
        sites = table['offsets']
        require(isinstance(sites, list) and 0 < len(sites) <= _LIMIT - len(offsets)
                and all(type(p) is int and p % 512 == 0 and
                        any(a <= p and p+_SIZE <= b and (p-a) % 8192 in (0x600, 0x800) for a,b in spans) for p in sites)
                and sites == sorted(set(sites)) and offsets.isdisjoint(sites), 'invalid power descriptor offsets')
        seen.add(raw)
        offsets.update(sites)
        results.append(dict(kind='nvme_power_states', status='hypothesis', scope='package_defaults',
                            artifact=record['id'], artifact_sha256=record['sha256'], file_offsets=sites,
                            size=_SIZE, span_sha256=table['sha256'], states=states))
    return results
