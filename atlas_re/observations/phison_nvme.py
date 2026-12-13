"""Candidate NVMe fields in vendor-specific configuration layouts.

Offsets in a vendor record are NOT offsets in Identify Controller. Interpretations
are hypotheses, including which bits of the paired record would take precedence.
"""
from collections import defaultdict
import re

from ..common import digest
from ..model import require
from . import power_states


DESCRIPTION = ('В phison_nvme_fields приведены возможные поля NVMe из конфигурации. '
               'Позиции, единицы и применение маски относятся к проверяемой гипотезе. '
               'Выбор настроек при запуске неизвестен.')
_LIMIT = 32
_PSD_SIZE = 5 * 32

# 64-byte windows near the five power state descriptors. Keep raw values
# so a consumer can discard the interpretation and test a different layout.
_SETTINGS = {
    'PS5025': dict(RTD3R=0x00, RTD3E=0x04, WCTEMP=0x14, CCTEMP=0x16, MNTMT=0x26, MXTMT=0x28),
    'PS5027': dict(WCTEMP=0x16, CCTEMP=0x18, MNTMT=0x1d, MXTMT=0x1f,
                   HMPRE=0x22, HMMIN=0x26, RTD3R=0x34, RTD3E=0x38),
}
_UNITS = {'RTD3R': (4, 'us'), 'RTD3E': (4, 'us'), 'HMPRE': (4, '4KiB'), 'HMMIN': (4, '4KiB')}


def _settings(controller, raw):
    if len(raw) != 64:
        return None
    if controller == 'PS5025':
        if raw[0x13] != 4 or any(raw[8:16]):
            return None
    elif controller == 'PS5027':
        if raw[6] != 4 or raw[0x14:0x16] != b'\x04\x00' or raw[0x21] != 1:
            return None
    else:
        return None
    fields, values = [], {}
    for name, offset in _SETTINGS[controller].items():
        width, unit = _UNITS.get(name, (2, 'K'))
        value = int.from_bytes(raw[offset:offset+width], 'little')
        values[name] = value
        fields.append(dict(field=name, offset=offset, width=width, value=value, unit=unit))
    if not (250 <= values['MNTMT'] < values['MXTMT'] <= values['WCTEMP'] < values['CCTEMP'] <= 450
            and all(0 < values[k] <= 60_000_000 and values[k] % 1000 == 0 for k in ('RTD3R', 'RTD3E'))):
        return None
    if 'HMPRE' in values and not (0 < values['HMMIN'] <= values['HMPRE'] <= 1 << 20
                                 and all(values[k].bit_count() == 1 for k in ('HMPRE', 'HMMIN'))):
        return None
    return fields


def _masked(raw, mask):
    """Only whole MP/ENLAT/EXLAT fields with an independently recognizable pattern."""
    if len(raw) != _PSD_SIZE or len(mask) != _PSD_SIZE:
        return None
    remaining = bytearray(mask)
    fields = []
    for state in range(5):
        for name, delta, width in [('MP', 0, 2), ('ENLAT', 4, 4), ('EXLAT', 8, 4)]:
            if state < 3 and name != 'MP':
                continue
            offset = 32*state+delta
            span = slice(offset, offset+width)
            if mask[span] != b'\xff'*width:
                continue
            value = int.from_bytes(raw[span], 'little')
            if not value:
                return None
            unit = 'raw' if name == 'MP' else 'us'
            fields.append(dict(field=name, state=state, offset=offset, width=width, value=value, unit=unit))
            remaining[span] = bytes(width)
    # A number outside a selected byte would require a different merge rule.
    if any(remaining) or any(x & ~y for x, y in zip(raw, mask)):
        return None
    powers = [f['value'] for f in fields if f['field'] == 'MP' and f['state'] < 3]
    if len(powers) == 3 and powers[0] > powers[1] > powers[2] and len(fields) >= 7:
        return fields


def _sources(record):
    controller = record.get('transport_metadata', {}).get('controller')
    for span in record.get('transport_regions', []):
        if span.get('kind') != 'payload':
            continue
        name, start, size = span.get('member', ''), span['offset'], span['size']
        if not isinstance(name, str):
            continue
        # Include the V record of PS5027, not its M and C variants. Those
        # carry FF or 00 in the temperature slots of the same layout.
        if controller == 'PS5025' and name == 'EPFM4342' and size == 0x8000:
            yield start+0x520, name, start+0x600, None
        elif controller == 'PS5027' and name.startswith('ERBV') and size == 0x2000:
            yield start+0x700, name, start+0x800, None
        elif ((controller == 'PS5027' and name.startswith('ERBC') and size == 0x3000)
              or (controller == 'PS5029' and name.startswith('ETBC') and size == 0x4000)):
            yield start+0x600, name, None, start+0x600+size//2


def mask_offsets(record, sites):
    pairs = {at: paired for at, _, _, paired in _sources(record) if paired is not None}
    return [pairs[p] for p in sites]


def _evidence(raw):
    return dict(hex=raw.hex(), sha256=digest(raw))


def find_tables(data, record):
    grouped = defaultdict(list)
    for at, name, psd, paired in _sources(record):
        if paired is not None:
            raw = bytes(data[at:at+_PSD_SIZE])
            mask = bytes(data[paired:paired+_PSD_SIZE])
            if not _masked(raw, mask):
                continue
        else:
            raw, mask = bytes(data[at:at+64]), None
            if (not _settings(record['transport_metadata']['controller'], raw)
                    or not data.startswith(b'PhIsOn', at-(0x520 if name == 'EPFM4342' else 0x700))
                    or not power_states.decode(data[psd:psd+_PSD_SIZE])):
                continue
        grouped[name, raw, mask].append(at)
        if sum(map(len, grouped.values())) > _LIMIT:
            return []
    return [dict(_evidence(raw), offsets=sites, **({'mask': _evidence(mask)} if mask else {}))
            for (_, raw, mask), sites in grouped.items()]


def _raw(item, size):
    require(isinstance(item, dict) and isinstance(item.get('hex'), str) and len(item['hex']) == size*2
            and re.fullmatch('[a-f0-9]+', item['hex']), 'invalid Phison configuration bytes')
    raw = bytes.fromhex(item['hex'])
    require(digest(raw) == item.get('sha256'), 'incorrect Phison configuration hash')
    return raw


def _reference(record, psd, member):
    # A complete V table in the same family is needed for units of MP and
    # a proposed merged table. No unrelated PSD can serve as a default.
    if psd is None:
        sites = {s['offset']+0x600 for s in record['transport_regions']
                 if s['kind'] == 'payload' and s['size'] in (0x1800, 0x2000)
                 and (s.get('member') or '').startswith(member[:3]+'V')}
    else:
        sites = {psd}
    matches = [t for t in record.get('nvme_psd', []) if sites.intersection(t['offsets'])]
    if len(matches) == 1:
        return matches[0]


def observations(record):
    rows = record['phison_nvme']
    require(isinstance(rows, list) and 0 < len(rows) <= _LIMIT, 'invalid Phison configuration count')
    sources = {at: (name, psd, paired) for at, name, psd, paired in _sources(record)}
    controller = record['transport_metadata']['controller']
    used, results = set(), []
    for row in rows:
        require(isinstance(row, dict) and row.keys() in ({'offsets', 'hex', 'sha256'},
                {'offsets', 'hex', 'sha256', 'mask'}), 'invalid Phison configuration record')
        sites = row['offsets']
        require(isinstance(sites, list) and 0 < len(sites) <= _LIMIT-len(used)
                and all(type(p) is int and p in sources for p in sites)
                and sites == sorted(set(sites)) and used.isdisjoint(sites), 'invalid Phison configuration sites')
        used.update(sites)
        member, psd, paired = sources[sites[0]]
        require(all(sources[p][0] == member for p in sites) and ('mask' in row) == (paired is not None),
                'inconsistent Phison configuration roles')
        reference = _reference(record, psd, member)
        raw = _raw(row, _PSD_SIZE if paired else 64)
        item = dict(kind='phison_nvme_fields', status='hypothesis', artifact=record['id'],
                    artifact_sha256=record['sha256'], controller=controller, member=member,
                    file_offsets=sites, size=len(raw), span_sha256=row['sha256'])
        if paired is None:
            require(reference and all(sources[p][1] in reference['offsets'] for p in sites),
                    'missing power descriptor reference')
            item.update(scope='configuration_words', fields=_settings(controller, raw),
                        psd_sha256=reference['sha256'])
        else:
            mask = _raw(row['mask'], _PSD_SIZE)
            require(row['mask'].keys() == {'hex', 'sha256'}, 'invalid Phison mask')
            item.update(scope='masked_fields', fields=_masked(raw, mask),
                        mask_offsets=mask_offsets(record, sites), mask_sha256=row['mask']['sha256'])
            if reference:
                base = _raw(reference, _PSD_SIZE)
                proposed = bytes((x & ~m) | (y & m) for x, y, m in zip(base, raw, mask))
                if states := power_states.decode(proposed):
                    item.update(psd_sha256=reference['sha256'], proposed_sha256=digest(proposed),
                                proposed_states=states)
        require(item['fields'], 'invalid Phison configuration fields')
        results.append(item)
    return results
