"""Look up archived non-code bytes without treating transport coordinates as VAs."""
from collections import defaultdict
from itertools import groupby

from .coordinates import file_locations, resolve
from ..model import require
from ..observations.phison_nvme import mask_offsets


def spans(record):
    for item in record.get('transport_headers', []):
        yield item['offset'], item['field'], item['sha256'], bytes.fromhex(item['hex'])
    if 'firmware_properties' in record:
        yield 0, 'firmware_properties', record['sha256'], record['firmware_properties'].encode('ascii')
    for key in ('nvme_psd', 'phison_parameters', 'phison_nvme'):
        for item in record.get(key, []):
            raw = bytes.fromhex(item['hex'])
            for offset in item['offsets']:
                yield offset, key, item['sha256'], raw
            if 'mask' in item:
                mask = item['mask']
                for pos in mask_offsets(record, item['offsets']):
                    yield pos, 'phison_mask', mask['sha256'], bytes.fromhex(mask['hex'])


def file_evidence(index, artifact, address, size):
    """Project each byte. A stored CAB header, swap or alias can interrupt a span."""
    records = {r['id']: r for r in index['coverage'].get('artifacts', [])}
    saved = defaultdict(list)
    for mid, row in records.items():
        saved[mid].extend(spans(row))
    fragments = []
    data = [None]*size
    if any(saved.values()):
        end = min(address+size, records[artifact]['size'])
        for i, pos in enumerate(range(address, end)):
            relatives, _ = resolve(index, artifact, pos)
            relatives.extend(file_locations(index, artifact, pos)[1:])
            for r in relatives:
                mid, offset = r['artifact'], r['file_offset']
                for start, key, pin, raw in saved[mid]:
                    if not start <= offset < start+len(raw):
                        continue
                    value = raw[offset-start]
                    if data[i] is not None:
                        require(data[i] == value, 'inconsistent archived file bytes')
                        continue
                    data[i] = value
                    if not fragments or not _continues(fragments[-1], pos, mid, start, offset):
                        fragments.append(dict(file_offset=pos, artifact=mid, artifact_offset=offset,
                                              field=key, span_offset=start, span_size=len(raw), span_sha256=pin,
                                              size=0))
                    fragments[-1]['size'] += 1
    for part in fragments:
        start = part['file_offset']-address
        part['bytes'] = bytes(data[start:start+part['size']]).hex()
    gaps = []
    for missing, run in groupby(enumerate(data), key=lambda x: x[1] is None):
        if missing:
            places = [i for i, _ in run]
            gaps.append(dict(file_offset=address+places[0], size=len(places)))
    return dict(size=size, bytes=bytes(data).hex() if not gaps else None, unavailable=gaps, fragments=fragments)


def _continues(last, pos, mid, start, offset):
    return (last['artifact'] == mid and last['span_offset'] == start
            and pos == last['file_offset']+last['size'] and offset == last['artifact_offset']+last['size'])
