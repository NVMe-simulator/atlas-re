"""Keep a small, file-addressed subset of transport data for detached investigation."""
import re
import struct

from ..common import digest
from ..containers.hynix_layout import CONTAINERS as HYNIX
from ..model import require

DESCRIPTION = ('В update_identity приведены поля заголовка поставки. Адреса в этом наблюдении '
               'являются файловыми смещениями. Для SK hynix доступны таблицы тегов секторов.')
_MAGIC = {'hynix_eksschep': b'IKSSCHEP', 'hynix_ebcp': b'IBCP\x15\x01\x15\x20',
          'hynix_ebincep2': b'IBINCEP2'}
_LABELS = {'product_id': b'ProductId: ', 'vcs_id': b'VcsId: '}
_FIXED = {'rom_version': 0x2f0, 'flash_version': 0x2f8}
_TAG_LIMIT = 65536


def applies(record):
    fmt = record.get('container')
    meta = record.get('transport_metadata', {})
    return (fmt in HYNIX and 'revision' in meta or
            fmt == 'fluf002' and meta.get('eb_version') == 4 and meta.get('header_size') == 1024)


def _identity(fmt):
    if fmt in HYNIX:
        return {'revision': 36 if fmt == 'hynix_eksschep' else 48}
    return _FIXED


def _span(data, name, offset, length):
    raw = data[offset:offset+length]
    return dict(field=name, offset=offset, hex=raw.hex(), sha256=digest(raw))


def find_tables(data, record):
    fmt = record['container']
    meta = record['transport_metadata']
    items = [_span(data, name, offset, 8) for name, offset in _identity(fmt).items()]
    if fmt in HYNIX:
        if sum(r['sector_count'] for r in record['directory']) <= _TAG_LIMIT:
            for r in record['directory']:
                items.append(_span(data, 'section_header', r['offset'], 48))
                items.append(_span(data, 'sector_tags', r['tags_offset'], 4*r['sector_count']))
    else:
        # Keep the identifiers. Do not copy build host, user or path strings.
        for key, label in _LABELS.items():
            raw = meta[key].encode('ascii')
            at = data.find(b'\n'+label+raw, 0x200, 0x2ed)
            if at < 0:
                return []
            items.append(_span(data, key, at+1+len(label), len(raw)))
    return items


def _verify_header(fmt, data, entry):
    magic, name, size, pad, address, rounded, word, group, identity = struct.unpack('<8s8s6I8s', data)
    return (magic == _MAGIC[fmt] and name.rstrip(b'\x00\xbb\xcc') == entry['member'].encode()
            and rounded == entry['sector_count']*512 and address == entry['transport_address']
            and size == entry['declared_length'] and pad == entry['padding_bytes']
            and word == entry['section_word'] and group == entry['section_group']
            and identity.hex() == entry['section_id_hex'])


def observations(record):
    fmt = record['container']
    meta = record['transport_metadata']
    items = record['transport_headers']
    require(isinstance(items, list) and 1 <= len(items) <= 2049, 'invalid transport header count')
    fields = _identity(fmt)
    descriptions = []
    expected = [(name, offset, 8, None) for name, offset in fields.items()]
    if fmt in HYNIX:
        entries = record.get('directory', [])
        require(isinstance(entries, list) and entries and all(isinstance(r, dict)
                and type(r.get('sector_count')) is int and r['sector_count'] > 0 for r in entries),
                'invalid transport sector counts')
        total = sum(r['sector_count'] for r in entries)
        require(total == meta.get('sector_count'), 'wrong total number of sectors')
        if total <= _TAG_LIMIT:
            for e in entries:
                expected.extend([('section_header', e['offset'], 48, e),
                                 ('sector_tags', e['tags_offset'], 4*e['sector_count'], e)])
    else:
        require(all(isinstance(meta.get(k), str) for k in _LABELS), 'missing FLUF fields')
        expected.extend((name, None, len(meta[name]), None) for name in _LABELS)
    require(len(items) == len(expected), 'missing transport header fields')
    for item, (name, offset, n, entry) in zip(items, expected, strict=True):
        require(isinstance(item, dict) and item.keys() == {'field','offset','hex','sha256'}
                and item['field'] == name and type(item['offset']) is int
                and 0 <= item['offset'] <= record['size']-n
                and (item['offset'] == offset if offset is not None else 0x200 <= item['offset'] <= 0x2ed-n)
                and isinstance(item['hex'], str) and len(item['hex']) == n*2
                and re.fullmatch('[a-f0-9]+', item['hex']), 'bad archived header geometry')
        raw = bytes.fromhex(item['hex'])
        require(digest(raw) == item['sha256'], 'bad archived header digest')
        if name == 'sector_tags':
            require(item['sha256'] == entry['tags_sha256']
                    and max(t for t, in struct.iter_unpack('<I', raw)) == entry['tag_max'],
                    'archived sector tags differ from directory')
        elif name == 'section_header':
            require(_verify_header(fmt, raw, entry), 'archived section header differs from directory')
        else:
            require(isinstance(meta.get(name), str) and raw == meta[name].encode()
                    and re.fullmatch(rb'[A-Za-z0-9._-]{1,64}', raw), 'archived transport identity differs')
            descriptions.append(dict(field=name, file_offset=item['offset'], value=meta[name], sha256=item['sha256']))
    return [dict(kind='update_identity', status='observed', scope='package_header',
                 artifact=record['id'], artifact_sha256=record['sha256'], container=fmt,
                 size=sum(len(r['value']) for r in descriptions), fields=descriptions)]
