"""Provide a directory entry to a registered reader without disclosing local paths."""
from copy import deepcopy
from pathlib import Path
from types import MappingProxyType

from ..common import digest
from .api import Section

# Exclude failed checksum ranges, arbitrary archive members and normalized outputs.
_METHODS = frozenset({'untested_span', 'format_member', 'after_block_header', 'hynix_sectors',
                      'sha384_section', 'fwtag_section', 'fluf_body'})


def needs_section(registry, parent, method):
    return method in _METHODS and parent is not None and parent.get('container') in registry.section_parents


def _descriptor(parent, record):
    start, size = record['offset'], record['size']
    for entry in parent.get('directory', ()):
        if 'data_offset' in entry:
            key = entry['data_offset'], entry['sector_count']*512
        else:
            key = entry.get('offset'), entry.get('size')
        if key == (start, size):
            return entry
    return next((span for span in parent.get('transport_regions', ()) if span['kind'] == 'payload'
                 and (span['offset'], span['size']) == (start, size)), {})


def section_for(registry, parent, record):
    if not needs_section(registry, parent, record['method']):
        return None
    return _section(parent, record)


def sector_context(records, record):
    """Return checked transport tags for an explicitly selected sector extent."""
    if record['method'] != 'hynix_sectors':
        return None
    return _section(records[record['parent']], record)


def _section(parent, record):
    entry = _descriptor(parent, record)
    tags = None
    size = parent['size']

    def read_parent(start, count):
        if (type(start) is not int or type(count) is not int or start < 0
                or not 1 <= count <= min(1 << 20, size-start)):
            raise ValueError('invalid parent read (file offsets, up to 1 MiB)')
        with Path(parent['path']).open('rb') as stream:
            stream.seek(start)
            raw = stream.read(count)
        if len(raw) != count:
            raise ValueError('short parent read')
        return raw

    if record['method'] == 'hynix_sectors':
        if entry.get('tags_offset') != record['offset'] + record['size']:
            raise ValueError('missing or misplaced sector tag table')
        count = entry['sector_count']*4
        with Path(parent['path']).open('rb') as stream:
            stream.seek(entry['tags_offset'])
            tags = stream.read(count)
        if len(tags) != count or digest(tags) != entry['tags_sha256']:
            raise ValueError('sector tags differ from parent directory')
    def descriptor(row):
        return MappingProxyType({k: deepcopy(v) for k, v in row.items() if k != 'artifact'})

    return Section(parent['container'], parent['sha256'], record['method'], record['offset'],
                   MappingProxyType(deepcopy(parent.get('transport_metadata', {}))),
                   descriptor(entry), tags, size, read_parent,
                   tuple(descriptor(row) for row in parent.get('directory', ())))
