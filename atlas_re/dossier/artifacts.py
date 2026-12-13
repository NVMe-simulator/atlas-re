"""Extraction provenance and unresolved coverage in artifact file coordinates."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import re

from ..common import digest, sha
from ..decoders.api import stored_checksum, valid_checksum
from ..decoders.records import CONTAINERS as RECORD_CONTAINERS, check_records
from ..decoders.sector_tags import compare_sector_tags, verify_comparison
from ..containers.hynix_layout import CONTAINERS as HYNIX_CONTAINERS
from ..model import require
from ..observations import READERS, collect, observations
from ..representation import describe_file, entropy, verify_profile
from ..containers.release import bindings, verify_claims
from ..containers.signed_ranges import check_rows, fluf_ranges, hynix_ranges, phison_ranges
from ..containers import smi_directory, smi_signatures
from ..containers.cabinet import stored_cabinet, verify_segments
from ..containers.archives import MEMBER_FAMILY


DIRECT = {'format_member', 'format_bank', 'untested_span', 'unverified_extent', 'arm_vector_bank', 'fwtag_section', 'sha384_section', 'after_block_header', 'hynix_section', 'hynix_sectors', 'fluf_body',
          'embedded_update', 'trailing_extent', 'carve_elf', 'carve_zip', 'carve_7z', 'binwalk_signature', 'pe_overlay',
          'tar', 'cpio', 'zip_stored', 'iso_file'}
STREAMS = {'gzip', 'zlib', 'deflate', 'xz', 'lzma', 'lz4', 'bzip2', 'zstd'}
SECTOR_FIELDS = {'data_offset','tags_offset','sector_count','tag_max'}
HYNIX_FIELDS = {'section_word', 'section_group', 'section_id_hex', 'tags_sha256'}
GB_FIELDS = {'gb_sector_counts','gb_sector_total'}
LENGTH_FIELDS = {'declared_length','padding_bytes'}
CHECKSUM_FIELDS = {'reference_hash', 'stored_hash'}
DIRECTORY_FIELDS = LENGTH_FIELDS | GB_FIELDS | SECTOR_FIELDS | HYNIX_FIELDS | CHECKSUM_FIELDS | {'offset','size','tag','transport_address','sha384','artifact','phison_crc32',
                    'header_offset','table_offset','member','type_hex','parts'}


def has_artifact_gaps(coverage):
    return any(coverage.get(key) for key in
               ('unplaced', 'opaque', 'unselected', 'unresolved_packages', 'unidentified', 'extraction_issues'))


def location(method, offset, segments=None):
    if method == 'input':
        return {'kind': 'input'}
    if method == 'cab_stored':
        return dict(kind='parent_file_segments', segments=segments)
    if method in DIRECT:
        return dict(kind='parent_file_extent', parent_file_offset=offset)
    if method == 'swap32':
        return dict(kind='transformed_extent', parent_file_offset=offset, transform=method)
    if method == 'format_decode':
        return dict(kind='decoded_stream', parent_stream_offset=offset)
    if method in STREAMS:
        return dict(kind='decoded_stream', parent_stream_offset=offset)
    if method in ('zip', '7z', 'pe_resource'):
        return {'kind': 'extracted_member'}
    return {'kind': 'decoded_payload'}


def unplaced_spans(triage, records, backed):
    result = []
    described = set()
    # A previously unplaced slice can contain a directory of its own.
    # Translate only byte-for-byte descendants. A decoded member's length
    # says nothing about which of its encoded bytes back executable ranges.
    projected = defaultdict(list)
    for mid, ranges in backed.items():
        offset, seen = 0, set()
        while mid in records and mid not in seen:
            seen.add(mid)
            projected[mid].extend((lo+offset, hi+offset) for lo, hi in ranges)
            child = records[mid]
            if child.get('method') not in DIRECT or child.get('parent') not in records:
                break
            offset += child['offset']
            mid = child['parent']
    for span in triage.get('unplaced', []):
        child = records.get(span.get('artifact'))
        if not child or child['parent'] != span['module'] or child['method'] not in DIRECT:
            result.append(dict(span))
            continue
        start = span['offset']
        stop = start + span['size']
        origin = child['offset']
        described.add(child['id'])
        # A load map can expose the same bytes at several VAs. Advance the cursor
        # once per backed file interval and retain parent-relative coordinates.
        cursor = start
        for lo, hi in sorted(projected.get(child['id'], ())):
            lo, hi = max(start, origin + lo), min(stop, origin + hi)
            if hi <= max(cursor, lo):
                continue
            if cursor < lo:
                result.append(dict(span, offset=cursor, size=lo-cursor))
            cursor = hi
        if cursor < stop:
            result.append(dict(span, offset=cursor, size=stop-cursor))
    # A mapped raw bank can have only a prefix or several islands placed.
    # Report the rest in its own coordinates unless the containing directory
    # already recorded that file interval in parent coordinates above.
    for mid in sorted(backed.keys() - described):
        record = records.get(mid, {})
        if (record.get('analysis') or {}).get('format') != 'raw':
            continue
        cursor = 0
        for start, stop in sorted(backed[mid]):
            if cursor < start:
                result.append(dict(module=mid, offset=cursor, size=start-cursor))
            cursor = max(cursor, stop)
        if cursor < record['size']:
            result.append(dict(module=mid, offset=cursor, size=record['size']-cursor))
    return result


def verify_artifact_bytes(triage, source_sha256, *, decoders=None):
    """Source-backed checks which a detached dossier can no longer repeat."""
    from ..decoders import Transform, builtins
    from ..decoders.api import swap32
    from ..decoders.sections import section_for, sector_context

    records = {r['id']: r for r in triage.get('artifacts', [])}
    layouts = {}
    cabinet_members = {}
    archives = {}

    def compare_archive(parent, row, target):
        from ..containers.archive_offsets import iso_offsets, stored_zip_offset
        import io
        import zipfile
        raw_id = parent['id']
        if raw_id not in archives:
            raw = Path(parent['path']).read_bytes()
            if parent.get('container') == 'zip':
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    archives[raw_id] = {(member.filename, pos, member.file_size) for member in archive.infolist()
                                        if (pos := stored_zip_offset(raw, member))}
            else:
                archives[raw_id] = iso_offsets(raw)
        known = archives[raw_id]
        if row['method'] == 'zip_stored':
            require(parent.get('container') == 'zip' and (row['name'], row['offset'], target['size']) in known,
                    'stored ZIP coordinates changed')
        else:
            require(parent.get('container') == '7z' and known.get(target['sha256']) == row['offset'],
                    'ISO file coordinates changed')

    def compare_member(parent, row, target):
        saved = cabinet_members.get(parent['id'], {}).get(row['name'])
        require(saved and saved == (row.get('segments'), target['sha256']), 'CAB member or segments changed')

    def compare_extent(parent, offset, target):
        size = target['size']
        require(type(offset) is int and 0 <= offset <= parent['size']-size,
                'source extent outside parent')
        checksum = sha256()
        with Path(parent['path']).open('rb') as stream:
            stream.seek(offset)
            while size:
                block = stream.read(min(size, 1 << 20))
                require(block, 'truncated source extent')
                checksum.update(block)
                size -= len(block)
        require(checksum.hexdigest() == target['sha256'], 'source extent differs from parent')

    for r in records.values():
        path = Path(r['path'])
        require(path.stat().st_size == r['size'] and sha(path) == r['sha256'], 'cached artifact changed')
        if r['method'] in ('provided_decoded', 'vendor_decoder'):
            section = sector_context(records, records[r['parent']])
            if section:
                require(compare_sector_tags(path.read_bytes(), section) == r.get('sector_tag_comparison'),
                        'candidate sector comparison differs from bytes')
        metadata = r.get('transport_metadata', {})
        if 'cab_block_count' in metadata or 'cab_checksum_count' in metadata:
            raw = path.read_bytes()
            cabinet = stored_cabinet(raw)
            require(r.get('container') == 'cab' and cabinet and cabinet.metadata().items() <= metadata.items(),
                    'CAB block counts differ from source')
            cabinet_members[r['id']] = {member.name: (member.segments, sha256(member.read(raw)).hexdigest())
                                        for member in cabinet.members}
        if 'address_peer' in metadata:
            from ..mapping.standalone_arm import linked_banks
            peer = records[metadata['address_peer']]
            high = path.read_bytes()
            proof = linked_banks(Path(peer['path']).read_bytes(), high,
                                 (peer.get('analysis') or {}).get('candidates', ()))
            require(peer['sha256'] == metadata.get('address_peer_sha256') and peer['parent'] == r['parent']
                    and proof and any(c.get('base') == proof['base'] and c.get('language') == proof['language']
                                      and c.get('linked_bank') == proof.get('linked_bank')
                                      for c in (r['analysis'] or {}).get('candidates', [])),
                    'sibling ARM bank evidence changed')
        if r['parent'] is None:
            require(r['sha256'] == source_sha256, 'inconsistent source artifact')
        elif r['method'] == 'cab_stored':
            compare_member(records[r['parent']], r, r)
        elif r['method'] in DIRECT:
            if r['method'] in ('iso_file', 'zip_stored'):
                compare_archive(records[r['parent']], r, r)
            compare_extent(records[r['parent']], r['offset'], r)
        elif r['method'] in STREAMS and 'encoded_extent' in r:
            from ..containers.streams import decode_frames
            parent = records[r['parent']]
            stored = r['encoded_extent']
            compare_extent(parent, r['offset'], stored)
            with Path(parent['path']).open('rb') as stream:
                stream.seek(r['offset'])
                raw = stream.read(stored['size'])
            decoded, end = decode_frames(raw, r['method'], r['size'])
            require(end == len(raw) and digest(decoded) == r['sha256'], 'decoded stream differs from input')
        elif r['method'] in ('swap32','format_decode'):
            parent = records[r['parent']]
            stored = r.get('encoded_extent', r)
            with Path(parent['path']).open('rb') as stream:
                stream.seek(r['offset'])
                raw = stream.read(stored['size'])
            if r['method'] == 'swap32':
                require(digest(swap32(raw)) == r['sha256'], 'word swap does not match stored bytes')
            else:
                require(digest(raw) == stored['sha256'], 'encoded extent differs from input')
                # Re-read the declared output identity from the parent. Neither
                # a changed cache file nor a new hash for it proves a transform.
                if parent['id'] not in layouts:
                    registry = decoders if decoders is not None else builtins()
                    original = Path(parent['path']).read_bytes()
                    decoder = registry.methods.get(parent['method'])
                    if decoder and decoder.layout:
                        layout = decoder.layout(original, parent['name'])
                    else:
                        context = section_for(registry, records.get(parent['parent']), parent)
                        layout = registry.identify(original, section=context)
                    require(layout and layout.container == parent['container'], 'missing source transform')
                    layout.check(len(original))
                    layouts[parent['id']] = {bank.offset: bank for bank in layout.banks}
                bank = layouts[parent['id']].get(r['offset'])
                require(bank and bank.size == stored['size'] and isinstance(bank.transform, Transform)
                        and (bank.transform.size, bank.transform.sha256) == (r['size'], r['sha256']),
                        'decoded extent differs from the declared result')
                require(r.get('address_records') == getattr(bank.transform, 'address_records', None),
                        'address records differ from the input')
        for alias in r.get('member_aliases', []):
            if alias['method'] == 'cab_stored':
                compare_member(r, alias, records[alias['artifact']])
            elif alias['method'] in DIRECT:
                if alias['method'] in ('iso_file', 'zip_stored'):
                    compare_archive(r, alias, records[alias['artifact']])
                compare_extent(r, alias['offset'], records[alias['artifact']])
        stored_directory = r.get('container') in smi_signatures.CONTAINERS
        for entry in r.get('directory', []):
            for part in entry.get('parts', []):
                compare_extent(r, part['offset'], part)
            if 'reference_hash' in entry and not stored_directory:
                with path.open('rb') as stream:
                    stream.seek(entry['offset'])
                    raw = stream.read(entry['size'])
                require(len(raw) == entry['size'] and
                        stored_checksum(entry['reference_hash'], raw) == entry.get('stored_hash'),
                        'stored checksum differs from source bytes')
        stored = {field: r[field] for field in READERS if field in r}
        if stored or (not r.get('extraction_issues') and any(applies(r) for applies, _ in READERS.values())):
            require(stored == collect(path.read_bytes(), r), 'recorded tables differ from input')
        signed = []
        if stored_directory:
            signed = smi_signatures.verify_directory(path.read_bytes(), r)
        if r.get('container') in smi_directory.CONTAINERS:
            expected = smi_directory.read(path.read_bytes()) or {}
            for key in ('header_offsets', 'transport_regions', 'transport_metadata'):
                require(expected.get(key) == r.get(key), 'SMI transport differs from input')
            signed = expected.get('signed_ranges', [])
        if r.get('container') in HYNIX_CONTAINERS and r.get('directory'):
            from ..containers.hynix_layout import hynix_sections, transport_metadata
            source = path.read_bytes()
            actual = hynix_sections(source)
            expected = [{k: v for k, v in entry.items() if k != 'artifact'} for entry in r['directory']]
            require(actual and actual['directory'] == expected, 'sector directory or tags differ from input')
            require(actual['header_offsets'] == r['header_offsets']
                    and transport_metadata(actual) == r['transport_metadata'],
                    'SK hynix transport or digests differ from input')
            signed = hynix_ranges(source, actual)
        if r.get('container') == 'phison_code_blocks' and r.get('transport_regions'):
            from ..containers.phison_layout import phison_layout
            source = path.read_bytes()
            actual = phison_layout(source)
            require(actual and actual['directory'] == r.get('directory', [])
                    and actual['regions'] == r['transport_regions']
                    and actual['header_offsets'] == r['header_offsets']
                    and r['transport_metadata'] == {'controller': actual['controller'], **actual.get('checks', {})},
                    'Phison transport or CRC differs from input')
            signed = phison_ranges(source, actual)
        if r.get('container') == 'fluf002':
            from ..containers.fluf_layout import fluf_bot_metadata
            source = path.read_bytes()
            actual = fluf_bot_metadata(source)
            require(actual == r.get('transport_metadata'), 'FLUF header or signature differs from input')
            signed = fluf_ranges(source, actual)
        require(signed == r.get('signed_ranges', []), 'signed ranges differ from input')
        if 'profile' in r:
            verify_profile(r)
            measured = describe_file(path, legacy='windows' not in r['profile'])
            if 'windows' not in r['profile']:
                measured = {k: measured[k] for k in r['profile']}
            require(r['profile'] == measured, 'transport statistics differ from input')
            require(r['entropy'] == round(entropy(path.read_bytes()), 5), 'entropy differs from input')
    declared = {mid: r['releases'] for mid, r in records.items() if 'releases' in r}
    if declared:
        require(declared == bindings(records.values()), 'release fields differ from archive manifest')


def artifact_coverage(triage, selected, *, load_map=None, export=None):
    records = {r['id']: r for r in triage.get('artifacts', [])}
    selected = set(selected)
    backed = {}
    if export is not None:
        for mid, m in export['modules'].items():
            backed[mid] = [(r['file_offset'], r['file_offset'] + r['end'] - r['start']) for r in m['backed']]
    elif load_map:
        for mid in selected.intersection(load_map):
            backed[mid] = [(r['file_offset'], r['file_offset'] + r['file_size']) for r in load_map[mid]['regions']
                           if r['file_size']]
    unknown, unresolved, issues = [], set(triage.get('unresolved_packages', [])), {}
    candidates = {m['id'] if isinstance(m, dict) else m for m in triage.get('modules', [])}
    opaque = set(triage.get('opaque', []))
    known = selected | opaque | candidates
    old_failures = set()
    for warning in triage.get('warnings', []):
        prefix = re.match(r'^(m[0-9]+): (?:ZIP|7z|tar|cpio|cab|fat): ', warning)
        if prefix:
            old_failures.add(prefix[1])
    for mid, record in records.items():
        failures = list(record.get('extraction_issues', []))
        if mid in old_failures and not failures and record.get('container'):
            failures.append({'reason': 'extraction_failed'})
        if record.get('key_required') and not any(i['reason'] == 'encrypted_member' for i in failures):
            failures.append({'reason': 'encrypted_member'})
        if failures:
            issues[mid] = failures
        contents = record.get('children') or record.get('member_aliases')
        if failures or (record.get('container') and not contents):
            unresolved.add(mid)
        if (mid not in known and mid not in unresolved and not contents and
                record.get('role', 'unknown') == 'unknown' and not record.get('container')):
            unknown.append(mid)
    return dict(unplaced=unplaced_spans(triage, records, backed), opaque=sorted(opaque),
                unselected=sorted(candidates - selected), unresolved_packages=sorted(unresolved),
                unidentified=unknown, extraction_issues=issues)


def artifact_records(triage, coverage, selected):
    gaps = defaultdict(list)
    for span in coverage['unplaced']:
        gaps[span['module']].append({k: v for k, v in span.items() if k != 'module'})
    states = {mid: status for status, ids in (
        ('unidentified', coverage['unidentified']), ('opaque', coverage['opaque']),
        ('unresolved_package', coverage['unresolved_packages']), ('unselected', coverage['unselected']), ('mapped', selected))
              for mid in ids}
    rows = []
    for record in triage.get('artifacts', []):
        mid, method = record['id'], record['method']
        role = record.get('role', 'unknown')
        row = {k: record[k] for k in ('id', 'parent', 'name', 'size', 'sha256', 'method')}
        row.update(role=role, status=states.get(mid, 'ancillary' if role != 'unknown' else 'container'),
                   location=location(method, record['offset'], record.get('segments')))
        for key in ('container', 'transport_address', 'header_offsets', 'transport_metadata', 'transport_regions',
                    *READERS, 'entropy', 'profile', 'encoded_extent', 'address_records', 'releases', 'signed_ranges', 'sector_tag_comparison'):
            if key in record:
                row[key] = record[key]
        if record.get('directory'):
            row['directory'] = [{k: v for k, v in entry.items() if k in DIRECTORY_FIELDS}
                                for entry in record['directory']]
        if mid in gaps:
            row['unplaced'] = gaps[mid]
        if mid in coverage['extraction_issues']:
            row['extraction_issues'] = coverage['extraction_issues'][mid]
        if record.get('member_aliases'):
            row['member_aliases'] = [dict(artifact=a['artifact'], name=a['name'], method=a['method'],
                                          location=location(a['method'], a['offset'], a.get('segments')))
                                     for a in record['member_aliases']]
        rows.append(row)
    return rows


def verify_records(rows, modules, source_sha256):
    require(isinstance(rows, list) and rows, 'expected source artifacts')
    records = {r['id']: r for r in rows}
    require(len(records) == len(rows), 'duplicate artifact identity')
    roots = [r for r in rows if r['parent'] is None]
    require(len(roots) == 1 and roots[0]['sha256'] == source_sha256 and roots[0]['method'] == 'input',
            'artifact tree input mismatch')
    require({r['id'] for r in rows if r['status'] == 'mapped'} == modules.keys(), 'mapped artifact set mismatch')

    def check_location(row, size, parent):
        loc = row['location']
        offset = loc.get('parent_file_offset', loc.get('parent_stream_offset', 0))
        require(type(offset) is int and offset >= 0 and loc == location(row['method'], offset, loc.get('segments')),
                'artifact offset semantics')
        if loc['kind'] == 'parent_file_segments':
            verify_segments(loc, size, parent)
        if loc['kind'] in ('parent_file_extent', 'transformed_extent'):
            require(parent and offset + size <= parent['size'], 'artifact extent outside parent')
            if row['method'] == 'zip_stored':
                require(parent.get('container') == 'zip' and offset >= 31, 'invalid stored ZIP extent')
            if row['method'] == 'iso_file':
                require(parent.get('container') == '7z' and offset > 0 and offset % 2048 == 0, 'invalid ISO extent')
        if loc['kind'] == 'transformed_extent':
            require(size % 4 == 0, 'partial transport word')
        if loc['kind'] == 'decoded_stream':
            require(parent and offset < parent['size'], 'encoded stream outside parent')

    seen = set()
    required = {'id','parent','name','size','sha256','method','role','status','location'}
    optional = {'container','transport_address','unplaced','directory','extraction_issues','member_aliases',
                'header_offsets','transport_metadata','transport_regions',*READERS,'entropy','profile','encoded_extent','releases',
                'signed_ranges','sector_tag_comparison','address_records'}
    for r in rows:
        mid, parent = r['id'], records.get(r['parent'])
        require(required <= r.keys() <= required | optional and
                all(isinstance(r[k], str) and r[k] for k in ('id','name','method','role','status')),
                'artifact metadata fields')
        require(re.fullmatch(r'm[0-9]+', mid) and re.fullmatch(r'[0-9a-f]{64}', r['sha256']) and
                type(r['size']) is int and r['size'] > 0, 'invalid artifact identity or size')
        require((r['parent'] is None) == (r['method'] == 'input') and
                (r['parent'] is None or r['parent'] in seen), 'invalid artifact parent')
        seen.add(mid)
        require(r['status'] in {'mapped','ancillary','container','unidentified','unresolved_package','unselected','opaque'},
                'unknown artifact status')
        check_location(r, r['size'], parent)
        if 'releases' in r:
            verify_claims(r, records)
        # Older dossiers only recorded the start of compressed streams.
        if r['method'] not in STREAMS:
            require(('encoded_extent' in r) == (r['method'] == 'format_decode'), 'expected encoded extent')
        addressed = r['method'] == 'format_decode' and parent.get('container') in RECORD_CONTAINERS
        require(('address_records' in r) == addressed, 'expected address records')
        if addressed:
            info = r['address_records']
            require(check_records(info, r['size'], parent['container']), 'invalid address records')
            if mid in modules:
                expected = [dict(start=p['address'], end=p['address']+p['size'], file_offset=p['file_offset'])
                            for p in info['ranges']]
                actual = [dict(start=p['start'], end=p['end'], file_offset=p['file_offset'])
                          for p in modules[mid]['backed']]
                require(actual == expected, 'module disagrees with address records')
        if 'encoded_extent' in r:
            extent = r['encoded_extent']
            require(isinstance(extent, dict) and set(extent) == {'size', 'sha256'} and type(extent['size']) is int
                    and 0 < extent['size'] <= parent['size'] - r['location']['parent_stream_offset']
                    and re.fullmatch(r'[0-9a-f]{64}', extent['sha256']), 'invalid encoded extent')
        if mid in modules:
            require((r['size'], r['sha256']) == (modules[mid]['size'], modules[mid]['sha256']),
                    'mapped artifact identity differs from frozen module')
        if 'sector_tag_comparison' in r:
            require(r['method'] in ('provided_decoded', 'vendor_decoder') and parent and parent['method'] == 'hynix_sectors',
                    'unexpected sector candidate comparison')
            source = records.get(parent['parent'], {})
            entry = next((e for e in source.get('directory', []) if e.get('artifact') == parent['id']), None)
            require(entry and entry.get('tag_max', 65536) < 65536 and LENGTH_FIELDS <= entry.keys()
                    and 'tags_sha256' in entry, 'missing candidate sector descriptor')
            verify_comparison(r['sector_tag_comparison'], r, entry)
        for span in r.get('unplaced', []):
            require(type(span['offset']) is int and type(span['size']) is int and span['offset'] >= 0
                    and 0 < span['size'] <= r['size'] - span['offset'], 'invalid unplaced file extent')
            child = records.get(span.get('artifact'))
            if 'artifact' in span:
                require(child and child['parent'] == mid, 'unplaced span child mismatch')
        for alias in r.get('member_aliases', []):
            require(set(alias) == {'artifact','name','method','location'}, 'artifact alias fields')
            target = records.get(alias['artifact'])
            require(target is not None, 'unknown artifact alias')
            check_location(alias, target['size'], r)
        for issue in r.get('extraction_issues', []):
            require({'reason'} <= issue.keys() <= {'reason','name'} and
                    all(isinstance(v, str) and v for v in issue.values()), 'artifact extraction issue fields')
        mismatch = any(e.get('reference_hash') != e.get('stored_hash') for e in r.get('directory', []))
        require(mismatch == any(e['reason'] == 'reference_mismatch' for e in r.get('extraction_issues', [])),
                'inconsistent directory checksum status')
        if r['method'] == 'unverified_extent':
            require(parent and any(e.get('artifact') == mid for e in parent.get('directory', []))
                    and mid not in modules, 'unverified bytes cannot be loaded')
        if 'header_offsets' in r:
            headers = r['header_offsets']
            require(isinstance(headers, list) and all(type(v) is int and 0 <= v < r['size'] for v in headers)
                    and sorted(set(headers)) == headers, 'invalid transport header offsets')
        if 'transport_metadata' in r:
            values = r['transport_metadata']
            require(isinstance(values, dict) and all(isinstance(k, str) and k and
                    (type(v) is int and 0 <= v <= r['size'] or isinstance(v, str) and 0 < len(v) <= 128)
                    for k,v in values.items()), 'invalid transport metadata')
            if {'cab_block_count', 'cab_checksum_count'} & values.keys():
                require(r.get('container') == 'cab' and type(values.get('cab_block_count')) is int
                        and type(values.get('cab_checksum_count')) is int
                        and 0 <= values['cab_checksum_count'] <= values['cab_block_count'] <= 65535
                        and values['cab_block_count'] > 0, 'invalid CAB block counts')
            if {'address_peer', 'address_peer_sha256'} & values.keys():
                peer = records.get(values.get('address_peer'))
                require(peer and peer != r and parent and peer['parent'] == r['parent'] and
                        peer['method'] in MEMBER_FAMILY and MEMBER_FAMILY[peer['method']] == MEMBER_FAMILY.get(r['method'])
                        and peer['sha256'] == values.get('address_peer_sha256'), 'invalid sibling ARM bank')
            checks = {'header_crc_count', 'descriptor_crc_count', 'member_crc_count', 'payload_crc_count'}
            if checks & values.keys():
                require(r.get('container') == 'phison_code_blocks' and checks <= values.keys()
                        and all(type(values[k]) is int for k in checks)
                        and values['header_crc_count'] <= values['descriptor_crc_count'] <= len(r.get('header_offsets', []))
                        and values['payload_crc_count'] <= len(r['header_offsets'])
                        and values['member_crc_count'] == sum('phison_crc32' in e for e in r.get('directory', []))
                        < len(r['header_offsets']), 'invalid Phison CRC counts')
        metadata = r.get('transport_metadata', {})
        bc = r.get('container') in ('hynix_ebcp', 'hynix_ebincep2') and r.get('directory')
        if bc or {'group_sha256_count', 'prefix_sha256_count'} & metadata.keys():
            groups = r.get('header_offsets', [])[1:]
            require(bc and 1 <= len(groups) <= 128 and r['header_offsets'][0] == 0
                    and metadata.get('prefix_sha256_count') == 2
                    and metadata.get('group_sha256_count') == len(groups)
                    and metadata.get('group_crc_count') == len(groups)
                    and metadata.get('prefix_crc_count') == 3
                    and {entry.get('header_offset') for entry in r['directory']} == set(groups),
                    'invalid SK hynix BC digest counts')
        elif {'group_crc_count', 'package_crc_count', 'prefix_crc_count'} & metadata.keys():
            groups = r.get('header_offsets', [])[1:]
            require(r.get('container') == 'hynix_eksschep' and 1 <= len(groups) <= 128
                    and metadata.get('group_crc_count') == len(groups)
                    and metadata.get('package_crc_count') == 2 and 'prefix_crc_count' not in metadata
                    and {entry.get('header_offset') for entry in r.get('directory', [])} == set(groups),
                    'invalid SK hynix package CRC counts')
        if 'transport_regions' in r:
            cursor = 0
            checksums = {'checksum', 'checksum_size'} if 'smi_table' in metadata else set()
            for span in r['transport_regions']:
                require({'offset','size','kind'} <= span.keys() <=
                        {'offset','size','kind','member','part','table_offset'} | checksums and span['offset'] == cursor
                        and type(span['offset']) is int and type(span['size']) is int and span['size'] > 0
                        and span['kind'] in ('header','payload','gap','trailer'), 'invalid transport region')
                if 'table_offset' in span:
                    require(type(span['table_offset']) is int and 0 <= span['table_offset'] < r['size'],
                            'transport table outside artifact')
                cursor += span['size']
            require(cursor == r['size'], 'transport regions must cover artifact')
        if ({'smi_table', 'smi_key', 'payload_sha256_count', 'payload_sha384_count'} & metadata.keys()
                or r.get('container') == 'smi_directory'
                or r.get('container') in smi_directory.CONTAINERS and 'transport_regions' in r):
            smi_directory.check_record(r)
        observations(r)
        if 'entropy' in r:
            require(type(r['entropy']) in (int,float) and 0 <= r['entropy'] <= 8, 'invalid byte entropy')
        if 'profile' in r:
            verify_profile(r)
        if 'signed_ranges' in r:
            check_rows(r)
        for entry in r.get('directory', []):
            require({'offset','size'} <= entry.keys() <= DIRECTORY_FIELDS
                    and type(entry['offset']) is int and type(entry['size']) is int and entry['offset'] >= 0
                    and 0 < entry['size'] <= r['size'] - entry['offset'], 'invalid artifact directory extent')
            for key in ('header_offset','table_offset'):
                if key in entry:
                    require(type(entry[key]) is int and 0 <= entry[key] < r['size'], 'invalid directory field offset')
            if 'parts' in entry:
                parts = entry['parts']
                require(isinstance(parts, list) and 2 <= len(parts) <= 1024
                        and entry.get('table_offset') == parts[0]['table_offset'], 'invalid original directory parts')
                cursor, fields = entry['offset'], set()
                for part in parts:
                    require(set(part) == {'offset', 'size', 'tag', 'table_offset', 'sha256'}
                            and all(type(part[k]) is int for k in ('offset','size','tag','table_offset'))
                            and cursor == part['offset'] and part['size'] > 0 and 0 <= part['tag'] < 2**64
                            and 0 <= part['table_offset'] < r['size'] and part['table_offset'] not in fields
                            and re.fullmatch('[a-f0-9]{64}', part['sha256']), 'invalid original directory part')
                    fields.add(part['table_offset'])
                    cursor += part['size']
                require(cursor == entry['offset']+entry['size'], 'bank parts differ from stored extent')
            if CHECKSUM_FIELDS.intersection(entry):
                require(CHECKSUM_FIELDS <= entry.keys() and valid_checksum(entry['reference_hash'])
                        and valid_checksum(entry['stored_hash'])
                        and entry['reference_hash'][:7] == entry['stored_hash'][:7],
                        'invalid directory checksum fields')
            if 'phison_crc32' in entry:
                require(r.get('container') == 'phison_code_blocks'
                        and 'member_crc_count' in r.get('transport_metadata', {})
                        and entry['offset'] in r.get('header_offsets', [])
                        and entry.get('header_offset') in r.get('header_offsets', [])
                        and type(entry.get('table_offset')) is int
                        and entry['header_offset'] + 0x100 <= entry['table_offset'] <= entry['header_offset'] + 0x1e0
                        and entry['table_offset'] % 32 == 0
                        and isinstance(entry['phison_crc32'], str) and re.fullmatch('[a-f0-9]{8}', entry['phison_crc32']),
                        'invalid Phison member CRC')

            if GB_FIELDS.intersection(entry):
                counts = entry.get('gb_sector_counts')
                total = entry.get('gb_sector_total')
                require(r.get('container') == 'phison_code_blocks'
                        and r.get('transport_metadata', {}).get('controller') in ('PS5027', 'PS5029')
                        and entry.get('member') == 'GB' and entry.get('type_hex') == '47420000'
                        and type(entry.get('table_offset')) is int
                        and entry['table_offset'] + 32 <= entry['offset']
                        and isinstance(counts, list) and len(counts) == 5
                        and all(type(n) is int and 0 < n <= 0xffff for n in counts)
                        and type(total) is int and sum(counts) == total <= 0xffff
                        and (total + 6) * 512 == entry['size'], 'invalid GB sector accounting')
            if LENGTH_FIELDS.intersection(entry):
                require(SECTOR_FIELDS <= entry.keys() and LENGTH_FIELDS <= entry.keys()
                        and type(entry['padding_bytes']) is int and 0 <= entry['padding_bytes'] < 512
                        and type(entry['declared_length']) is int and entry['declared_length'] > 0
                        and type(entry['sector_count']) is int and
                        entry['declared_length'] + entry['padding_bytes'] == entry['sector_count']*512,
                        'invalid SK hynix declared/padded length')
            if HYNIX_FIELDS.intersection(entry):
                require(SECTOR_FIELDS <= entry.keys() and HYNIX_FIELDS <= entry.keys()
                        and all(type(entry[k]) is int and 0 <= entry[k] < 2**32
                                for k in ('section_group', 'section_word'))
                        and re.fullmatch('[a-f0-9]{16}', entry['section_id_hex'])
                        and re.fullmatch('[a-f0-9]{64}', entry['tags_sha256']), 'invalid SK hynix section metadata')
            if SECTOR_FIELDS.intersection(entry):
                require(r.get('container') in HYNIX_CONTAINERS and SECTOR_FIELDS <= entry.keys()
                        and all(type(entry[k]) is int for k in SECTOR_FIELDS)
                        and entry['sector_count'] > 0 and 0 <= entry['tag_max'] <= 0xffffffff
                        and entry['data_offset'] == entry['offset'] + 48
                        and entry['tags_offset'] == entry['data_offset'] + entry['sector_count'] * 512
                        and entry['size'] == 48 + entry['sector_count'] * 516, 'invalid sector/tag geometry')
            if 'artifact' in entry:
                child = records.get(entry['artifact'])
                require(child and child['parent'] == mid, 'invalid directory member')
                require((child['method'] == 'unverified_extent') == mismatch,
                        'directory checksum and extraction method differ')
                if child['method'] in DIRECT and entry.get('stored_hash', '').startswith('sha256:'):
                    require(entry['stored_hash'] == 'sha256:' + child['sha256'],
                            'stored checksum differs from extracted bytes')
                position = entry.get('data_offset', entry['offset'])
                length = entry['sector_count'] * 512 if 'sector_count' in entry else entry['size']
                require(child.get('encoded_extent', child)['size'] == length and
                        child['location'] == location(child['method'], position) and
                        (child['method'] in DIRECT or child['method'] in ('swap32', 'format_decode')),
                        'directory and extracted coordinates differ')
                if 'transport_address' in entry:
                    require(entry['transport_address'] == child.get('transport_address'),
                            'directory and extracted transport address differ')
