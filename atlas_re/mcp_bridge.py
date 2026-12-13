"""Line-delimited MCP stdio. The cold-start bridge only requires the Python standard library."""
import argparse
import codecs
import json
import re
import sys
from pathlib import Path
from . import __version__
from .workflow.backend import rpc
from .common import canonical, digest, read_json, sha
from .workflow.state import current

READS = {
    'inventory': ('Page through functions, strings and regions.', ('module',), ('offset', 'limit')),
    'top_functions': ('List functions sorted by callers, callees, or size.', ('module',), ('sort_by', 'offset', 'limit')),
    'unmapped_targets': ('List unmapped targets and page through 64-KiB data ranges of unknown type.', ('module',), ('offset', 'limit', 'bank_offset')),
    'function': ('Decompile a function with ASM and call edges. Pages default to 64 lines (max 256); focus centers the page on an instruction PC, or continue at next_offset.', ('module', 'address'), ('offset', 'limit', 'focus')),
    'read_memory': ('Read a bounded range of mapped bytes.', ('module', 'address'), ('size',)),
    'read_source_bytes': ('Read raw bytes from the original file (including unmapped headers) by file offset.', ('module',), ('offset', 'size')),
    'xrefs': ('References to an address.', ('module', 'address'), ()),
    'xrefs_from': ('Outgoing references.', ('module', 'address'), ('offset', 'limit')),
    'search_functions': ('Find current function names.', ('module', 'pattern'), ('offset', 'limit')),
    'search_strings': ('Find defined strings and raw NUL-terminated ASCII by default.', ('module', 'pattern'), ('offset', 'limit', 'include_raw')),
    'search_bytes': ('Search mapped memory for UTF-8 text or hex: byte pattern (e.g. hex:b05b0280).', ('module', 'pattern'), ('offset', 'limit')),
    'search_scalars': ('Find a constant or address, ranked by function by default. Page over groups or, with group_by_function=false, instructions. compare_only filters before pagination.',
                       ('module', 'value'), ('offset', 'limit', 'compare_only', 'group_by_function')),
}
WRITES = {
    'revision_claim': ('For the active revision, list claim IDs and paths with amendment SHA. Supply id for editable fields, path and reviewer note. Continue large values at next (character offset).', (), ('id', 'offset', 'limit')),
    'stage_report': ('Save a JSON answer for the active pass, or amend a receipt with amend_sha256 and changes [{path: [field, index, field], value: ...}]. A final "-" appends to a list. Return the resulting path to the coordinator for record-pass.', ('section', 'report'), ()),
    'quick_anchors': ('Cold inventory of instruction users, referenced strings, and NVMe reply-field writes in the listing, up to limit per section. Confirm leads in function and caller.', ('module',), ('limit',)),
    'mechanism_map': ('Page through disjoint groups of entries with listing cues, without decompiling every function. opened counts any prior exploration, not proof.', ('module',), ('offset', 'limit')),
    'state_changes': ('Page through local write PCs in an opened function, widths, candidate destinations, value expressions and predecessor conditional sites. Includes raw stores when SSA is missing.', ('module','address'), ('offset','limit')),
    'object_paths': ('Find instruction users of an exact address OR source-backed pointer slots containing it; via_slot is not a pointee read/write. Works with unmapped object addresses.', ('module','address'), ('offset','limit')),
    'access_sites': ('Page through listing references to this exact object/slot. Includes instruction and enclosing entry; DATA alone does not establish a write.', ('module', 'address'), ('offset', 'limit')),
    'call_route': ('Look for a short directed chain of direct calls/jumps between two known function entries. Check the returned instruction sites; not proof of data flow.', ('module', 'address', 'target'), ()),
    'operand_slice': ('For a PC in an opened function, trace local high P-code operands. patterns suggests checks for indexed memory, selection, counters and thresholds. Confirm the condition and effects in ASM.', ('module', 'address'), ()),
    'subsystem_leads': ('Up to six starts. ranked: subsystem cues (default); mixed: alternate cues, long functions and fan-out within the remaining opening budget. Listing leads are not semantic evidence.', (), ('strategy',)),
    'path_neighbors': ('Rank up to 12 related functions by call and shared table evidence for the active subsystem.',
                       ('module', 'address'), ('table',)),
    'create_function': ('Disassemble and create a function inside an already-mapped executable block (optional mode: arm|thumb).',
                        ('module', 'address'), ('mode',)),
    'rename': ('Rename a function in this Ghidra project.', ('module', 'address', 'name'), ()),
    'define_struct': ('Define a layout. Fields in offset order have name, offset, width (1/2/4/8 bytes), count.',
                      ('module', 'name', 'size', 'fields'), ()),
    'set_return_type': ('Set an existing function return type by Ghidra type path.',
                        ('module', 'address', 'type_path'), ()),
    'annotate_pointer': ('Type a data slot as a pointer.', ('module', 'address'), ()),
}
ARTIFACT = {'read_artifact': ('Read frozen JSON or evidence in pages. JSON hashes use canonical encoding.',
                              ('path',), ('offset',))}
ARTIFACT['asm_window'] = (
    'Read up to 128 lines around one cited frozen ASM range. Checks hashes of the complete file and export.',
    ('ref',), ('context',))
ARTIFACT['export_summary'] = (
    'Verify the frozen export hash and page through inspected evidence. include_inventory also lists machine-only ASM. '
    'Supply module and address to page through references from one function.',
    (), ('module', 'address', 'offset', 'limit', 'include_inventory'))
ARTIFACT['review_claim'] = (
    'Verify the frozen draft, export and targeted review scope. With no id, page through required claim IDs, '
    'statuses and titles (up to 128 rows). With id, read that claim without separately reviewed children. '
    'Large claim JSON is paged by Unicode character offset (up to 16000 per page). Continue at next.',
    (), ('id', 'offset', 'limit'))


def export_summary(work, meta, module=None, address=None, offset=0, limit=48, include_inventory=False):
    export = read_json(work / 'ghidra-export.json')
    checksum = digest(canonical(export))
    if checksum != meta['export_sha256']:
        raise ValueError('frozen export hash mismatch')
    if offset < 0 or not 1 <= limit <= 128:
        raise ValueError('offset >= 0 and limit between 1 and 128 required')
    if module is not None and module not in export['modules']:
        raise ValueError('unknown frozen module')
    def page_end(total):
        return offset + limit if offset + limit < total else None
    if address is not None:
        if module not in export['modules']:
            raise ValueError('supply a frozen module with address')
        data = export['modules'][module]
        entry = hex(int(address, 0))
        fn = data['functions'][entry]
        refs = [r for r in data.get('references', [])
                if any(lo <= r['from'] < hi for lo, hi in fn['ranges'])]
        return dict(sha256=checksum, module=module, address=entry, function=fn,
                    references=refs[offset:offset+limit], total=len(refs), next=page_end(len(refs)))
    files = sorted((name, info) for name, info in export['evidence'].items()
                   if (module is None or info['module'] == module) and
                   (include_inventory or info.get('inspection') != 'inventory'))
    return dict(sha256=checksum, evidence=dict(files[offset:offset+limit]), total=len(files), next=page_end(len(files)),
                modules={mid: {k: data[k] for k in ('language', 'endian', 'base', 'regions', 'load_status')}
                         for mid, data in export['modules'].items() if module is None or mid == module})


ARG_TYPES = {**dict.fromkeys(('offset', 'limit', 'size', 'bank_offset', 'context'), int),
             **dict.fromkeys(('include_raw', 'include_inventory', 'compare_only', 'group_by_function'), bool),
             'report': dict}
JSON_TYPES = {int: 'integer', bool: 'boolean', str: 'string', dict: 'object'}


def verified_bytes(work, meta, name):
    path = Path(name)
    if not path.is_absolute():
        path = work / path
    rel = path.relative_to(work).as_posix()
    if path.resolve() != path:
        raise ValueError('invalid artifact path or offset')
    checksums = {'draft-frozen.json': 'draft_sha256', 'ghidra-export.json': 'export_sha256'}
    if meta.get('review_scope_sha256'):
        checksums['review-scope.json'] = 'review_scope_sha256'
    if rel in checksums:
        data = path.read_bytes()
        checksum = digest(canonical(json.loads(data)))
        if checksum != meta[checksums[rel]]:
            raise ValueError('frozen JSON hash mismatch')
    elif re.fullmatch(r'evidence/m[0-9]+_fn_[0-9a-f]+\.(?:asm|c)', rel):
        export = read_json(work / 'ghidra-export.json')
        if digest(canonical(export)) != meta['export_sha256']:
            raise ValueError('frozen export hash mismatch')
        data = path.read_bytes()
        checksum = digest(data)
        if checksum != export['evidence'][path.name]['sha256']:
            raise ValueError('evidence hash mismatch')
    else:
        raise ValueError('outside frozen bundle')
    return data, checksum


def frozen_memory(work, meta, module, address, size=64):
    """Return only a file-backed frozen VA window; never synthesize RAM/MMIO.

    Stream and authenticate the complete covering export segment, including bytes
    outside the requested window. No stale process, host address or linear VA guess.
    """
    import hashlib
    data, export_hash = verified_bytes(work, meta, 'ghidra-export.json')
    m = json.loads(data)['modules'][module]
    lo = int(address, 0); hi = lo + min(max(1, size), 4096)
    ranges = [r for r in m['backed'] if r['start'] <= lo < hi <= r['end']]
    if len(ranges) != 1:
        return None  # may be volatile, unbacked, or cross a block; a live worker is required
    r, result = ranges[0], bytearray()
    h = hashlib.sha256(); pc = r['start']
    with Path(m['binary']).open('rb') as f:
        f.seek(r['file_offset'])
        while pc < r['end']:
            block = f.read(min(1024*1024, r['end']-pc))
            if not block:
                raise ValueError('incomplete frozen backing')
            h.update(block)
            if pc < hi and lo < pc + len(block):
                result.extend(block[max(lo-pc,0):hi-pc])
            pc += len(block)
    if h.hexdigest() != r['sha256'] or len(result) != hi-lo:
        raise ValueError('frozen backing hash or window mismatch')
    return dict(address=address, bytes=result.hex(), source='frozen_file_backing', export_sha256=export_hash)


def asm_window(work, meta, ref, context=3):
    from .dossier.evidence import parse_ref
    m = parse_ref(ref)
    if not m[1].endswith('.asm') or not 0 <= context <= 16:
        raise ValueError('supply an anchored ASM range and context between 0 and 16')
    lo, hi = int(m[2]), int(m[3] or m[2])
    if not lo <= hi < lo + 128:
        raise ValueError('split the citation into windows of at most 128 lines')
    data, checksum = verified_bytes(work, meta, 'evidence/' + m[1])
    lines = data.decode('utf-8').splitlines()
    if hi > len(lines):
        raise ValueError('citation outside frozen file')
    first = max(1, lo-context, hi-127)
    last = min(len(lines), hi+context, first+127)
    return dict(file=m[1], sha256=checksum, first_line=first, last_line=last,
                text='\n'.join(lines[first-1:last]))


def artifact(work, meta, name, offset=0):
    if offset < 0:
        raise ValueError('invalid artifact offset')
    data, checksum = verified_bytes(work, meta, name)
    size = len(data)
    chunk = data[offset:offset + 16000]
    text, consumed = codecs.utf_8_decode(chunk, 'replace', offset + len(chunk) >= size)
    end = offset + consumed
    return {'text': text, 'next': end if end < size else None, 'sha256': checksum}


def review_claim(work, meta, id=None, offset=0, limit=None):
    from .model import claims, require

    draft, draft_hash = verified_bytes(work, meta, 'draft-frozen.json')
    hashes = dict(draft_sha256=draft_hash, export_sha256=verified_bytes(work, meta, 'ghidra-export.json')[1])
    children = {'mechanisms', 'findings', 'constants', 'structs', 'hypotheses'}

    def own_claims(reports):
        return {key: {k: v for k, v in unit.items() if k not in children} for key, unit in claims(reports).items()}

    sections = json.loads(draft)
    units = own_claims(sections)
    ids = sorted(units)
    if meta.get('review_scope_sha256'):
        data, hashes['review_scope_sha256'] = verified_bytes(work, meta, 'review-scope.json')
        scope = json.loads(data)
        require(all(scope.get(k) == hashes[k] for k in ('draft_sha256', 'export_sha256')), 'different revision snapshot')
        ids = scope['required_ids']
        sections = scope['sections']
        context = own_claims(sections)
        require(isinstance(ids, list) and all(isinstance(key, str) for key in ids) and ids == sorted(set(ids))
                and all(key in units and context.get(key) == units[key] for key in ids), 'invalid required claims in review scope')

    if id is None:
        size = 32 if limit is None else limit
        require(0 <= offset <= len(ids) and 1 <= size <= 128, 'invalid review index offset or limit')
        rows = []
        for key in ids[offset:offset+size]:
            unit = units[key]
            title = unit.get('title') or unit.get('name') or unit.get('interpretation') or unit.get('scope') or key
            rows.append(dict(id=key, status=unit['status'], title=title[:160]))
        end = offset + len(rows)
        return dict(hashes, required_ids=rows, total=len(ids), next=end if end < len(ids) else None)

    # Sibling mechanisms can supply the C backing a required chapter summary.
    # Their previous decisions still carry, so keep them out of the verdict index.
    chapter = id.split('.')[0]
    parent_review = chapter in ids or any(key.startswith(chapter + '.finding.') for key in ids)
    siblings = [chapter + '.mechanism.' + m['id'] for m in sections.get(chapter, {}).get('mechanisms', [])] if parent_review else []
    required = id in ids
    require(required or id in siblings, 'claim outside frozen review scope')
    if meta.get('review_scope_sha256'):
        require(all(key in units and context.get(key) == units[key] for key in siblings),
                'different frozen mechanism context')
    details = dict(id=id, review_required=required)
    if (id == chapter or ('.finding.' in id and '.hypothesis.' not in id)) and siblings:
        details['related_mechanisms'] = [dict(id=key, title=units[key]['title'], review_required=key in ids)
                                         for key in siblings]
    return _claim_page(units[id], dict(hashes, **details), offset, limit)


def _claim_page(unit, details, offset, limit):
    from .model import require
    text = canonical(unit).decode('utf-8')
    size = 12000 if limit is None else limit
    require(0 <= offset <= len(text) and 1 <= size <= 16000, 'invalid claim character offset or limit')
    if offset == 0 and len(text) <= size:
        return dict(details, claim=unit, next=None)
    end = offset + size
    return dict(details, text=text[offset:end], total_chars=len(text), next=end if end < len(text) else None)


def revision_claim(work, meta, id=None, offset=0, limit=None):
    from .model import located_claims, require
    from .workflow.pass_result import revision_input

    require(meta.get('revision_count'), 'begin a revision first')
    section = read_json(work / 'search-audit.json')['active_pass']
    unit, remarks = revision_input(work, section)
    require(unit and remarks, 'no revision for the active section')
    checksum = digest(canonical(unit))
    path = work / 'role-results' / f'{section}-{checksum}.json'
    require(path.is_file() and not path.is_symlink() and digest(canonical(read_json(path))) == checksum,
            'revision base missing or changed, begin this pass again')
    details = dict(section=section, amend_sha256=checksum, revision=meta['revision_count'])
    items = located_claims({section: unit})
    items.setdefault(section, (unit, []))
    notes = {r['id']: r for r in remarks}
    if id is None:
        size = 64 if limit is None else limit
        keys = sorted(items, key=lambda key: (key not in notes, key))
        require(0 <= offset <= len(keys) and 1 <= size <= 128, 'invalid revision index offset or limit')
        rows = [dict(id=key, path=items[key][1], has_remark=key in notes) for key in keys[offset:offset+size]]
        end = offset + len(rows)
        return dict(details, claims=rows, total=len(keys), next=end if end < len(keys) else None,
                    other_remarks=[r for r in remarks if r['id'] not in items] if not offset else [])
    require(id in items, 'claim outside active revision')
    claim, field_path = items[id]
    fields = {k: v for k, v in claim.items() if k not in
              ('mechanisms', 'findings', 'constants', 'structs', 'hypotheses')}
    details.update(id=id, path=field_path)
    if not offset and id in notes:
        details['remark'] = notes[id]
    return _claim_page(fields, details, offset, limit)


class Bridge:
    def __init__(self, pointer, readonly, loader=False):
        self.pointer = pointer
        self.readonly = readonly
        self.loader = loader
        if loader:
            if readonly:
                raise ValueError('incompatible roles')
            from .workflow.loader import TOOLS
            self.tools = TOOLS
            return
        self.tools = READS | (ARTIFACT if readonly else WRITES)

    def specs(self):
        result = []
        for name, (description, required, optional) in self.tools.items():
            properties = {k: {'type': JSON_TYPES[ARG_TYPES.get(k, str)]}
                          for k in required + optional}
            if 'fields' in properties:
                properties['fields'] = {'type': 'array', 'items': {'type': 'object',
                    'properties': {key: {'type': 'string' if key == 'name' else 'integer'}
                                   for key in ('name', 'offset', 'width', 'count')},
                    'required': ['name', 'offset', 'width', 'count'], 'additionalProperties': False}}
            result.append(dict(name=name, description=description, inputSchema=dict(
                type='object', properties=properties, required=list(required), additionalProperties=False)))
        return result

    def call(self, name, arguments):
        if name not in self.tools:
            raise ValueError('tool unavailable')
        _, required, optional = self.tools[name]
        if not set(required) <= arguments.keys() <= set(required + optional):
            raise ValueError('invalid tool arguments')
        for k, v in arguments.items():
            if type(v) is not (list if k == 'fields' else ARG_TYPES.get(k, str)):
                raise ValueError('wrong type for ' + k)
        if self.loader:
            if self.loader == 'proxy':
                return rpc(Path(self.pointer).parent / 'loader-session.json', name, **arguments)
            from .workflow.loader import inspect
            return inspect(self.pointer, name, arguments)
        work, meta = current(self.pointer)
        if meta['phase'] != ('FROZEN' if self.readonly else 'READY'):
            raise ValueError('role unavailable in phase ' + meta['phase'])
        if meta.get('load_map_sha256') and sha(work / 'load-map.json') != meta['load_map_sha256']:
            raise ValueError('confirmed load map changed')
        if self.readonly and name == 'read_memory':
            result = frozen_memory(work, meta, **arguments)
            if result is not None:
                return result
        if name == 'asm_window':
            return asm_window(work, meta, **arguments)
        if name == 'export_summary':
            return export_summary(work, meta, **arguments)
        if name == 'review_claim':
            return review_claim(work, meta, **arguments)
        if name == 'revision_claim':
            return revision_claim(work, meta, **arguments)
        if name == 'read_artifact':
            return artifact(work, meta, arguments['path'], arguments.get('offset', 0))
        session = work / ('skeptic-session.json' if self.readonly else 'session.json')
        return rpc(session, name, **arguments)

    def dispatch(self, method, params):
        if method == 'initialize':
            version = params.get('protocolVersion')
            if version not in ('2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'):
                version = '2025-11-25'
            return dict(protocolVersion=version, capabilities={'tools': {}},
                        serverInfo={'name': 'atlas_ro' if self.readonly else 'atlas_loader' if self.loader else 'atlas_rw', 'version': __version__})
        if method == 'ping':
            return {}
        if method == 'tools/list':
            return {'tools': self.specs()}
        if method == 'tools/call':
            try:
                value = self.call(params['name'], params.get('arguments', {}))
                return {'content': [{'type': 'text', 'text': json.dumps(value, ensure_ascii=False)}]}
            except (ValueError, KeyError, TypeError, OSError) as exc:
                return {'isError': True, 'content': [{'type': 'text', 'text': str(exc)}]}
        raise LookupError('unknown method')


def serve(pointer, readonly, loader=False):
    bridge = Bridge(pointer, readonly, loader)
    for line in sys.stdin.buffer:
        ident = None
        try:
            msg = json.loads(line)
            if 'id' not in msg:
                continue
            ident = msg['id']
            reply = {'result': bridge.dispatch(msg['method'], msg.get('params', {}))}
        except LookupError as exc:
            reply = {'error': {'code': -32601, 'message': str(exc)}}
        except (ValueError, TypeError, AttributeError) as exc:
            reply = {'error': {'code': -32600, 'message': str(exc)}}
        print(json.dumps({'jsonrpc': '2.0', 'id': ident, **reply}), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--state', default='.atlas-re/current')
    parser.add_argument('--readonly', action='store_true')
    parser.add_argument('--loader-proxy', action='store_true')
    args = parser.parse_args()
    serve(args.state, args.readonly, 'proxy' if args.loader_proxy else False)


if __name__ == '__main__':
    main()
