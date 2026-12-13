"""Archive Ghidra's instruction inventory and file-backed static data."""

import hashlib
import re
from bisect import bisect_right
from pathlib import Path

from ..common import canonical
from ..cli.progress import emit
from ..model import require


def _contains(ranges, start, end):
    return any(lo <= start < end <= hi for lo, hi in ranges)


def data_windows(module, metadata, calls):
    """Keep immutable table/literal bytes actually inspected by the writer."""
    spans = set()
    for event in calls:
        if event.get('method') != 'read_memory' or event.get('module') != module or 'error' in event:
            continue
        args = event['params']
        start = int(args['address'], 0)
        size = min(max(args.get('size', 64), 1), 4096)
        end = start + min(size, event.get('returned_bytes', size))
        for region in metadata['backed']:
            lo, hi = max(start, region['start']), min(end, region['end'])
            if lo < hi:
                spans.add((lo, region['file_offset'] + lo - region['start'], hi - lo))
    if not spans:
        return []
    windows = []
    with Path(metadata['binary']).open('rb') as binary:
        for address, offset, length in sorted(spans):
            binary.seek(offset)
            raw = binary.read(length)
            if len(raw) != length:
                raise ValueError('incomplete file-backed memory window')
            windows.append(dict(address=address, file_offset=offset, bytes=raw.hex(),
                                sha256=hashlib.sha256(raw).hexdigest()))
    return windows


def validate_data_windows(module, check_bytes=None):
    """Check portable data provenance, additionally comparing a trusted binary if supplied."""
    seen = set()
    for row in module.get('data_windows', []):
        if (not isinstance(row, dict) or set(row) != {'address', 'file_offset', 'bytes', 'sha256'} or
                type(row['address']) is not int or type(row['file_offset']) is not int or
                not isinstance(row['bytes'], str) or not re.fullmatch(r'(?:[0-9a-f]{2}){1,4096}', row['bytes'])):
            raise ValueError('invalid data window')
        raw = bytes.fromhex(row['bytes'])
        address, offset = row['address'], row['file_offset']
        if not any(r['start'] <= address and address + len(raw) <= r['end'] and
                   offset == r['file_offset'] + address - r['start'] for r in module['backed']):
            raise ValueError('data window outside backing')
        key = address, offset, len(raw)
        if key in seen or hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise ValueError('duplicate or damaged data window')
        seen.add(key)
        if check_bytes is not None and check_bytes[offset:offset + len(raw)] != raw:
            raise ValueError('data window differs from source bytes')


def _union(spans):
    merged = []
    for lo, hi in sorted(spans):
        require(type(lo) is int and type(hi) is int and 0 <= lo < hi, 'invalid static data interval')
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return merged


def static_data_index(mid, module, space):
    """Intersect recognized objects with backing. Physical aliases share archive bytes."""
    require(re.fullmatch(r'm[0-9]+', mid) and isinstance(space, str) and space, 'invalid static data module/space')
    objects = {}
    for d in module['data_objects']:
        require(isinstance(d['space'], str) and d['space'], 'data object missing address space')
        objects.setdefault(d['space'], []).append((d['start'], d['end']))
    primary = _union(objects.pop(space, []))
    gaps = [dict(space=other, start=lo, end=hi, reason='space_without_file_map')
            for other, spans in sorted(objects.items()) for lo, hi in _union(spans)]
    # A Ghidra block and a confirmed load segment can divide the same linear projection.
    backing = []
    for r in sorted(module['backed'], key=lambda row: row['start']):
        lo, hi, off = r['start'], r['end'], r['file_offset']
        require(all(type(v) is int and v >= 0 for v in (lo, hi, off)) and lo < hi
                and off + hi - lo <= module['size'], 'invalid static data backing')
        delta = off - lo
        if backing and lo <= backing[-1][1] and delta == backing[-1][2]:
            backing[-1][1] = max(backing[-1][1], hi)
        else:
            require(not backing or lo >= backing[-1][1], 'ambiguous static data backing')
            backing.append([lo, hi, delta])
    ends = [hi for _, hi, _ in backing]
    spans = []
    for start, end in primary:
        cursor = start
        i = bisect_right(ends, start)
        while i < len(backing) and backing[i][0] < end:
            lo, hi, delta = backing[i]
            lo, hi = max(start, lo), min(end, hi)
            if cursor < lo:
                gaps.append(dict(space=space, start=cursor, end=lo, reason='no_file_backing'))
            spans.append(dict(start=lo, end=hi, file_offset=lo + delta))
            cursor = hi
            i += 1
        if cursor < end:
            gaps.append(dict(space=space, start=cursor, end=end, reason='no_file_backing'))

    storage = _union((r['file_offset'], r['file_offset'] + r['end'] - r['start']) for r in spans)
    starts = [lo for lo, _ in storage]
    offsets, size = [], 0
    for lo, hi in storage:
        offsets.append(size)
        size += hi - lo
    for r in spans:
        i = bisect_right(starts, r['file_offset']) - 1
        r['archive_offset'] = offsets[i] + r['file_offset'] - starts[i]
    return dict(address_space=space, path=f'catalog/{mid}_data.bin' if size else None,
                size=size, spans=spans, gaps=gaps), storage


def frozen_static_data(mid, module, space, original):
    index, storage = static_data_index(mid, module, space)
    checksum = hashlib.sha256()
    view = memoryview(original)
    for lo, hi in storage:
        checksum.update(view[lo:hi])
    return dict(index, sha256=checksum.hexdigest())


def _static_storage(mid, module):
    record = module['static_data']
    index, storage = static_data_index(mid, module, record['address_space'])
    require(isinstance(record.get('sha256'), str) and re.fullmatch(r'[0-9a-f]{64}', record['sha256'])
            and canonical(record) == canonical(dict(index, sha256=record['sha256'])), 'static data index mismatch')
    return index['path'], storage


def write_static_data(root, mid, module):
    """Recreate the frozen sidecar from its trusted source. The raw module stays in the work tree."""
    path, storage = _static_storage(mid, module)
    if path is None:
        return
    checksum = hashlib.sha256()
    with Path(module['binary']).open('rb') as binary, (root / path).open('xb') as archive:
        for lo, hi in storage:
            binary.seek(lo)
            left = hi - lo
            while left:
                chunk = binary.read(min(1024 * 1024, left))
                require(chunk, 'truncated static data source')
                checksum.update(chunk)
                archive.write(chunk)
                left -= len(chunk)
    require(checksum.hexdigest() == module['static_data']['sha256'], 'static data differs from frozen source')


def verify_static_data(mid, module, original=None, root=None):
    """Verify all object mappings and the exact sidecar, optionally against trusted module bytes."""
    path, storage = _static_storage(mid, module)
    checksum = hashlib.sha256()
    view = memoryview(original) if original is not None else None
    if root is not None and path:
        # path was independently derived from the validated module ID.
        with (root / path).open('rb') as archive:
            for lo, hi in storage:
                while lo < hi:
                    stop = min(hi, lo + 1024 * 1024)
                    chunk = archive.read(stop - lo)
                    require(len(chunk) == stop - lo, 'truncated static data archive')
                    checksum.update(chunk)
                    if view is not None:
                        require(chunk == view[lo:stop], 'static data differs from source bytes')
                    lo = stop
            require(not archive.read(1), 'extra static data archive bytes')
    elif view is not None:
        for lo, hi in storage:
            checksum.update(view[lo:hi])
    require(checksum.hexdigest() == module['static_data']['sha256'], 'static data hash mismatch')
    return path


def add_inventory_asm(backend, export):
    """Keep the other recognized functions available for offline consultation.

    An inventory listing is a machine observation. It never counts as a read
    by the reverser and never creates a semantic claim or a decompilation.
    """
    for module, api in backend.programs.items():
        program = api.getCurrentProgram()
        listing = program.getListing()
        metadata = export['modules'][module]
        metadata['data_windows'] = data_windows(module, metadata, backend.search_calls)
        backing = [(r['start'], r['end']) for r in metadata['backed']]
        gaps = metadata['inventory_asm_gaps'] = {}
        for fn in program.getFunctionManager().getFunctions(True):
            entry = int(fn.getEntryPoint().getOffset())
            address = hex(entry)
            name = f'{module}_fn_{entry:x}.asm'
            if name in export['evidence']:
                continue
            info = metadata['functions'][address]
            path = backend.evidence / name
            temporary = path.with_suffix('.asm.tmp')
            checksum = hashlib.sha256()
            count = 0
            try:
                with temporary.open('wb') as out:
                    header = f"// module: {module}; entry: {address}; function: {info['name']}\n".encode()
                    out.write(header)
                    checksum.update(header)
                    for ins in listing.getInstructions(fn.getBody(), True):
                        pc = int(ins.getAddress().getOffset())
                        end = pc + int(ins.getLength())
                        if not _contains(backing, pc, end) or not _contains(info['ranges'], pc, end):
                            gaps[address] = 'instructions_outside_backing_or_body'
                            continue
                        raw = bytes(ins.getBytes())
                        line = f'{hex(pc)}: {raw.hex()}  {ins}\n'.encode()
                        out.write(line)
                        checksum.update(line)
                        count += 1
                if count:
                    temporary.replace(path)
                    export['evidence'][name] = dict(module=module, address=address, lines=count + 1,
                                                    sha256=checksum.hexdigest(), inspection='inventory')
                else:
                    gaps.setdefault(address, 'no_file_backed_instructions')
            finally:
                temporary.unlink(missing_ok=True)


def add_inventory_c(backend, export, limit):
    """Pair machine decompilations with archived assembly without recording human inspections."""
    from ghidra.app.decompiler import DecompInterface

    for number, (mid, api) in enumerate(backend.programs.items(), 1):
        emit(backend.progress, f'C {number}/{len(backend.programs)} · {mid}')
        program = api.getCurrentProgram()
        functions = program.getFunctionManager()
        metadata = export['modules'][mid]['functions']
        decompiler = DecompInterface()
        try:
            if not decompiler.openProgram(program):
                continue
            if limit == 'all' or limit >= len(metadata):
                entries = metadata.keys()
            else:
                # Alternate frequently called functions with functions calling many others.
                ranked = [[f['address'] for k in range(0, limit, 500)
                           for f in backend.top_functions(mid, order, k, min(limit-k, 500))['functions']]
                          for order in ('callers', 'callees')]
                entries = list(dict.fromkeys(e for pair in zip(*ranked) for e in pair))[:limit]
            for position, entry in enumerate(entries, 1):
                if position % 100 == 0:
                    emit(backend.progress, f'C · {mid} · {position}/{len(entries)}')
                stem = f'{mid}_fn_{int(entry, 0):x}'
                if stem+'.asm' not in export['evidence']:
                    continue
                fn = functions.getFunctionAt(api.toAddr(entry))
                result = decompiler.decompileFunction(fn, 45, backend.monitor)
                decompiled = result.getDecompiledFunction() if result.decompileCompleted() else None
                if decompiled is None:
                    continue
                header = f"// module: {mid}; entry: {entry}; function: {metadata[entry]['name']}\n"
                raw = (header + str(decompiled.getC())).encode()
                name = stem + '.c'
                (backend.evidence/name).write_bytes(raw)
                export['evidence'][name] = dict(module=mid, address=entry, lines=len(raw.decode().splitlines()),
                                                sha256=hashlib.sha256(raw).hexdigest(),
                                                inspection='inventory', decompiled=True)
        finally:
            decompiler.dispose()
