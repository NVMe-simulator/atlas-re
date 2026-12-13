"""Rebind scenario inputs to verified, byte-identical instruction and table ranges at the same VAs."""
from collections import defaultdict
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path

from ..common import canonical, digest, read_json, sha
from .experiments import _helpers, _module, _plan, _table_requests, _table_sources, read_specs
from ..dossier.lookup import Archive
from ..model import require


@dataclass(frozen=True)
class Span:
    address: int
    data: bytes
    kind: str


@dataclass(frozen=True)
class Transfer:
    specs: list
    report: dict
    tables: dict


def _spans(archive, specs):
    """Match all uses of each bank together, including data-only dependencies."""
    needed = defaultdict(set)
    for spec in specs:
        _, code, tables, *_ = _plan(archive, spec)
        needed[code.module].add(Span(code.entry, code.raw, 'code'))
        for start, raw in code.helpers.items():
            needed[code.sources[start]].add(Span(start, raw, 'code'))
        owners = [*_helpers(spec, code.module, archive.manifest),
                  *_table_sources(spec, code.module, archive.manifest)]
        for owner, at, size in _table_requests(code.module, spec, owners):
            require(len(tables[at]) == size, 'incomplete reference table')
            needed[owner].add(Span(at, tables[at], 'table'))
    return needed


def _match(mid, original, spans, banks, read):
    candidates = [m for m, bank in banks.items() if bank['language'] == original['language']]
    require(candidates, f'no program with matching language for {mid}')
    for span in sorted(spans, key=lambda s: (s.kind, s.address, len(s.data))):
        candidates = [m for m in candidates if read(m, span.address, len(span.data)) == span.data]
        require(candidates, f'no unchanged {span.kind} at {mid}:{span.address:#x} ({len(span.data)} bytes)'
                ' in a matching bank. Check address changes or missing archived data')
    require(len(candidates) == 1, f'ambiguous bank for {mid}: '+', '.join(candidates[:16]))
    return candidates[0]


def _repin(original, previous, source_sha, banks, mapping):
    spec = deepcopy(original)
    for row in [spec, *spec.get('helpers', []), *spec.get('table_sources', [])]:
        if 'module_sha256' not in row:
            continue  # Local helper.
        old = _module(dict(row, source_sha256=previous['source_sha256']), previous)
        target = mapping[old]
        row.pop('module', None)
        checksum = banks[target]['sha256']
        row['module_sha256'] = checksum
        if sum(b['sha256'] == checksum for b in banks.values()) > 1:
            row['module'] = target
    spec['source_sha256'] = source_sha
    return spec


def transfer(reference, source_sha, banks, read):
    """A transfer only prepares new inputs. The target still needs its own replay."""
    archive = Archive(reference)
    origin = archive.manifest
    path = archive.root/'experiments.json'
    require(path.is_file(), 'reference dossier has no archived instruction experiments')
    specs = read_specs(path)
    mapping, tables, bindings = {}, {}, []
    for mid, spans in sorted(_spans(archive, specs).items()):
        original = origin['modules'][mid]
        target = _match(mid, original, spans, banks, read)
        require(target not in mapping.values(), 'different reference banks resolve to the same module')
        mapping[mid] = target
        ranges = []
        for span in sorted(spans, key=lambda s: (s.address, s.kind, len(s.data))):
            if span.kind == 'table':
                tables[target, span.address, len(span.data)] = span.data
            ranges.append(dict(kind=span.kind, address=hex(span.address), size=len(span.data),
                               sha256=digest(span.data)))
        bindings.append(dict(reference=mid, reference_sha256=original['sha256'], module=target,
                             module_sha256=banks[target]['sha256'], ranges=ranges))
    copied = [_repin(s, origin, source_sha, banks, mapping) for s in specs]
    report = dict(scope='same_language_addresses_and_bytes', reference_source_sha256=origin['source_sha256'],
                  source_sha256=source_sha, bindings=bindings, experiments=[
                      dict(reference_sha256=digest(canonical(a)), experiment_sha256=digest(canonical(b)))
                      for a, b in zip(specs, copied, strict=True)])
    return Transfer(copied, report, tables)


def from_archive(reference, target):
    def read(mid, address, size):
        out = bytearray()
        for i in range(0, size, 256):
            data = target.lookup(mid, address+i, min(256, size-i))['bytes']
            if not data:
                return None
            out.extend(bytes.fromhex(data))
        return bytes(out)

    manifest = target.manifest
    return transfer(reference, manifest['source_sha256'], manifest.get('modules', {}), read)


def from_programs(reference, work, meta, triage):
    """Before freeze, find candidates via verified file-backed regions.

    Ghidra is asked separately for each matched table. Publication checks
    the target's ASM independently against the requested code hashes.
    """
    path = work/'load-map.json'
    require(sha(path) == meta['load_map_sha256'], 'load map changed before transferring tests')
    maps = read_json(path)
    records = {a['id']: a for a in triage['artifacts']}
    banks = {mid: dict(language=bank['language'], sha256=records[mid]['sha256']) for mid, bank in maps.items()}

    def read(mid, address, size):
        out = bytearray()
        regions = maps[mid]['regions']
        with Path(records[mid]['path']).open('rb') as binary:
            while len(out) < size:
                here = address+len(out)
                matches = [r for r in regions if r['va'] <= here < r['va']+r['file_size']]
                if len(matches) != 1:
                    return None
                region = matches[0]
                offset = here-region['va']
                binary.seek(region['file_offset']+offset)
                count = min(size-len(out), region['file_size']-offset)
                block = binary.read(count)
                require(len(block) == count, 'short read while comparing mapped inputs')
                out.extend(block)
        return bytes(out)

    return transfer(reference, meta['source_sha256'], banks, read)
