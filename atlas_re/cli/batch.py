"""Sequential, checksum-addressed batch runs. The shared agent state is never used."""
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from ..common import ROOT, read_json, sha
from ..dossier.handoff import asm_scope
from ..model import require
from ..scan import inspect_source, scan
from ..workflow.state import lifecycle_lock
from ..validator import validate


TRACKED = ('containers', 'observation_sha256', 'map_sha256', 'release_sha256',
           'candidate_sha256', 'extent_sha256', 'integrity_sha256')
CODE_COUNTS = ('asm_functions', 'asm_instructions', 'peer_calls')


def _code_coverage(document, directory):
    """Track coverage per bank independently of its position in a container."""
    instructions = Counter()
    if document['modules']:
        manifest = read_json(directory/'provenance.json')
        for name, file in manifest['evidence'].items():
            if name.endswith('.asm'):
                instructions[file['module']] += file['lines'] - 1
    result = {}
    for mid, module in document['modules'].items():
        counts = result.setdefault(module['sha256'], dict.fromkeys(CODE_COUNTS, 0))
        counts['asm_functions'] += module['asm_files']
        counts['asm_instructions'] += instructions[mid]
        counts['peer_calls'] += len(module.get('peer', {}).get('calls', []))
    return result


def _pin(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _coverage_pins(document, scope):
    # Artifact IDs depend on discovery order. Anchor data to the source artifact
    # digest, evidence and meaning instead. An updated reader can add a table
    # without affecting any existing one.
    observations = [_pin({k: v for k, v in obs.items() if k != 'artifact'})
                    for obs in document['observations']]
    labels = [_pin({k:v for k,v in item.items() if k not in ('manifest', 'member')})
              for item in document.get('coverage', document).get('releases', [])]
    maps = [_pin(dict(sha256=module['sha256'], scope=scope.get(mid), language=module['language'],
                      regions=sorted([r['file_offset'], r['size'], r['va']] for r in module['backed'])))
            for mid, module in document.get('modules', {}).items()]
    records = {r['id']: r for r in document.get('coverage', document).get('artifacts', [])}
    proposals = []
    extents = []
    integrity = []

    def extent(parent, item, location):
        if location['kind'] not in ('parent_file_extent', 'parent_file_segments', 'transformed_extent', 'decoded_stream'):
            return
        extents.append(_pin(dict(parent=parent['sha256'], sha256=item['sha256'], size=item['size'],
                                 location=location)))

    for mid, r in records.items():
        for row in r.get('directory', []):
            for part in row.get('parts', []):
                extent(r, part, dict(kind='parent_file_extent', parent_file_offset=part['offset']))
        for signed in r.get('signed_ranges', []):
            integrity.append(_pin(dict(parent=r['sha256'], signed_range=signed)))
        if 'address_records' in r:
            parent = records[r['parent']]
            extents.append(_pin(dict(parent=parent['sha256'], sha256=r['sha256'],
                                     address_records=r['address_records'])))
            if parent.get('container') in ('intel_hex', 'motorola_srec'):
                integrity.append(_pin(dict(parent=parent['sha256'], check='record_checksums')))
        for name, count in r.get('transport_metadata', {}).items():
            if name == 'cab_checksum_count':
                integrity.append(_pin(dict(parent=r['sha256'], check=name, count=count)))
            elif name.endswith(('_crc_count', '_sha256_count', '_sha384_count')):
                integrity.extend([_pin(dict(parent=r['sha256'], check=name))]*count)
        if r['parent']:
            extent(records[r['parent']], r, r['location'])
        for alias in r.get('member_aliases', []):
            extent(r, records[alias['artifact']], alias['location'])
        if mid in document.get('candidates', []):
            for candidate in r.get('candidates', []):
                placement = {k: candidate[k] for k in ('isa', 'language', 'endian', 'entry', 'isa_mode')
                             if k in candidate}
                placement['regions'] = sorted([s['file_offset'], s['file_size'], s['va'], s['memory_size'],
                                                s['permissions']] for s in candidate['regions'])
                proposals.append(_pin(dict(sha256=r['sha256'], scope=scope.get(mid), map=placement)))
    return dict(observation_sha256=sorted(observations), map_sha256=sorted(maps), release_sha256=sorted(labels),
                candidate_sha256=sorted(proposals), extent_sha256=sorted(extents), integrity_sha256=sorted(integrity))


def _expects_stop(row):
    risk = row.get('encryption')
    return (row.get('expected_stop') == 'possible_encryption'
            or isinstance(risk, dict) and risk.get('assessment') == 'possible_encryption' and risk.get('action') == 'stop')


def baseline_snapshot(report):
    """Portable comparison input without names, paths, error messages, or bytes."""
    fields = ('module_sha256', *TRACKED)
    def pins(row):
        data = {k: sorted(row[k]) for k in fields}
        if _expects_stop(row):
            data['expected_stop'] = 'possible_encryption'
        if 'code_coverage' in row:
            data['code_coverage'] = row['code_coverage']
        return data

    return dict(schema_version=1, mode=report['mode'], complete=True,
                atlas_sha256=report['settings']['atlas_sha256'],
                cases={key: pins(row) for key, row in report['cases'].items()})


def _fingerprint():
    digest = hashlib.sha256()
    for path in sorted(ROOT.rglob('*')):
        if path.is_file() and '__pycache__' not in path.parts:
            digest.update(path.relative_to(ROOT).as_posix().encode() + b'\0' + bytes.fromhex(sha(path)))
    return digest.hexdigest()


def _write(path, value):
    # A previous interruption or an input filename cannot choose the temporary file.
    with tempfile.NamedTemporaryFile(dir=path.parent, mode='w', encoding='utf-8', delete=False) as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    os.replace(handle.name, path)


def _inputs(folder, pattern):
    require(folder.is_dir() and not folder.is_symlink(), 'expected an input directory')
    grouped = defaultdict(list)
    for path in sorted(folder.iterdir()):
        if not path.is_symlink() and path.is_file() and fnmatchcase(path.name, pattern):
            grouped[sha(path)].append(path.name)
    require(grouped, 'no input files match the pattern')
    return grouped


def _previous(file, mode):
    data = read_json(file)
    require(data['schema_version'] == 1 and data['mode'] == mode and data['complete'] is True
            and isinstance(data['cases'], dict) and data['cases'], 'expected complete batch of the same mode')
    for key, row in data['cases'].items():
        require(re.fullmatch('[a-f0-9]{64}', key) and isinstance(row, dict)
                and 'module_sha256' in row and row.get('status') not in ('PENDING', 'ERROR'),
                'invalid or failed case in comparison batch')
        if 'expected_stop' in row:
            require(row['expected_stop'] == 'possible_encryption' and not row['module_sha256'],
                    'invalid expected stop in baseline')
        for field in ('module_sha256', *TRACKED):
            values = row.get(field, [])
            require(isinstance(values, list) and all(isinstance(v, str) and v for v in values),
                    'invalid baseline field '+field)
            if field != 'containers':
                require(all(re.fullmatch('[a-f0-9]{64}', v) for v in values), 'invalid baseline hash in '+field)
        if 'code_coverage' in row:
            counts = row['code_coverage']
            require(mode != 'inspect' and isinstance(counts, dict) and set(counts) == set(row['module_sha256'])
                    and all(isinstance(item, dict) and item.keys() == set(CODE_COUNTS)
                            and all(type(n) is int and n >= 0 for n in item.values()) for item in counts.values()),
                    'invalid code coverage in baseline')
    return data['cases']


def compare(before, after):
    changes = {}
    coverage_changes = {}
    code_changes = {}
    lost_stops = []
    regressions = set()
    for key in sorted(before.keys() & after.keys()):
        # A new reader may expose code. An unexplained failure to produce
        # either a candidate or the prior diagnosis is a regression.
        if _expects_stop(before[key]) and not (_expects_stop(after[key]) or after[key].get('module_sha256')):
            lost_stops.append(key)
            regressions.add(key)
        for field in ('module_sha256', *TRACKED):
            if field not in before[key]:
                continue
            old = Counter(before[key][field])
            new = Counter(after[key].get(field, []))
            if old == new:
                continue
            delta = dict(lost=sorted((old-new).elements()), gained=sorted((new-old).elements()))
            if field == 'module_sha256':
                changes[key] = delta
            else:
                coverage_changes.setdefault(key, {})[field] = delta
            if delta['lost']:
                regressions.add(key)
        if 'code_coverage' in before[key]:
            prior = before[key]['code_coverage']
            current = after[key].get('code_coverage', {})
            for bank in sorted(prior.keys() | current.keys()):
                for metric in CODE_COUNTS:
                    old = prior.get(bank, {}).get(metric, 0)
                    new = current.get(bank, {}).get(metric, 0)
                    if old != new:
                        code_changes.setdefault(key, {}).setdefault(bank, {})[metric] = dict(before=old, after=new)
                    if old > new:
                        regressions.add(key)
    return dict(missing_inputs=sorted(before.keys()-after.keys()), new_inputs=sorted(after.keys()-before.keys()),
                coverage_changes=coverage_changes, code_changes=code_changes, lost_stops=lost_stops,
                regressions=sorted(regressions),
                changes=changes, lost=sum(len(r['lost']) for r in changes.values()),
                gained=sum(len(r['gained']) for r in changes.values()))


def _one(source, key, out, mode, old, settings, ghidra):
    inspect = mode == 'inspect'
    directory = out/key
    name = 'inspect.json' if inspect else 'simulator.json'
    path = directory/name
    require(not directory.is_symlink() and not path.is_symlink(), 'unexpected result symlink')
    if directory.exists():
        require(old and path.is_file(), 'unexpected or incomplete previous output')
        if 'index_sha256' in old:
            require(sha(path) == old['index_sha256'], 'previous output changed')
        if not inspect:
            result = validate(directory)
    elif inspect:
        document = inspect_source(str(source), dict(expected_sha256=key))
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            _write(Path(tmp)/name, document)
            Path(tmp).rename(directory)
    else:
        result = scan(str(source), directory, dict(expected_sha256=key), ghidra=ghidra,
                      decompile=settings['decompile'])['detached']
    document = read_json(path)
    require(document['source_sha256'] == key, 'result source hash mismatch')
    coverage = document if inspect else document['coverage']
    artifacts = {a['id']: a for a in coverage['artifacts']}
    modules = document['candidates'] if inspect else coverage['mapped']
    scope = coverage.get('code_scope', {})
    row = dict(status=document['status'] if inspect else document['dossier_status'],
               index=key+'/'+name, index_sha256=sha(path),
               containers=sorted({a['container'] for a in artifacts.values() if 'container' in a}),
               module_sha256=[artifacts[mid]['sha256'] for mid in modules],
               loader_only=bool(modules) and all(scope.get(mid) == 'boot_loader' for mid in modules),
               **_coverage_pins(document, scope),
               observations=len(document['observations']), targets=len(coverage.get('targets', [])))
    if 'encryption' in coverage:
        row['encryption'] = coverage['encryption']
    if not inspect:
        require(result['ok'], 'failed detached validation')
        row['asm_instructions'] = result['asm_instructions']
        row['code_coverage'] = _code_coverage(document, directory)
        require(sum(c['asm_instructions'] for c in row['code_coverage'].values()) == row['asm_instructions'],
                'assembly coverage differs from validation')
        row.update(asm_scope(document))
    return row


def batch(directory, out, *, inspect_only=False, pattern='*', resume=False, baseline=None, decompile=12,
          ghidra=None):
    """Keep an atomic ledger and independent, movable results, including blocked cases."""
    directory, out = Path(directory), Path(out)
    require(out.resolve() != directory.resolve() and not out.is_symlink(), 'expected a separate output directory')
    mode = 'inspect' if inspect_only else 'static'
    previous = _previous(baseline, mode) if baseline else None
    grouped = _inputs(directory, pattern)
    settings = dict(pattern=pattern, atlas_sha256=_fingerprint(), decompile=None if inspect_only else decompile)
    file = out/'batch.json'
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not (out/'lifecycle.lock').is_symlink(), 'unexpected lock symlink')
    with lifecycle_lock(file):
        if resume:
            require(file.is_file() and not file.is_symlink(), '--resume requires a previous batch.json')
            report = read_json(file)
            require(report['schema_version'] == 1 and report['mode'] == mode and report['settings'] == settings,
                    'Atlas or options changed, use a new output and --baseline')
            require(report['cases'].keys() <= grouped.keys(), 'previous inputs missing or changed')
        else:
            require(not any(p.name != 'lifecycle.lock' for p in out.iterdir()), 'expected an empty output directory')
            report = dict(schema_version=1, mode=mode, settings=settings, cases={})
        cases = report['cases']
        report.update(complete=False, files=sum(map(len, grouped.values())), unique=len(grouped))
        report.pop('comparison', None)
        report.pop('totals', None)
        _write(file, report)
        _write(out/'baseline.json', dict(schema_version=1, mode=mode, complete=False, cases={}))
        for i, (key, names) in enumerate(grouped.items(), 1):
            old = cases.get(key, {})
            # A pending record allows recovery between publishing a folder and saving the ledger.
            if not old:
                cases[key] = dict(files=names, status='PENDING')
                _write(file, report)
            try:
                row = _one(directory/names[0], key, out, mode, old, settings, ghidra)
            except Exception as exc:
                # A bad package cannot prevent independent inputs from being examined.
                row = dict(status='ERROR', error=str(exc))
                if 'index_sha256' in old:
                    row['index_sha256'] = old['index_sha256']
            cases[key] = dict(files=names, **row)
            _write(file, report)
            print(f"[{i}/{len(grouped)}] {names[0]!r} {row['status']}", file=sys.stderr, flush=True)
        totals = dict(errors=sum(r['status'] == 'ERROR' for r in cases.values()),
                      stopped_for_possible_encryption=sum(r.get('encryption', {}).get('action') == 'stop'
                                                          for r in cases.values()),
                      loader_only=sum(bool(r.get('loader_only')) for r in cases.values()),
                      modules=sum(len(r.get('module_sha256', [])) for r in cases.values()))
        if inspect_only:
            totals.update(with_candidates=sum(bool(r.get('module_sha256')) for r in cases.values()))
        else:
            totals.update(with_asm=sum(bool(r.get('asm_instructions')) for r in cases.values()),
                          with_asm_outside_known_loaders=sum(bool(r.get('asm_outside_known_loaders'))
                                                             for r in cases.values()),
                          asm_instructions=sum(r.get('asm_instructions', 0) for r in cases.values()))
        if previous:
            report['comparison'] = compare(previous, cases)
        report.update(complete=True, totals=totals)
        _write(file, report)
        if not totals['errors']:
            _write(out/'baseline.json', baseline_snapshot(report))
        return dict(index=str(file), **{k: v for k, v in report.items() if k != 'cases'})
