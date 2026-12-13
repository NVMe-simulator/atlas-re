"""Private, one-shot file inspection and Ghidra export. Never touches the shared MCP pointer."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import sys
import tempfile

from .dossier.artifacts import artifact_coverage, artifact_records
from .workflow.backend import rpc
from .containers.bank_directory import separate_output
from .common import read_json, sha
from .flow import abort, finalize, prepare, preserve_test_inputs, publish, save_source
from .dossier.handoff import asm_scope
from .mapping.load_map import normalize
from .model import require
from .observations import observations
from .cli.progress import emit
from .representation import origins, targets
from .workflow.state import current
from .triage import Extractor, select_member
from .validator import validate


@contextmanager
def _inspect(source, options):
    with tempfile.TemporaryDirectory(prefix='atlas-inspect-') as name:
        work = Path(name)
        path = save_source(source, work/'input')
        checksum = sha(path)
        require(not options.get('expected_sha256') or options['expected_sha256'] == checksum, 'input SHA-256 mismatch')
        triage = Extractor(work/'unpacked', options).run(path)
        yield checksum, triage


def extract_targets(source, out, *, expected_sha256=None):
    from .containers.target_workspace import export_targets
    separate_output(source, out)
    with _inspect(source, {'expected_sha256': expected_sha256}) as (_, triage):
        return export_targets(triage, out)


def extract_member(source, member, out, *, expected_sha256=None, offset=0, size=None):
    """Export a byte range of one logical artifact, in that artifact's coordinates."""
    separate_output(source, out)
    target = Path(out).absolute()
    require(not target.exists() and not target.is_symlink(), 'output already exists')
    with _inspect(source, {'expected_sha256': expected_sha256}) as (checksum, triage):
        item = select_member(triage['artifacts'], member)
        require(type(offset) is int and 0 <= offset < item['size'], 'offset outside selected artifact')
        available = item['size']-offset
        if size is None:
            size = available
        require(type(size) is int and 0 < size <= available, 'size outside selected artifact')
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target.parent, prefix='.atlas-member-') as tmp:
            path = Path(tmp)/'artifact'
            hashed = hashlib.sha256()
            remaining = size
            with Path(item['path']).open('rb') as src, path.open('xb') as dest:
                src.seek(offset)
                while remaining:
                    chunk = src.read(min(remaining, 1 << 20))
                    require(chunk, 'truncated artifact')
                    dest.write(chunk)
                    hashed.update(chunk)
                    remaining -= len(chunk)
            path.chmod(0o600)
            require(sha(path) == hashed.hexdigest() and sha(item['path']) == item['sha256'], 'artifact hash mismatch')
            os.link(path, target)
        return dict(status='EXTRACTED', out=str(target), source_sha256=checksum,
                    id=item['id'], parent=item['parent'], method=item['method'],
                    artifact_sha256=item['sha256'], artifact_size=item['size'],
                    offset=offset, size=size, sha256=hashed.hexdigest())


def inspect_source(source, options):
    with _inspect(source, options) as (checksum, triage):
        coverage = artifact_coverage(triage, ())
        records = artifact_records(triage, coverage, ())
        for row, original in zip(records, triage['artifacts'], strict=True):
            if original.get('payload_boundary'):
                row['boundary'] = original['payload_boundary']
            analysis = original.get('analysis') or {}
            if analysis.get('format') == 'elf':
                regions = [dict(file_offset=s['file_offset'], file_size=s['file_size'], va=s['start'],
                                memory_size=s['size'], permissions=''.join(
                                    ch for ch, flag in zip('rwx', (4, 2, 1)) if s['flags'] & flag))
                           for s in analysis['regions']]
                row['candidates'] = [dict(format='elf', isa=analysis['isa'], endian=analysis['endian'],
                                          base=analysis['base'], entry=analysis['entry'], regions=regions)]
            elif analysis:
                row['candidates'] = []
                for candidate in analysis.get('candidates', []):
                    try:
                        c = normalize(candidate, original['size'])
                    except (ValueError, KeyError, TypeError) as exc:
                        triage['warnings'].append(f"{row['id']}: invalid map hypothesis: {exc}")
                        continue
                    fields = ('language', 'base', 'entry', 'isa_mode', 'regions', 'reason', 'base_ambiguous')
                    row['candidates'].append({k: c[k] for k in fields if k in c})
        valid = {row['id'] for row in records if row.get('candidates')}
        candidates = [item['id'] for item in triage['modules'] if item['id'] in valid]
        return dict(status='INSPECTED', source_sha256=checksum, ghidra='not_run',
                    **origins(records, candidates), candidates=candidates, artifacts=records, targets=targets(records),
                    observations=[obs for record in records for obs in observations(record)],
                    warnings=triage['warnings'])


def scan(source, out, options, *, model=None, controller=None, ghidra=None, decompile=12,
         include_tests=None, reuse_tests=None, progress=False):
    """Produce a detached inventory with byte checks. This path cannot publish review claims."""
    require(decompile == 'all' or type(decompile) is int and decompile >= 0, 'invalid decompilation count')
    from .simulation.experiments import read_specs
    require(not (include_tests and reuse_tests), 'select only one experiment source')
    transfer = specs = None
    if include_tests:
        specs = read_specs(include_tests)
    with tempfile.TemporaryDirectory(prefix='atlas-scan-') as name:
        state = Path(name)/'current'
        stream = sys.stderr if progress else None
        emit(stream, 'Проверяю пакет и ищу карты памяти')
        try:
            run = prepare(source, out, state, options, model, controller,
                          dict(ghidra or {}, static_decompile=decompile, progress=progress))
            path = Path(run['out'])
            if reuse_tests:
                require(not path.resolve().is_relative_to(Path(reuse_tests).resolve()), 'output inside reference dossier')
            if run['status'] == 'READY':
                work, meta = current(state)
                triage = read_json(work/'triage.json')
                if reuse_tests:
                    from .simulation.reuse_tests import from_programs
                    transfer = from_programs(reuse_tests, work, meta, triage)
                    specs = transfer.specs
                preserve_test_inputs(work, meta, triage, specs,
                                     expected_tables=transfer.tables if transfer else None)
                export = rpc(work/'session.json', 'freeze')
                require(export['source_sha256'] == meta['source_sha256'] and
                        export['load_map_sha256'] == meta['load_map_sha256'], 'source or map changed')
                export['static_inventory'] = True
                meta['coverage'] = artifact_coverage(triage, export['modules'], export=export)
                emit(stream, 'Сохраняю листинги и проверяю материалы')
                result = publish(work, meta, triage, 'STATIC_ONLY',
                                 'Листинги Ghidra находятся в [catalog](catalog/). '
                                 'Анализ подсистем и независимое ревью ещё не выполнены.', export, None,
                                 experiments=specs)
            else:
                require(not (specs or reuse_tests), 'cannot attach instruction tests without mapped code')
                emit(stream, 'Сохраняю диагностику')
                result = finalize(state, path, blocked=True)
        finally:
            if state.exists() and current(state)[1]['phase'] != 'DONE':
                abort(state)
    # Check the result a second time without a cached input, worker or export.
    emit(stream, 'Проверяю папку без исходной прошивки')
    detached = validate(path)
    index = read_json(path/'simulator.json')
    return dict(status=result['status'], mode=index['mode'], out=str(path), source_sha256=index['source_sha256'],
                index=str(path/'simulator.json'), modules=index['coverage']['mapped'],
                code_scope=index['coverage'].get('code_scope', {}),
                observations=len(index['observations']), local_replay='local_replay' in index,
                experiment_cases=index.get('experiments', {}).get('cases', 0),
                validation=result['validation'], detached=detached, **asm_scope(index),
                **({'encryption': index['coverage']['encryption']} if 'encryption' in index['coverage'] else {}),
                **({'transfer': transfer.report} if transfer else {}))
