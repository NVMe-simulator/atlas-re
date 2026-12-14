import json
import shutil
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from .dossier.artifacts import artifact_coverage, artifact_records, has_artifact_gaps, verify_artifact_bytes
from . import __version__
from .workflow.audit import evaluate_search_depth, function_limit, limited_summary, opened_in_pass, remaining_openings
from .workflow.candidates import PILOTS, SECTIONS, coverage, ranked_leads
from .workflow.survey import function_entries, observations, page as survey_page
from .workflow.backend import GhidraSession, rpc
from .common import MAX_FILE_BYTES, SUBSYSTEMS, canonical, digest, read_json, sha, write_json
from .dossier.evidence import live_citation_issues, address_issues, format_unmapped_operands, normalize_after_freeze
from .mapping.load_map import normalize
from .model import (claims, hypotheses, mechanism_errors, mechanisms_complete, recompute_other_status,
                    report, require, validate_verdict)
from .workflow.navigation import clear_section_checks, finish_clock, navigation, start_clock
from .analysis.objectives import pass_objectives
from .workflow.pass_result import handoff, other_candidates, revision_handoff
from .dossier.portable import frozen_file, stage_provenance
from .dossier.pseudocode import section_issues
from .workflow.recheck import actionable_remarks as _actionable_remarks, complete_review, review_scope
from .workflow.recovery import apply_reviews, quarantine, sanitize_other_draft, validate_reports
from .dossier.render import render
from .cli.inspection_summary import LOCKED, encryption_lines
from .representation import locked_archives, origins, targets
from .workflow.state import current
from .triage import Extractor, is_system_member
from .validator import validate
from .containers import bank_directory


def save_source(origin, folder):
    origin = str(origin)
    url = urllib.parse.urlsplit(origin)
    remote = url.scheme in ('http', 'https')
    name = Path(urllib.parse.unquote(url.path) if remote else origin).name
    if name in ('', '.', '..'):
        name = 'firmware.bin'
    folder.mkdir()
    if banks := bank_directory.local_banks(origin):
        return bank_directory.snapshot(banks, folder, MAX_FILE_BYTES)
    dest = folder / name
    limit = MAX_FILE_BYTES
    if remote:
        request = urllib.request.Request(origin, headers={'User-Agent': 'atlas-re/' + __version__})
        stream = urllib.request.urlopen(request, timeout=60)
    else:
        stream = Path(origin).open('rb')
    with stream as src:
        with dest.open('xb') as out:
            while chunk := src.read(1024 * 1024):
                if out.tell() + len(chunk) > limit:
                    raise ValueError('input exceeds extraction budget')
                out.write(chunk)
    return dest


def diagnostics(triage, work):
    probes = work / 'probes.json'
    return {'artifacts': [{k: r[k] for k in ('id', 'name', 'size', 'entropy', 'header_hex', 'profile') if k in r} |
                          {'candidates': (r['analysis'] or {}).get('candidates', [])}
                          for r in triage['artifacts']], 'warnings': triage['warnings'],
            'probes': read_json(probes) if probes.exists() else []}


def prepare(source, out, pointer, options, model=None, controller=None, ghidra=None, *,
            allow_remap=False, publish_pointer=True):
    source = str(source)
    options = dict(options)
    for key in ('function_budget', 'time_budget_minutes'):
        if options.get(key) is None:
            options.pop(key, None)
        else:
            require(type(options[key]) is int and options[key] > 0, '--' + key.replace('_', '-') + ' must be positive')
    pointer = Path(pointer).absolute()
    remote = urllib.parse.urlsplit(source).scheme in ('http', 'https')
    banks = bank_directory.local_banks(source)
    origin = source if remote else str(Path(source).resolve())
    if out is None:
        name = banks.name if banks else Path(urllib.parse.unquote(urllib.parse.urlsplit(source).path)).stem
        out = Path('devices') / name if name not in ('', '.', '..') else None
    if out is not None:
        out = Path(out).absolute()
        bank_directory.separate_output(source, out)
        require(not out.exists() and not out.is_symlink(), 'output already exists')
    runs = pointer.parent / 'runs'
    runs.mkdir(mode=0o700, exist_ok=True, parents=True)
    decoders = {'decoder', 'decoded', 'decoded_dir'}
    repeat_decoder = bool(decoders & options.keys())
    reuse_extraction = False
    previous = None
    if pointer.exists():
        previous, meta = current(pointer)
        if out is None and origin == meta['origin']:
            out = Path(meta['out'])
        same = (origin, str(out)) == (meta['origin'], meta['out'])
        if same and options.get('expected_sha256') and meta['phase'] in ('READY','BLOCKED','FROZEN','REVISING'):
            require(options['expected_sha256'] == meta['source_sha256'], 'input SHA-256 mismatch')
        if meta['phase'] in ('READY', 'FROZEN', 'PUBLISHING', 'REVISING'):
            configured = dict(meta['options'])
            configured['expected_sha256'] = meta['source_sha256']
            if 'function_budget' in meta:
                configured['function_budget'] = meta['function_budget']
            if meta.get('session_clock'):
                configured['time_budget_minutes'] = meta['session_clock']['budget_minutes']
            matching = all(k in configured and configured[k] == v for k, v in options.items())
            if same and matching and meta['phase'] == 'FROZEN':
                return freeze(pointer)
            if same and matching and meta['phase'] == 'READY':
                if (previous/'ghidra-config.json').exists():
                    from .workflow.checkpoint import restore_worker
                    restore_worker(pointer)
                return response(previous, meta)
            if not (allow_remap and meta['phase'] == 'READY' and same):
                raise ValueError('finalize the active run before starting another')
        if not same or meta['phase'] not in ('BLOCKED', 'READY'):
            previous = None
    if previous:
        clock = meta.get('session_clock')
        if 'time_budget_minutes' in options:
            if clock is None:
                clock = start_clock(options['time_budget_minutes'])
            else:
                require(options['time_budget_minutes'] == clock['budget_minutes'], 'session time budget already set')
        run = previous.parent
        cached = Path(meta['source'])
        require(sha(cached) == meta['source_sha256'], 'cached input changed')
        if (meta['phase'] == 'BLOCKED' and not repeat_decoder
                and meta.get('coverage', {}).get('encryption', {}).get('action') == 'stop'):
            return response(previous, meta)
        model = model or meta['model']
        controller = controller or meta['controller']
        prior = dict(meta['options'])
        # A plain retry of BLOCKED must pick up newly added package readers.
        # Preserve member ids for remaps and avoid silently running a prior
        # external program again. The outer download always comes from cache.
        tied = decoders | {'override', 'module_overrides', 'hypothesis', 'hypotheses', 'expand_module', 'hint'}
        reuse_extraction = not repeat_decoder and (meta['phase'] == 'READY' or bool(tied & (options.keys() | prior.keys())))
        if repeat_decoder:
            for key in decoders | {'decode_member'}:
                prior.pop(key, None)
            # Ignored guesses about an opaque input must not be inherited by
            # a newly supplied program with its own addresses.
            if (meta.get('coverage', {}).get('encryption', {}).get('action') == 'stop'
                    or meta.get('reason') == 'key_required'):
                for key in tied:
                    prior.pop(key, None)
        if meta.get('function_budget') is not None:
            # Older READY runs recorded the effective limit only in meta.
            prior['function_budget'] = meta['function_budget']
        prior.pop('expand_module', None)
        if 'hypothesis' in options:
            prior.pop('hypothesis', None)
            hm, hc = options.pop('hypothesis')
            merged_h = dict(prior.get('hypotheses', {}))
            merged_h[hm] = hc
            options['hypotheses'] = merged_h
            # Keep overrides/hints for all other modules intact when remapping one module.
            if 'module_overrides' in prior:
                kept = {k: v for k, v in prior['module_overrides'].items() if k != hm}
                if kept:
                    prior['module_overrides'] = kept
                else:
                    prior.pop('module_overrides', None)
        elif 'hypotheses' in options:
            merged_h = dict(prior.get('hypotheses', {}), **options['hypotheses'])
            options['hypotheses'] = merged_h
        if 'override' in options:
            prior.pop('module_overrides', None)
        if 'module_overrides' in options:
            prior.pop('override', None)
            options['module_overrides'] = dict(prior.get('module_overrides', {}), **options['module_overrides'])
        options = dict(prior, **options)
        if 'module_overrides' in options and 'override' in options:
            raise ValueError('use global or per-module overrides')
    else:
        clock = start_clock(options.get('time_budget_minutes', 60))
        run = Path(tempfile.mkdtemp(dir=runs, prefix='run-'))
        cached = save_source(origin, run / 'input')
    if options.get('expected_sha256'):
        require(sha(cached) == options['expected_sha256'], 'input SHA-256 mismatch')
    if out is None:
        out = (Path('devices') / sha(cached)).absolute()
        require(not out.exists() and not out.is_symlink(), 'output already exists')
    work = Path(tempfile.mkdtemp(dir=run, prefix='attempt-'))
    meta = dict(origin=origin, url=origin if remote else None, out=str(out), source=str(cached),
                source_sha256=sha(cached), model=model, controller=controller, options=options, session_clock=clock)
    extractor = Extractor(work / 'unpacked', dict(options, controller=controller))
    if reuse_extraction:
        extractor.records = read_json(previous / 'extracted.json')
        previous_triage = read_json(previous / 'triage.json')
        extractor.warnings = list(previous_triage.get('warnings', []))
        extractor.skipped_system = previous_triage.get('skipped_system_files', 0)
        require(all(sha(r['path']) == r['sha256'] for r in extractor.records), 'cached artifact changed')
        if 'expand_module' in options:
            target = next(r for r in extractor.records if r['id']==options['expand_module'])
            require(target['depth'] < extractor.max_depth, 'extraction depth budget exhausted')
            extractor.seen = {r['sha256']: r['id'] for r in extractor.records}
            extractor.total = sum(r['size'] for r in extractor.records)
            extractor.system_count = sum(
                1 for r in extractor.records if r.get('system_budget', is_system_member(r['name'], r.get('depth', 0)))
            )
            extractor.non_system_count = len(extractor.records) - extractor.system_count
            try:
                extractor.sevenzip(target)
            except (RuntimeError, ValueError, OSError) as exc:
                extractor.warnings.append(str(exc))
            for child in extractor.queue:
                extractor.expand(child)
        for r in extractor.leaves():
            extractor.profile_leaf(r)
    else:
        extractor.extract(cached)
    write_json(work / 'extracted.json', extractor.records)
    triage = extractor.classify()
    write_json(work / 'triage.json', triage)
    reason = triage['status']
    session = None
    try:
        if reason == 'ready':
            session = GhidraSession(work, ghidra or {})
            try:
                session.start()
            except RuntimeError:
                if not (work / 'blocked.json').exists():
                    raise
                reason = read_json(work / 'blocked.json')['reason']
        if reason == 'ready':
            meta.update(phase='READY', status='READY', modules=session.session['modules'])
            if (work/'live/programs.json').exists():
                meta['live_checkpoint'] = True
            if options.get('full_survey'):
                meta['full_survey'] = True
            if session.session.get('bounded_passes'):
                meta['bounded_passes'] = True
                meta['require_behavior'] = True
                meta['function_budget'] = options.get('function_budget')
            if session.session.get('candidate_passes'):
                meta['candidate_passes'] = True
            if (work / 'load-map.json').exists():
                meta['load_map_sha256'] = sha(work / 'load-map.json')
            if (work / 'map-summary.json').exists():
                meta['map_summary'] = read_json(work / 'map-summary.json')
        else:
            if reason == 'unrecognized_payload':
                reason = 'load_map_unresolved'
            meta.update(phase='BLOCKED', status='BLOCKED_' + reason.upper(), reason=reason,
                        details=diagnostics(triage, work))
        load_map = read_json(work / 'load-map.json') if meta.get('load_map_sha256') else {}
        meta['coverage'] = artifact_coverage(triage, meta.get('modules', ()), load_map=load_map)
        records = artifact_records(triage, meta['coverage'], meta.get('modules', ()))
        meta['coverage'] = origins(records, meta.get('modules', ())) | meta['coverage']
        explanation = encryption_lines(meta['coverage'].get('encryption'), records)
        if locked_archives(records):
            explanation.append(LOCKED)
        if explanation:
            meta['explanation'] = ' '.join(explanation)
        if meta['phase'] == 'BLOCKED':
            meta['coverage']['targets'] = targets(records)
            log = work.parent / 'loader-attempts.json'
            remaining = max(0, 4 - (len(read_json(log)) if log.exists() else 0))
            action = meta['coverage'].get('encryption', {}).get('action')
            retryable = reason in ('package_format_unresolved', 'load_map_unresolved', 'isa_unresolved',
                                   'compressed_payload_unresolved')
            if reason == 'representation_unresolved' and action == 'skip_affected':
                retryable = any(t['needs'] == 'format_or_map' for t in meta['coverage']['targets'])
            if action == 'stop' or not retryable:
                remaining = 0
            meta.update(next_action='inspect' if remaining else 'report_blocker',
                        diagnosis=reason.upper(), remaining_attempts=remaining)
        write_json(work / 'meta.json', meta)
        if publish_pointer:
            write_json(pointer, {'work': str(work.relative_to(pointer.parent))})
    except BaseException:
        if session:
            session.__exit__(None, None, None)
        raise
    return response(work, meta)


def begin_pass(pointer, name, *, with_leads=False):
    work, meta = current(pointer)
    require(meta['phase'] == 'READY', 'pass requires READY')
    require(name in SUBSYSTEMS or name in ('inventory', 'other'), 'unknown pass: ' + name)
    try:
        result = rpc(work / 'session.json', 'begin_pass', name=name) or {}
    except (FileNotFoundError, ConnectionRefusedError, ConnectionResetError):
        from .workflow.checkpoint import restore_worker
        restore_worker(pointer)
        result = rpc(work / 'session.json', 'begin_pass', name=name) or {}
    result.update(active_pass=name, objectives=pass_objectives(name), work=str(work),
                  modules=meta.get('modules', []), **navigation(work, meta))
    if name != 'inventory' and not result['progress'].get('draft_error'):
        notes = handoff(work, name)
        if notes:
            result['handoff'] = notes
        if meta.get('revision_count'):
            result.update(revision_handoff(work, name))
    if meta.get('bounded_passes') and name != 'inventory':
        budget = function_limit(meta, name)
        audit = work / 'search-audit.json'
        events = read_json(audit)['calls'] if audit.exists() else []
        opened = opened_in_pass(events, name)
        remaining = remaining_openings(budget, opened)
        result.update(function_budget=budget, opened_functions=len(opened), remaining_new_functions=remaining)
        if with_leads:
            result['leads'] = ranked_leads(work, meta['modules'], name, remaining, opened)
    return result


def _check_search(work, meta, reports, *, allow_limited=False, full_draft=False):
    path = work / 'search-audit.json'
    audit = read_json(path) if path.is_file() else {'calls': []}
    inventory = work / 'inventory.json'
    inv = read_json(inventory) if inventory.is_file() else {}
    if meta.get('bounded_passes'):
        inv['other_candidates'] = inv.get('other_candidates', []) + other_candidates(work)
    flagged = evaluate_search_depth(reports, audit, inv, include_other=bool(meta.get('bounded_passes')))
    pending, limited = {}, {}
    sections = SECTIONS if meta.get('full_survey') or meta.get('bounded_passes') else PILOTS
    for name in set(sections).intersection(reports):
        checked = coverage(work, meta, name, reports[name], allow_limited=allow_limited)
        if checked is None:
            continue
        if not meta.get('bounded_passes'):
            flagged.pop(name, None)
        complete, detail = checked
        if not complete:
            pending[name] = dict(candidate_pass=detail)
        elif detail:
            limited[name] = detail
    min_sample = min(2, meta.get('function_budget') or 2)
    for name, details in flagged.items():
        sampled = (meta.get('bounded_passes') and details['functions_opened'] and reports[name]['unknowns']
                   and (details['xrefs_in_pass'] or details['functions_opened'] >= min_sample))
        if allow_limited or sampled:
            limited[name] = ' '.join(filter(None, (limited.get(name), limited_summary(details))))
        else:
            pending[name] = details
    if full_draft and meta.get('full_survey'):
        survey = survey_page(function_entries(work, meta['modules']), observations(work))
        meta['survey_coverage'] = {k: survey[k] for k in ('total', 'inspected')}
        if survey['remaining']:
            if allow_limited:
                limited['other'] = (limited.get('other', '') + f" Обзор функций: осталось {survey['remaining']} "
                                    f"из {survey['total']}.").strip()
            else:
                pending['inventory'] = survey
    if meta.get('revision_count'):
        # The frozen input and independent verdict identify which observations
        # can legitimately be withdrawn on revision.
        previous = read_json(work / 'draft-frozen.json')
        remarks = read_json(work / 'revision-notes.json')['remarks']
        rejected = {r['id'] for r in remarks if r['status'] == 'reject'}
        current_claims = claims(reports)
        prior = previous if full_draft else {k: v for k, v in previous.items() if k in reports}
        for key, unit in claims(prior).items():
            primary = unit.get('primary_mechanism')
            if ('logic' not in unit or not unit['proofs'] or key in rejected
                    or (primary and key + '.mechanism.' + primary in rejected)):
                continue
            current_unit = current_claims.get(key)
            if not current_unit or not current_unit['proofs']:
                pending.setdefault(key.split('.')[0], {}).setdefault('restore', []).append(key)
    for name, entry in reports.items():
        citations = live_citation_issues(entry, work / 'evidence')
        if citations:
            pending.setdefault(name, {})['citations'] = citations
        issues = section_issues(name, entry, work / 'evidence')
        if issues:
            pending.setdefault(name, {})['logic'] = issues
    for key, values in address_issues(work, reports).items():
        pending.setdefault(key.split('.')[0], {}).setdefault('addresses', {})[key] = values
    return pending, limited


def _format_repairs(name, entry):
    # Route fixable authoring mistakes back to the author before the general
    # schema quarantine can replace a finding and its evidence.
    repairs = {}
    if 'mechanisms' in entry or 'primary_mechanism' in entry:
        errors = mechanism_errors(name, entry)
        if errors:
            repairs['mechanisms'] = errors
    units = entry.get('findings', []) if name == 'other' else [entry]
    if not isinstance(units, list):
        return repairs
    for i, unit in enumerate(units):
        if not isinstance(unit, dict):
            continue
        key = str(unit.get('id', i)) if name == 'other' else name
        code = unit.get('logic')
        if not isinstance(code, str) or '```' in code:
            repairs.setdefault('logic', {})[key] = {'errors': ['Поле logic содержит исходный C без Markdown-ограждения.']}
        if unit.get('status') == 'hypothesis' and unit.get('proofs') and not unit.get('hypotheses'):
            repairs.setdefault('hypotheses', {})[key] = (
                'Укажи предполагаемое назначение, строки ASM и проверку в hypotheses. '
                'Если установлен только локальный факт, сузь вывод и выбери статус для этой области.')
        elif 'hypotheses' in unit:
            try:
                hypotheses(unit)
            except (KeyError, TypeError, ValueError) as exc:
                repairs.setdefault('hypotheses', {})[key] = str(exc)
    return repairs


def check_pass(pointer, subsystem):
    work, meta = current(pointer)
    require(meta['phase'] == 'READY', 'check-pass requires READY')
    require(subsystem in (*SUBSYSTEMS, 'other'), 'unknown subsystem: ' + subsystem)
    if clear_section_checks(meta, {subsystem}):
        # A recheck can fail on changed evidence even with an identical draft.
        write_json(work / 'meta.json', meta)
    draft = read_json(work / 'draft.json')
    require(subsystem in draft, f'{subsystem} missing from draft.json')
    signature = digest(canonical(draft[subsystem]))
    entry = dict(draft[subsystem])
    entry.pop('other_findings', None)
    repairs = _format_repairs(subsystem, entry)
    try:
        valid = report(subsystem, entry)
    except (ValueError, KeyError, TypeError):
        if not repairs:
            raise
        pending, limited = {}, {}
    else:
        pending, limited = _check_search(work, meta, {subsystem: valid})
    if repairs:
        pending.setdefault(subsystem, {}).update(repairs)
    if subsystem in pending:
        path = work / f'search-refinement-{subsystem}.json'
        write_json(path, {'subsystem': subsystem, 'details': pending[subsystem]})
        return dict(status='REFINEMENT_REQUIRED', subsystem=subsystem, **navigation(work, meta),
                    details=pending[subsystem], refinement_file=str(path))
    status = 'PASS_LIMITED' if subsystem in limited else 'OK'
    meta.setdefault('section_checks', {})[subsystem] = dict(draft_sha256=signature, status=status)
    write_json(work / 'meta.json', meta)
    result = dict(status=status, subsystem=subsystem, **navigation(work, meta))
    if subsystem in limited:
        result['summary'] = limited[subsystem]
    return result


def remap(pointer, module, hypothesis_text, ghidra=None):
    pointer = Path(pointer).absolute()
    old_work, old_meta = current(pointer)
    require(old_meta['phase'] == 'READY', 'remap requires READY')
    records = read_json(old_work / 'extracted.json')
    record = next((r for r in records if r['id'] == module), None)
    require(record is not None and (record.get('analysis') or {}).get('format') != 'elf',
            'remap requires an existing raw module')
    h = json.loads(hypothesis_text)
    if isinstance(h, dict) and module in h:
        h = h[module]
    require(isinstance(h, dict) and not (set(h) - {'language', 'regions', 'entry_points', 'isa_mode', 'entry_modes'}),
            'invalid hypothesis fields')
    language = h['language']
    require(isinstance(language, str) and len(language.split(':')) == 4, 'full Language ID required')
    candidate = normalize(
        dict(h, isa=language.split(':')[0], anchors=0, endian='big' if ':BE:' in language else 'little'),
        record['size'],
    )
    expected_modules = set(old_meta.get('modules', [])) | {module}
    try:
        res = prepare(old_meta['origin'], old_meta['out'], pointer, {'hypothesis': [module, candidate]},
                      old_meta['model'], old_meta['controller'], ghidra,
                      allow_remap=True, publish_pointer=False)
    except Exception as exc:
        return {'status': 'REMAP_REJECTED', 'kept_work': str(old_work), 'reason': str(exc)}

    new_work = Path(res['work'])
    loaded = set(res.get('modules', []))
    if res['status'] != 'READY' or not (expected_modules <= loaded):
        if res['status'] == 'READY':
            try:
                rpc(new_work / 'session.json', 'shutdown')
            except (ConnectionRefusedError, FileNotFoundError, OSError):
                pass
            missing = sorted(expected_modules - loaded)
            return {
                'status': 'REMAP_REJECTED',
                'kept_work': str(old_work),
                'reason': 'incomplete_modules: missing ' + ', '.join(missing),
                'details': res.get('details'),
            }
        return {
            'status': 'REMAP_REJECTED',
            'kept_work': str(old_work),
            'reason': res.get('diagnosis'),
            'details': res.get('details'),
        }

    # New session verified all required modules; switch pointer atomically, then retire old worker.
    try:
        write_json(pointer, {'work': str(new_work.relative_to(pointer.parent))})
    except BaseException:
        try:
            rpc(new_work / 'session.json', 'shutdown')
        except (ConnectionRefusedError, FileNotFoundError, OSError):
            pass
        raise
    try:
        rpc(old_work / 'session.json', 'shutdown')
    except (ConnectionRefusedError, FileNotFoundError, OSError):
        pass
    out = dict(res)
    out['reinventorize'] = True
    return out


def _revision_complete(folder, bundle, snapshot_hashes, evidence):
    try:
        if read_json(folder / 'skeptic_bundle.json') != bundle:
            return False
        for name, checksum in snapshot_hashes.items():
            if digest(canonical(read_json(folder / name))) != checksum:
                return False
        return (folder / 'evidence').is_dir() and all(
            sha(frozen_file(folder / 'evidence', name)) == entry['sha256']
            for name, entry in evidence.items()
        )
    except (OSError, ValueError):
        return False


def _archive_revision(work, rev, reports, export, verdict=None):
    snapshot_hashes = {
        'draft-frozen.json': digest(canonical(reports)),
        'ghidra-export.json': digest(canonical(export)),
    }
    if verdict is not None:
        require(verdict['draft_sha256'] == snapshot_hashes['draft-frozen.json']
                and verdict['export_sha256'] == snapshot_hashes['ghidra-export.json'],
                'verdict does not match archived snapshot')
    rev_root = work / 'revisions'
    rev_root.mkdir(parents=True, exist_ok=True)
    rev_dir = rev_root / f'r{rev}'
    bundle = {
        'draft': str(rev_dir / 'draft-frozen.json'),
        'export': str(rev_dir / 'ghidra-export.json'),
        'evidence': str(rev_dir / 'evidence'),
    }
    evidence = export['evidence']
    if _revision_complete(rev_dir, bundle, snapshot_hashes, evidence):
        if verdict is not None:
            write_json(rev_dir / 'verdict.json', verdict)
        return rev_dir

    with tempfile.TemporaryDirectory(dir=rev_root, prefix=f'.r{rev}-') as temp:
        stage = Path(temp) / 'snapshot'
        stage.mkdir()
        for name in snapshot_hashes:
            shutil.copyfile(work / name, stage / name)
        (stage / 'evidence').mkdir()
        for name in evidence:
            shutil.copyfile(frozen_file(work / 'evidence', name), stage / 'evidence' / name)
        write_json(stage / 'skeptic_bundle.json', bundle)
        require(_revision_complete(stage, bundle, snapshot_hashes, evidence), 'invalid revision snapshot')
        if verdict is not None:
            write_json(stage / 'verdict.json', verdict)

        previous = Path(temp) / 'previous'
        if rev_dir.exists():
            rev_dir.rename(previous)
        try:
            stage.rename(rev_dir)
        except OSError:
            if previous.exists():
                previous.rename(rev_dir)
            raise
    return rev_dir


def revise(pointer, review_path):
    """Return from FROZEN to READY (bounded) so the reverser can fix concrete Skeptic remarks."""
    work, meta = current(pointer)
    require(meta['phase'] in ('FROZEN', 'REVISING'), 'revise requires FROZEN')
    revisions = int(meta.get('revision_count', 0))
    if meta['phase'] == 'FROZEN':
        require(revisions < 2, 'revision budget exhausted (max 2 revisions)')
        reports = read_json(work / 'draft-frozen.json')
        export = read_json(work / 'ghidra-export.json')
        require(digest(canonical(reports)) == meta['draft_sha256'] and
                digest(canonical(export)) == meta['export_sha256'], 'frozen snapshot changed')
        verdict = complete_review(work, meta, reports, export, read_json(review_path))
        validate_verdict(reports, verdict, export)
        notes = _actionable_remarks(verdict, reports)
        _archive_revision(work, meta.get('snapshot_index', revisions), reports, export, verdict)
        write_json(work / 'revision-notes.json', {'revision': revisions + 1, 'remarks': notes})
        review_base = dict(snapshot=meta.get('snapshot_index', revisions), verdict_sha256=digest(canonical(verdict)))
        # Record transition intent before calling unfreeze; failure here leaves FROZEN intact.
        revising_meta = dict(meta, phase='REVISING', status='REVISING', pending_revision=revisions + 1,
                             review_base=review_base)
        write_json(work / 'meta.json', revising_meta)
        try:
            rpc(work / 'session.json', 'unfreeze')
        except (ConnectionRefusedError, FileNotFoundError):
            write_json(work / 'meta.json', meta)
            raise
        except BaseException:
            # Roll back to FROZEN only if worker explicitly confirms it is still frozen;
            # on timeout or uncertain response keep REVISING for idempotent resume.
            try:
                if rpc(work / 'session.json', 'status').get('frozen') is True:
                    write_json(work / 'meta.json', meta)
            except BaseException:
                pass
            raise
    else:
        review_base = meta.get('review_base')
        notes = read_json(work / 'revision-notes.json')['remarks']
        rpc(work / 'session.json', 'unfreeze')

    next_rev = int(meta.get('pending_revision', revisions + 1))
    ready_meta = dict(meta)
    ready_meta['snapshot_index'] = int(meta.get('snapshot_index', revisions)) + 1
    if review_base is not None:
        ready_meta['review_base'] = review_base
    affected = {name for row in notes for name in (row['id'].split('.')[0], row.get('target_subsystem')) if name}
    clear_section_checks(ready_meta, affected)
    budget = meta.get('function_budget')
    if meta.get('bounded_passes') and budget is not None:
        audit = work / 'search-audit.json'
        events = read_json(audit)['calls'] if audit.is_file() else []
        targets = {name for r in notes if r.get('follow_up')
                   for name in (r['id'].split('.')[0], r.get('target_subsystem')) if name}
        extra = min(6, budget)
        ready_meta['revision_function_limits'] = {name: len(opened_in_pass(events, name)) + extra
                                                  for name in targets}
    ready_meta.update(phase='READY', status='READY', frozen=False, revision_count=next_rev)
    for stale in ('draft_sha256', 'export_sha256', 'pending_revision', 'review_scope_sha256', 'review_pages',
                  'review_claims',
                  'frozen_limited_sections', 'unsubmitted_sections'):
        ready_meta.pop(stale, None)
    if 'coverage' in ready_meta:
        ready_meta['coverage'].pop('unsubmitted_sections', None)
    write_json(work / 'meta.json', ready_meta)
    return dict(response(work, ready_meta), revision=next_rev, remarks=len(notes),
                revision_notes=str(work / 'revision-notes.json'))


def response(work, meta):
    if meta['phase'] in ('READY', 'FROZEN') and meta.get('load_map_sha256'):
        require(sha(work / 'load-map.json') == meta['load_map_sha256'], 'confirmed load map changed')
    # Put the decision before potentially long lists of nested members in agent output.
    keys = ('next_action', 'remaining_attempts', 'diagnosis', 'explanation', 'modules', 'coverage', 'bounded_passes',
            'function_budget', 'candidate_passes', 'full_survey', 'details', 'validation', 'map_summary', 'review_claims')
    return {'status': meta['status'], 'work': str(work), 'out': meta['out'],
            **{k: meta[k] for k in keys if k in meta}, **navigation(work, meta)}


def preserve_test_inputs(work, meta, triage, specs=None, *, expected_tables=None):
    """Read pinned and user-requested data through the live program before freezing evidence."""
    from .simulation.experiments import registered, read_tables
    from .simulation.replay_runner import read_replay_data, recipe_for

    def read_memory(**args):
        return rpc(work/'session.json', 'read_memory', **args)

    source = meta['source_sha256']
    if requests := specs or registered(source):
        read_tables(requests, triage, meta, read_memory, expected=expected_tables)
    if recipe := recipe_for(source):
        path = work/'load-map.json'
        require(sha(path) == meta['load_map_sha256'], 'load map changed before archiving replay evidence')
        read_replay_data(recipe, triage['artifacts'], read_json(path), read_memory)


def freeze(pointer, *, allow_limited=False):
    work, meta = current(pointer)
    if meta['phase'] == 'FROZEN':
        result = dict(response(work, meta), **read_json(work / 'skeptic_bundle.json'))
        if 'review_pages' in meta:
            result['next_action'] = 'review_page'
            if meta.get('review_scope_sha256'):
                result['review_scope'] = str(work / 'review-scope.json')
        diagnostics = work / 'before-skeptic-validation.json'
        if diagnostics.exists():
            result['quarantined'] = read_json(diagnostics)
        return result
    require(meta['phase'] == 'READY', 'freeze requires READY')
    draft_path = work / 'draft.json'
    reports = read_json(draft_path) if draft_path.is_file() else {}
    allowed_keys = set(SUBSYSTEMS) | {'other'}
    require(isinstance(reports, dict) and set(reports) <= allowed_keys and
            (allow_limited or set(SUBSYSTEMS) <= set(reports)),
            'draft requires all eight subsystems (plus optional other)')
    unsubmitted = [name for name in SUBSYSTEMS if name not in reports]
    if unsubmitted:
        from .workflow.recovery import unknown_report
        for name in unsubmitted:
            reports[name] = unknown_report()
            reports[name].update(scope='К частичной заморозке результат раздела не представлен.',
                                 summary=[], unknowns=['Семантическое покрытие раздела неизвестно.'])
    missing_other = (meta.get('full_survey') or meta.get('bounded_passes')) and 'other' not in reports
    if missing_other:
        from .workflow.recovery import unknown_other_report
        reports['other'] = unknown_other_report()
    repairs = {name: issues for name, entry in reports.items() if isinstance(entry, dict)
               and (issues := _format_repairs(name, entry))}
    if any('mechanisms' in details for details in repairs.values()):
        path = work / 'search-refinement.json'
        write_json(path, {'subsystems': repairs})
        return dict(response(work, meta), status='REFINEMENT_REQUIRED',
                    subsystems=repairs, refinement_file=str(path))
    for name in list(reports):
        entry = dict(reports[name])
        entry.pop('other_findings', None)
        mechanisms = entry.pop('mechanisms', None)
        primary = entry.pop('primary_mechanism', None)
        if name in repairs:
            try:
                reports[name] = report(name, entry)
            except (ValueError, KeyError, TypeError):
                del reports[name]
                continue
        elif name == 'other':
            reports['other'] = sanitize_other_draft(entry, work)
        else:
            try:
                reports[name] = report(name, entry)
            except (ValueError, KeyError, TypeError) as exc:
                reports[name] = quarantine(name, entry, exc, work, 'draft')
        if mechanisms is not None:
            reports[name]['mechanisms'] = mechanisms
        if primary and reports[name].get('proofs'):
            reports[name]['primary_mechanism'] = primary
    pending, limited = _check_search(work, meta, reports, allow_limited=allow_limited, full_draft=True)
    if meta.get('require_behavior') and not any(
        unit.get('status') not in ('not_found','hardware_asic') and unit.get('logic','').strip() and unit.get('proofs')
        for unit in claims(reports).values()
    ):
        if allow_limited:
            limited['other'] = (limited.get('other', '') + ' В этом проходе не восстановлена операция с C и ASM.').strip()
        else:
            pending.setdefault('other', {})['reconstruction'] = (
                'Проследи одно наблюдаемое изменение от условия до записи или возвращаемого значения. '
                'Начни с quick_anchors в host_and_cache, function с focus на store и xrefs на вызывающий код. '
                'Для локальной операции с неопределённой ролью допустима гипотеза с C и ASM. '
                'При исчерпанной карте freeze --allow-limited сохранит границу покрытия.')
    if missing_other:
        if allow_limited:
            limited['other'] = (limited.get('other', '') + ' Разбор дополнительных находок не представлен.').strip()
            unsubmitted.append('other')
        else:
            pending.setdefault('other', {})['draft'] = 'Подготовь раздел other.'
    for name, details in repairs.items():
        pending.setdefault(name, {}).update(details)
    if pending:
        if clear_section_checks(meta, pending):
            write_json(work / 'meta.json', meta)
        path = work / 'search-refinement.json'
        write_json(path, {'subsystems': pending})
        return dict(response(work, meta), status='REFINEMENT_REQUIRED',
                    subsystems=pending, refinement_file=str(path))
    for name in unsubmitted:
        limited.setdefault(name, 'К частичной заморозке результат раздела не представлен.')
    meta['unsubmitted_sections'] = unsubmitted
    if unsubmitted:
        meta.setdefault('coverage', {})['unsubmitted_sections'] = unsubmitted
    elif 'coverage' in meta:
        meta['coverage'].pop('unsubmitted_sections', None)
    for name, summary in limited.items():
        if summary not in reports[name]['unknowns']:
            reports[name]['unknowns'].append(summary)
    preserve_test_inputs(work, meta, read_json(work/'triage.json'))
    export = rpc(work / 'session.json', 'freeze')
    require(export['source_sha256'] == meta['source_sha256'], 'export input mismatch')
    reports = normalize_after_freeze(reports, export)
    format_unmapped_operands(reports, export, work / 'evidence')
    reports = validate_reports(reports, Path(meta['source']), read_json(work / 'triage.json'),
                               export, work / 'evidence', work, 'before-skeptic')
    checkpoint = work/'checkpoints'/(digest(canonical(export)) + '.json')
    meta.pop('checkpoint_sha256',None)
    if checkpoint.is_file():
        meta['checkpoint_sha256'] = digest(canonical(read_json(checkpoint)))
    write_json(work / 'draft-frozen.json', reports)
    bundle = {k: str(work / v) for k, v in [('draft', 'draft-frozen.json'), ('export', 'ghidra-export.json'),
                                             ('evidence', 'evidence')]}
    scope = review_scope(work, meta, reports, export)
    meta['review_claims'] = len(scope['required_ids']) if scope is not None else len(claims(reports))
    if scope is not None:
        write_json(work / 'review-scope.json', scope)
        meta['review_scope_sha256'] = digest(canonical(scope))
        bundle['review_scope'] = str(work / 'review-scope.json')
    write_json(work / 'skeptic_bundle.json', bundle)
    rev = int(meta.get('revision_count', 0))
    _archive_revision(work, meta.get('snapshot_index', rev), reports, export)
    meta['limited_search'] = bool(limited)
    meta['frozen_limited_sections'] = sorted(limited)
    meta.update(phase='FROZEN', status='FROZEN', frozen=True, draft_sha256=digest(canonical(reports)),
                export_sha256=digest(canonical(export)))
    write_json(work / 'meta.json', meta)
    return dict(response(work, meta), **bundle, quarantined=read_json(work / 'before-skeptic-validation.json'))


def finish_publication(work, meta):
    out = Path(meta['out'])
    staging = Path(meta['staging'])
    if staging.exists():
        require(not out.exists() and not out.is_symlink(), 'output already exists')
        staging.rename(out)
    require(out.is_dir(), 'publication missing')
    if 'modules' in meta:
        try:
            rpc(work / 'session.json', 'shutdown')
        except (ConnectionRefusedError, FileNotFoundError):
            pass
    meta.update(phase='DONE', next_action='validate')
    if 'remaining_attempts' in meta:
        meta['remaining_attempts'] = 0
    finish_clock(meta)
    write_json(work / 'meta.json', meta)
    return response(work, meta)


def finalize(pointer, out, review=None, blocked=False):
    work, meta = current(pointer)
    out = Path(out).absolute()
    require(str(out) == meta['out'], 'output differs from prepared destination')
    if meta['phase'] == 'DONE':
        return response(work, meta)
    if meta['phase'] == 'PUBLISHING':
        # A previous process may have stopped on either side of the rename.
        staging = Path(meta['staging'])
        folder = staging if staging.exists() else out
        require(not staging.is_symlink() and not folder.is_symlink(), 'unexpected publication link')
        validate(folder)
        require(read_json(folder/'simulator.json')['source_sha256'] == meta['source_sha256'],
                'publication source mismatch')
        return finish_publication(work, meta)
    require(meta['phase'] == ('BLOCKED' if blocked else 'FROZEN'), 'wrong phase for finalize')
    require(not out.exists() and not out.is_symlink(), 'output already exists')
    source = Path(meta['source'])
    require(sha(source) == meta['source_sha256'], 'cached input changed')
    triage = read_json(work / 'triage.json')
    export = accepted = None
    if blocked:
        status = 'BLOCKED: ' + meta['reason']
        reason = {'representation_unresolved': 'Способ хранения данных пока неизвестен.',
                  'package_format_unresolved': 'Формат пакета распознан. Для доступа к исполняемому коду нужно описание формата или декодированный образ.',
                  'compressed_payload_unresolved': 'Контейнер удалось раскрыть лишь частично. См. дерево извлечения.',
                  'key_required': LOCKED}.get(meta['reason'], 'Карта загрузки не установлена.')
        if meta.get('coverage', {}).get('encryption', {}).get('action') == 'stop':
            reason = ''  # The measured explanation replaces a generic map or package error.
    else:
        reports = read_json(work / 'draft-frozen.json')
        export = read_json(work / 'ghidra-export.json')
        require(digest(canonical(reports)) == meta['draft_sha256'] and
                digest(canonical(export)) == meta['export_sha256'], 'frozen snapshot changed')
        verdict = complete_review(work, meta, reports, export, read_json(review))
        accepted = apply_reviews(reports, verdict, export, work)
        for name, result in accepted.items():
            for item in [result, *result.get('findings', []), *result.get('mechanisms', []),
                         *result['constants'], *result['structs']]:
                modules = {p['module'] for p in item.get('proofs', [])}
                if 'module' in item:
                    modules.add(item['module'])
                if item['status'] == 'verified' and modules and any(export['modules'][m]['load_status'] != 'header_defined' for m in modules):
                    item['status'] = 'inferred'
                    msg = 'Карта загрузки не подтверждена заголовком модуля.'
                    if msg not in result['unknowns']:
                        result['unknowns'].append(msg)
            if name == 'other' and result.get('findings') is not None:
                recompute_other_status(result)
        format_unmapped_operands(accepted, export, work / 'evidence')
        accepted = validate_reports(accepted, source, triage, export, work / 'evidence', work, 'final')
        _archive_revision(work, meta.get('snapshot_index', int(meta.get('revision_count', 0))), reports, export, verdict)
        write_json(work / 'accepted.json', accepted)
        write_json(work / 'review.json', verdict)
        meta['coverage'] = artifact_coverage(triage, export['modules'], export=export)
        partial = has_artifact_gaps(meta['coverage'])
        if meta.get('unsubmitted_sections'):
            meta['coverage']['unsubmitted_sections'] = meta['unsubmitted_sections']
        sub_ok = all(accepted[k]['status'] == 'verified' for k in SUBSYSTEMS)
        other_ok = ('other' not in accepted) or accepted['other']['status'] in ('verified', 'not_found')
        local_ok = mechanisms_complete(accepted, verdict['reviews'])
        status = 'PARTIAL' if meta.get('limited_search') or partial or not (sub_ok and other_ok and local_ok) else 'COMPLETE'
        reason = 'Для части входных данных остались открытые вопросы о содержимом или размещении.' if partial else ''
    return publish(work, meta, triage, status, reason, export, accepted)


def publish(work, meta, triage, status, reason, export, accepted, *, experiments=None):
    """Common atomic publication and source-byte checks for all dossier modes."""
    out = Path(meta['out'])
    source = Path(meta['source'])
    require(sha(source) == meta['source_sha256'], 'cached input changed')
    verify_artifact_bytes(triage, meta['source_sha256'])
    blocked = export is None
    out.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=out.parent, prefix='.' + out.name + '-'))
    try:
        if blocked:
            meta['coverage'] = artifact_coverage(triage, ())
        render(staging, source, triage, accepted, export, work / 'evidence' if export else None, status, reason, meta)
        artifacts = artifact_records(triage, meta['coverage'], export['modules'] if export else ())
        meta['coverage'].update(origins(artifacts, export['modules'] if export else ()))
        stage_provenance(staging, export, meta['source_sha256'], work / 'evidence', artifacts=artifacts)
        if not blocked:
            from .simulation.replay_bundle import stage_replay
            stage_replay(staging, meta['source_sha256'], triage.get('artifacts', []))
            from .simulation.experiments import registered, stage_experiments
            built_in = experiments is None
            if built_in:
                experiments = registered(meta['source_sha256'])
            if experiments:
                stage_experiments(staging, experiments)
                if built_in:
                    from .simulation.recording import record_registered
                    meta['instruction_tests'] = record_registered(staging, experiments)
        if status in ('PARTIAL', 'COMPLETE') and export and export.get('report_contract', 1) >= 2:
            from .dossier.reading import stage_reading
            stage_reading(staging)
        if not blocked:
            from .dossier.catalog import store_catalog
            store_catalog(staging, minimum=32)
        from .dossier.handoff import simulator_index
        write_json(staging / 'simulator.json', simulator_index(staging))
        result = validate(staging, export)
        result['input_hash_checked'] = True
        if 'instruction_tests' in meta:
            result['instruction_tests'] = meta['instruction_tests']
        meta.update(phase='PUBLISHING', status=status, validation=result, staging=str(staging))
        write_json(work / 'meta.json', meta)
    except BaseException:
        shutil.rmtree(staging)
        raise
    return finish_publication(work, meta)


def abort(pointer):
    pointer = Path(pointer).absolute()
    if not pointer.exists():
        return {'status': 'IDLE'}
    work, meta = current(pointer)
    if 'modules' in meta:
        try:
            rpc(work / 'session.json', 'shutdown')
        except (ConnectionRefusedError, FileNotFoundError, OSError):
            pass
    meta.update(phase='ABORTED', status='ABORTED')
    write_json(work / 'meta.json', meta)
    pointer.unlink()
    return {'status': 'ABORTED', 'work': str(work)}
