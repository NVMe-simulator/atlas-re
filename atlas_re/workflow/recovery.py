"""Per-subsystem and per-finding quarantine. Global binary provenance errors still stop publication."""
import copy
import re
import tempfile
from pathlib import Path
from ..common import SUBSYSTEMS, canonical, digest, write_json
from ..model import (apply_review_entry, constant, finding, recompute_other_status, reconcile_primary, report, require,
                    review, structure, validate_verdict_envelope)
from ..dossier.render import render
from ..validator import validate, verify_export, BANNED, HEX, exists


def unknown_report():
    return {'status': 'not_found', 'scope': 'Анализ не выполнен.', 'summary': [], 'logic': '',
            'proofs': [], 'constants': [], 'structs': [], 'unknowns': []}


def unknown_other_report():
    return {'status': 'not_found', 'scope': 'Дополнительные алгоритмы не исследованы.', 'findings': [],
            'constants': [], 'structs': [], 'unknowns': []}


def _sanitize_reason(error):
    reason = re.sub(r'0x([0-9a-fA-F]+)', r'hex(\1)', str(error))
    reason = reason.replace('evidence/', 'evidence-file:').replace('\n', ' ')[:1200]
    for phrase in BANNED:
        reason = re.sub(re.escape(phrase), '[запрещённая вводная]', reason, flags=re.I)
    return reason


def _safe_key(text):
    cleaned = re.sub(r'[^A-Za-z0-9_.-]+', '_', str(text)).strip('._')
    return (cleaned or 'item')[:64]


def quarantine(name, value, error, work, phase):
    write_json(Path(work) / 'quarantine' / f'{_safe_key(phase)}_{_safe_key(name)}.json', {'draft': value, 'error': str(error)})
    reason = _sanitize_reason(error)
    if name == 'other':
        result = unknown_other_report()
        result.update(status='hypothesis', scope='Черновик нестандартных находок исключён из подтверждённых результатов.',
                      unknowns=[reason])
        return result
    result = unknown_report()
    result.update(status='hypothesis', scope='Черновик исключён из подтверждённых результатов.',
                  summary=['Проверка этой подсистемы не завершена.', 'Выводы черновика не приняты.',
                           'Исходный ответ сохранён в рабочем каталоге.'],
                  logic='/* Реализация не установлена. */',
                  unknowns=[reason])
    return result


def sanitize_other_draft(entry, work):
    """Isolate malformed findings/constants/structs in 'other' by ID before freeze."""
    try:
        require(isinstance(entry, dict), 'other must be an object')
        require(isinstance(entry.get('scope'), str) and entry['scope'], 'scope required')
        require(isinstance(entry.get('findings'), list), 'findings list required')
        require(isinstance(entry.get('constants'), list), 'constants list required')
        require(isinstance(entry.get('structs'), list), 'structs list required')
        require(isinstance(entry.get('unknowns'), list) and all(isinstance(v, str) for v in entry['unknowns']),
                'unknowns list required')
    except (ValueError, KeyError, TypeError) as exc:
        return quarantine('other', entry, exc, work, 'draft')

    clean = copy.deepcopy(entry)
    valid_findings, seen_f = [], set()
    for i, f in enumerate(clean['findings']):
        raw_id = f.get('id', f'idx_{i}') if isinstance(f, dict) else f'idx_{i}'
        try:
            finding(f)
            require(raw_id not in seen_f, 'duplicate finding id: ' + str(raw_id))
            seen_f.add(raw_id)
            valid_findings.append(f)
        except (ValueError, KeyError, TypeError) as exc:
            write_json(Path(work) / 'quarantine' / f'draft_other_finding_{i}.json',
                       {'draft': f, 'error': str(exc)})
            clean['unknowns'].append(f'finding.{_safe_key(raw_id)}: {_sanitize_reason(exc)}')
    clean['findings'] = valid_findings

    valid_constants = []
    for i, c in enumerate(clean['constants']):
        raw_name = c.get('name', f'idx_{i}') if isinstance(c, dict) else f'idx_{i}'
        try:
            constant(c)
            valid_constants.append(c)
        except (ValueError, KeyError, TypeError) as exc:
            write_json(Path(work) / 'quarantine' / f'draft_other_constant_{i}.json',
                       {'draft': c, 'error': str(exc)})
            clean['unknowns'].append(f'constant.{_safe_key(raw_name)}: {_sanitize_reason(exc)}')
    clean['constants'] = valid_constants

    valid_structs = []
    for i, s in enumerate(clean['structs']):
        raw_name = s.get('name', f'idx_{i}') if isinstance(s, dict) else f'idx_{i}'
        try:
            structure(s)
            valid_structs.append(s)
        except (ValueError, KeyError, TypeError) as exc:
            write_json(Path(work) / 'quarantine' / f'draft_other_struct_{i}.json',
                       {'draft': s, 'error': str(exc)})
            clean['unknowns'].append(f'struct.{_safe_key(raw_name)}: {_sanitize_reason(exc)}')
    clean['structs'] = valid_structs

    if clean['findings'] or entry.get('status') in ('not_found', 'hardware_asic'):
        recompute_other_status(clean)
    else:
        clean['status'] = 'not_found'
    try:
        return report('other', clean)
    except (ValueError, KeyError, TypeError) as exc:
        return quarantine('other', entry, exc, work, 'draft')


def _validate_single(isolated, source, triage, export, evidence_dir, work):
    with tempfile.TemporaryDirectory(prefix='validate-', dir=work) as tmp:
        folder = Path(tmp) / 'device'
        render(folder, source, triage, isolated, export, evidence_dir)
        validate(folder, export, check_export=False)


def _validate_other(r, constant_names, struct_names, source, triage, export, evidence_dir, work, phase, failures):
    valid_findings = []
    for f in r.get('findings', []):
        isolated = {k: unknown_report() for k in SUBSYSTEMS}
        isolated['other'] = {
            'status': f['status'], 'scope': r['scope'], 'findings': [f],
            'constants': [], 'structs': [], 'unknowns': [],
        }
        try:
            _validate_single(isolated, source, triage, export, evidence_dir, work)
            valid_findings.append(f)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            key = 'other.finding.' + f.get('id', 'unknown')
            failures[key] = str(exc)
            write_json(Path(work) / 'quarantine' / f"{_safe_key(phase)}_other_finding_{_safe_key(f.get('id', 'unknown'))}.json",
                       {'draft': f, 'error': str(exc)})
            r['unknowns'].append(f"finding.{f.get('id', 'unknown')}: {_sanitize_reason(exc)}")
    r['findings'] = valid_findings

    valid_constants = []
    for c in r.get('constants', []):
        try:
            cname = c['name']
            if cname in constant_names or any(x['name'] == cname for x in valid_constants):
                raise ValueError('duplicate constants names across subsystems')
            isolated = {k: unknown_report() for k in SUBSYSTEMS}
            isolated['other'] = {'status': 'not_found', 'scope': r['scope'], 'findings': [],
                                 'constants': [c], 'structs': [], 'unknowns': []}
            _validate_single(isolated, source, triage, export, evidence_dir, work)
            valid_constants.append(c)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            key = 'other.constant.' + c.get('name', 'unknown')
            failures[key] = str(exc)
            write_json(Path(work) / 'quarantine' / f"{_safe_key(phase)}_other_constant_{_safe_key(c.get('name', 'unknown'))}.json",
                       {'draft': c, 'error': str(exc)})
            r['unknowns'].append(f"constant.{c.get('name', 'unknown')}: {_sanitize_reason(exc)}")
    r['constants'] = valid_constants

    valid_structs = []
    for s in r.get('structs', []):
        try:
            sname = s['name']
            if sname in struct_names or any(x['name'] == sname for x in valid_structs):
                raise ValueError('duplicate structs names across subsystems')
            isolated = {k: unknown_report() for k in SUBSYSTEMS}
            isolated['other'] = {'status': 'not_found', 'scope': r['scope'], 'findings': [],
                                 'constants': [], 'structs': [s], 'unknowns': []}
            _validate_single(isolated, source, triage, export, evidence_dir, work)
            valid_structs.append(s)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            key = 'other.struct.' + s.get('name', 'unknown')
            failures[key] = str(exc)
            write_json(Path(work) / 'quarantine' / f"{_safe_key(phase)}_other_struct_{_safe_key(s.get('name', 'unknown'))}.json",
                       {'draft': s, 'error': str(exc)})
            r['unknowns'].append(f"struct.{s.get('name', 'unknown')}: {_sanitize_reason(exc)}")
    r['structs'] = valid_structs

    recompute_other_status(r)
    constant_names.update(c['name'] for c in r['constants'])
    struct_names.update(s['name'] for s in r['structs'])
    return r


def validate_reports(reports, source, triage, export, evidence_dir, work, phase):
    verify_export(export)
    accepted = copy.deepcopy(reports)
    primaries = {name: r.pop('primary_mechanism') for name, r in accepted.items() if 'primary_mechanism' in r}
    mechanisms = {name: r.pop('mechanisms') for name, r in accepted.items() if 'mechanisms' in r}
    failures = {}
    constant_names, struct_names = set(), set()
    for name in SUBSYSTEMS:
        r = accepted[name]
        try:
            for key, names in [('constants', constant_names), ('structs', struct_names)]:
                values = [c['name'] for c in r[key]]
                if len(values) != len(set(values)) or set(values) & names:
                    raise ValueError('duplicate ' + key + ' names across subsystems')
            isolated = {k: unknown_report() for k in SUBSYSTEMS}; isolated[name] = r
            _validate_single(isolated, source, triage, export, evidence_dir, work)
            constant_names.update(c['name'] for c in r['constants'])
            struct_names.update(c['name'] for c in r['structs'])
        except (ValueError, KeyError, TypeError, OSError) as exc:
            failures[name] = str(exc)
            accepted[name] = quarantine(name, r, exc, work, phase)
    if 'other' in accepted:
        try:
            accepted['other'] = _validate_other(
                accepted['other'], constant_names, struct_names,
                source, triage, export, evidence_dir, work, phase, failures,
            )
            isolated = {k: unknown_report() for k in SUBSYSTEMS}
            isolated['other'] = accepted['other']
            _validate_single(isolated, source, triage, export, evidence_dir, work)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            failures['other'] = str(exc)
            accepted['other'] = quarantine('other', accepted['other'], exc, work, phase)
    for name, units in mechanisms.items():
        # A parent policy and its local observations have separate claims.
        # Validate successful collections together, isolate only on failure.
        scaffold = unknown_other_report() if name == 'other' else unknown_report()
        scaffold['structs'] = accepted[name]['structs']

        def check(batch):
            _validate_single({name: dict(scaffold, mechanisms=batch)}, source, triage, export, evidence_dir, work)

        accepted[name]['mechanisms'] = []
        if not units:
            continue
        try:
            check(units)
            accepted[name]['mechanisms'] = units
            continue
        except (ValueError, KeyError, TypeError, OSError):
            pass
        seen = set()
        for i, unit in enumerate(units):
            key = unit.get('id', f'idx_{i}') if isinstance(unit, dict) else f'idx_{i}'
            claim = name + '.mechanism.' + _safe_key(key)
            try:
                check([unit])
                require(key not in seen, 'duplicate mechanism id')
                seen.add(key)
                accepted[name]['mechanisms'].append(unit)
            except (ValueError, KeyError, TypeError, OSError) as exc:
                failures[claim] = str(exc)
                write_json(Path(work) / 'quarantine' / f'{_safe_key(phase)}_{claim}.json',
                           {'draft': unit, 'error': str(exc)})
                accepted[name]['unknowns'].append(claim + ': ' + _sanitize_reason(exc))
    for name, primary in primaries.items():
        reconcile_primary(accepted[name], primary)
    write_json(Path(work) / f'{phase}-validation.json', failures)
    return accepted


def _apply_other_reviews(other_report, items, export, frozen_hash, work):
    """Apply each review in 'other' independently so one bad review cannot discard sibling findings."""
    out = copy.deepcopy(other_report)
    by_id = {i['id']: i for i in items}

    if not out.get('findings'):
        base_rev = by_id['other']
        unit = {'other': {'status': out['status'], 'scope': out['scope'], 'findings': [],
                          'constants': [], 'structs': [], 'unknowns': list(out['unknowns'])}}
        res = review(unit, {'draft_sha256': digest(canonical(unit)), 'export_sha256': frozen_hash,
                            'reviews': [base_rev]}, frozen_hash, export)['other']
        out['status'], out['scope'], out['unknowns'] = res['status'], res['scope'], res['unknowns']
    else:
        kept_findings = []
        for f in out['findings']:
            cid = 'other.finding.' + f['id']
            rev = by_id[cid]
            try:
                unit = {'other': {'status': 'inferred', 'scope': out['scope'], 'findings': [copy.deepcopy(f)],
                                  'constants': [], 'structs': [], 'unknowns': []}}
                res = review(unit, {'draft_sha256': digest(canonical(unit)), 'export_sha256': frozen_hash,
                                    'reviews': [rev] + [v for k, v in by_id.items()
                                                if k.startswith(cid + '.hypothesis.')]}, frozen_hash, export)['other']
                kept_findings.extend(res['findings'])
                out['unknowns'].extend(res['unknowns'])
            except (ValueError, KeyError, TypeError) as exc:
                write_json(Path(work) / 'quarantine' / f"skeptic_other_finding_{_safe_key(f['id'])}.json",
                           {'draft': f, 'review': rev, 'error': str(exc)})
                out['unknowns'].append(f"finding.{f['id']}: {_sanitize_reason(exc)}")
        out['findings'] = kept_findings

    kept_constants = []
    for c in out.get('constants', []):
        cid = 'other.constant.' + c['name']
        rev = by_id[cid]
        try:
            unit = {'other': {'status': 'not_found', 'scope': out['scope'], 'findings': [],
                              'constants': [copy.deepcopy(c)], 'structs': [], 'unknowns': []}}
            # Build minimal review pair ('other' placeholder + constant) for model.review
            pair = [
                {'id': 'other', 'status': 'not_found', 'dataflow_checked': False, 'reason': 'ok', 'evidence': []},
                rev,
            ]
            res = review(unit, {'draft_sha256': digest(canonical(unit)), 'export_sha256': frozen_hash,
                                'reviews': pair}, frozen_hash, export)['other']
            kept_constants.extend(res['constants'])
            out['unknowns'].extend(res['unknowns'])
        except (ValueError, KeyError, TypeError) as exc:
            write_json(Path(work) / 'quarantine' / f"skeptic_other_constant_{_safe_key(c['name'])}.json",
                       {'draft': c, 'review': rev, 'error': str(exc)})
            out['unknowns'].append(f"constant.{c['name']}: {_sanitize_reason(exc)}")
    out['constants'] = kept_constants

    kept_structs = []
    for s in out.get('structs', []):
        sid = 'other.struct.' + s['name']
        rev = by_id[sid]
        try:
            unit = {'other': {'status': 'not_found', 'scope': out['scope'], 'findings': [],
                              'constants': [], 'structs': [copy.deepcopy(s)], 'unknowns': []}}
            pair = [
                {'id': 'other', 'status': 'not_found', 'dataflow_checked': False, 'reason': 'ok', 'evidence': []},
                rev,
            ]
            res = review(unit, {'draft_sha256': digest(canonical(unit)), 'export_sha256': frozen_hash,
                                'reviews': pair}, frozen_hash, export)['other']
            kept_structs.extend(res['structs'])
            out['unknowns'].extend(res['unknowns'])
        except (ValueError, KeyError, TypeError) as exc:
            write_json(Path(work) / 'quarantine' / f"skeptic_other_struct_{_safe_key(s['name'])}.json",
                       {'draft': s, 'review': rev, 'error': str(exc)})
            out['unknowns'].append(f"struct.{s['name']}: {_sanitize_reason(exc)}")
    out['structs'] = kept_structs

    recompute_other_status(out)
    return out


def _review_prose(note, export):
    # Free text of an independent review is commentary, not a proof row, a new
    # evidence link, or an assertion that an unplaced runtime slot is mapped.
    # Keep the original in the hash-bound verdict, including rejected claims.
    pattern = r'\b(?:literal|offset)\(0x[0-9a-fA-F]+\)|' + HEX.pattern
    def display(m):
        if m[2] is None or len(exists(export, m[1], int(m[2], 16))) == 1:
            return m[0]
        label = f'{m[1]}:' if m[1] else ''
        return f'{label}hex({m[2]}) [VA не подтверждён]'
    text = re.sub(pattern, display, note).replace('evidence/', 'evidence-file:')
    for phrase in BANNED:
        text = re.sub(re.escape(phrase), '[вводная опущена]', text, flags=re.I)
    return ' '.join(text.splitlines())


def apply_reviews(reports, verdict, export, work):
    """One malformed review must not discard the other independent decisions."""
    validate_verdict_envelope(reports, verdict)
    frozen_hash = digest(canonical(export))
    if verdict.get('export_sha256') != frozen_hash:
        raise ValueError('skeptic input hash mismatch')
    accepted = {}
    for name, r in reports.items():
        items = [i for i in verdict.get('reviews', []) if i.get('id', '').split('.')[0] == name]
        base = {k: v for k, v in r.items() if k not in ('mechanisms', 'primary_mechanism')}
        if 'mechanisms' in r:
            base['mechanisms'] = []
        section_reviews = [row for row in items if '.mechanism.' not in row['id']]
        try:
            if name == 'other':
                accepted['other'] = _apply_other_reviews(base, section_reviews, export, frozen_hash, work)
            else:
                subset = {name: base}
                local_verdict = dict(verdict, reviews=section_reviews, draft_sha256=digest(canonical(subset)))
                accepted[name] = review(copy.deepcopy(subset), local_verdict, frozen_hash, export)[name]
            # Only annotations appended by review(); do not rewrite or exempt
            # the author's own unknowns, proof addresses, or cited ranges.
            notes = accepted[name]['unknowns']
            start = len(r['unknowns'])
            notes[start:] = [_review_prose(note, export) for note in notes[start:]]
        except (ValueError, KeyError, TypeError) as exc:
            accepted[name] = quarantine(name, {'draft': base, 'review': section_reviews}, exc, work, 'skeptic')
        if 'mechanisms' in r:
            result = accepted[name]
            result['mechanisms'] = copy.deepcopy(r['mechanisms'])
            rows = {row['id']: row for row in items}
            for unit in list(result['mechanisms']):
                claim = name + '.mechanism.' + unit['id']
                row = rows[claim]
                start = len(result['unknowns'])
                try:
                    apply_review_entry(accepted, {claim: unit}, row, export)
                    notes = [_review_prose(note, export) for note in result['unknowns'][start:]]
                    result['unknowns'][start:] = notes
                    if notes and row.get('needs_revision') and row['status'] != 'reject':
                        unit.setdefault('unknowns', []).extend(notes)
                except (ValueError, KeyError, TypeError) as exc:
                    result['mechanisms'] = [other for other in result['mechanisms'] if other is not unit]
                    write_json(Path(work) / 'quarantine' / f'skeptic_{_safe_key(claim)}.json',
                               {'draft': unit, 'review': row, 'error': str(exc)})
                    result['unknowns'].append(claim + ': ' + _sanitize_reason(exc))
        if 'primary_mechanism' in r:
            reconcile_primary(accepted[name], r['primary_mechanism'])
    return accepted
