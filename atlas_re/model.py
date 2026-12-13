import math
import re
from .common import CATEGORIES, STATUSES, SUBSYSTEMS, canonical, digest
from .dossier.evidence import check_ref, covered, intervals, parse_ref

IDENT = re.compile(r'^[A-Za-z_][A-Za-z_0-9]*$')
SIZES = {'uint8_t': 1, 'uint16_t': 2, 'uint32_t': 4, 'uint64_t': 8,
         'int8_t': 1, 'int16_t': 2, 'int32_t': 4, 'int64_t': 8}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def refs(values):
    require(isinstance(values, list) and values, 'nonempty evidence list required')
    for value in values:
        require(isinstance(value, str), 'invalid evidence reference')
        parse_ref(value)


def proof(p):
    require(set(p) == {'claim', 'module', 'address', 'function', 'evidence'}, 'proof fields')
    require(bool(p['claim']) and bool(p['function']), 'empty proof')
    require(re.fullmatch(r'm\d+', p['module']) and re.fullmatch(r'0x[0-9a-fA-F]+', p['address']), 'proof address/module')
    refs(p['evidence'])
    require(any('.asm#' in x for x in p['evidence']), 'proof must cite real ASM')


def constant(c):
    require(set(c) == {'name', 'value', 'unit', 'status', 'origin', 'module', 'address', 'evidence'}, 'constant fields')
    require(bool(IDENT.fullmatch(c['name'])), 'constant name')
    require(type(c['value']) in (int, float) and math.isfinite(c['value']), 'constant value must be finite numeric')
    require(isinstance(c['unit'], str) and bool(c['unit']), 'constant unit')
    require(c['status'] in {'verified', 'inferred', 'hypothesis'}, 'constant status')
    require(c['origin'] in {'instruction', 'data', 'dataflow'}, 'constant origin')
    proof({'claim': c['name'], 'module': c['module'], 'address': c['address'], 'function': 'pending', 'evidence': c['evidence']})


def structure(s):
    require(set(s) == {'name', 'size', 'memory', 'status', 'readers', 'writers', 'proofs', 'fields'}, 'struct fields')
    require(bool(IDENT.fullmatch(s['name'])), 'struct name')
    require(type(s['size']) is int and 0 < s['size'] <= 1024 * 1024, 'struct size')
    require(s['memory'] in {'DRAM', 'SRAM', 'NAND', 'TCM', 'unknown'}, 'struct memory')
    require(s['status'] in {'verified', 'inferred', 'hypothesis'}, 'struct status')
    require(s['proofs'], 'struct proofs missing')
    for p in s['proofs']:
        proof(p)
    for role in ['readers', 'writers']:
        require(isinstance(s[role], list) and all(isinstance(n, str) and (IDENT.fullmatch(n) or re.fullmatch(r'm\d+:0x[0-9a-fA-F]+', n)) for n in s[role]), 'struct reader/writer')
    end = 0
    for f in s['fields']:
        require(set(f) == {'name', 'type', 'offset', 'count', 'evidence'}, 'field keys')
        require(IDENT.fullmatch(f['name']) and f['type'] in SIZES, 'field name/type')
        require(type(f['offset']) is int and f['offset'] >= end, 'overlapping/unsorted fields')
        require(type(f['count']) is int and f['count'] > 0, 'field count')
        end = f['offset'] + SIZES[f['type']] * f['count']
        require(end <= s['size'], 'field outside struct')
        refs(f['evidence'])


def hypotheses(unit):
    items = unit.get('hypotheses', [])
    require(isinstance(items, list), 'hypotheses must be a list')
    seen = set()
    anchors = intervals(r for p in unit['proofs'] for r in p['evidence'])
    for h in items:
        require(isinstance(h, dict) and set(h) == {'id', 'status', 'interpretation', 'check', 'evidence'},
                'hypothesis fields: id, status, interpretation, check, evidence')
        require(isinstance(h['id'], str) and IDENT.fullmatch(h['id']) and h['id'] not in seen,
                'duplicate or invalid hypothesis id')
        seen.add(h['id'])
        require(h['status'] == 'hypothesis' and all(isinstance(h[k], str) and h[k].strip()
                for k in ('interpretation', 'check')), 'hypothesis needs an interpretation and a test')
        refs(h['evidence'])
        require(all(covered(r, anchors) for r in h['evidence']), 'hypothesis needs local proof ASM')


def finding(f):
    require(set(f) - {'hypotheses'} == {'id', 'title', 'category', 'status', 'why_nonobvious', 'summary', 'logic', 'proofs'}, 'finding fields')
    require(bool(IDENT.fullmatch(f['id'])), 'finding id')
    require(isinstance(f['title'], str) and bool(f['title'].strip()), 'finding title')
    require(f['category'] in CATEGORIES, 'finding category')
    require(f['status'] in {'verified', 'inferred', 'hypothesis', 'hardware_asic'}, 'finding status')
    require(isinstance(f['why_nonobvious'], str) and bool(f['why_nonobvious'].strip()), 'finding why_nonobvious')
    require(isinstance(f['summary'], list) and 2 <= len(f['summary']) <= 7 and all(isinstance(s, str) and s for s in f['summary']), 'finding summary')
    require(isinstance(f['logic'], str) and '```' not in f['logic'], 'finding logic must be plain C')
    require(f['status'] == 'hypothesis' or f['proofs'], 'finding proofs required')
    for p in f['proofs']:
        proof(p)
    hypotheses(f)


def mechanism(unit):
    fields = {'id', 'title', 'status', 'inputs', 'state', 'guard', 'effects', 'widths', 'ordering',
              'consumer', 'example', 'logic', 'proofs'}
    require(isinstance(unit, dict), 'mechanism must be an object')
    missing, extra = fields - unit.keys(), unit.keys() - fields - {'unknowns'}
    require(not missing and not extra, f'mechanism fields: missing {sorted(missing)}, unexpected {sorted(extra)}')
    require(isinstance(unit['id'], str) and IDENT.fullmatch(unit['id']), 'invalid mechanism id')
    require(unit['status'] in {'verified', 'inferred', 'hypothesis'}, 'mechanism status')

    def description(value):
        return isinstance(value, str) and bool(value.strip())

    for key in ('title', 'guard', 'widths', 'ordering', 'logic'):
        require(description(unit[key]), 'mechanism needs ' + key)
    require('```' not in unit['logic'], 'mechanism logic must be plain C')
    for key in ('inputs', 'state', 'effects', 'unknowns'):
        value = unit.get(key, [])
        require(isinstance(value, list) and all(description(text) for text in value), 'mechanism ' + key + ' list')
    require(unit['effects'], 'mechanism needs an effect or a return value')
    consumer = unit['consumer']
    require(isinstance(consumer, dict) and set(consumer) in ({'known'}, {'gap'})
            and all(description(v) for v in consumer.values()), 'mechanism needs a known consumer or a concrete gap')
    example = unit['example']
    require(isinstance(example, dict) and set(example) == {'given', 'expected', 'distinguishes'}
            and all(description(v) for v in example.values()), 'mechanism needs a distinguishing example with expected outcome')
    require(isinstance(unit['proofs'], list) and unit['proofs'], 'mechanism needs local ASM proof')
    for p in unit['proofs']:
        proof(p)
        require(description(p['claim']) and description(p['function']), 'mechanism proof needs a claim and function')


def mechanism_errors(name, entry):
    """Keep repair messages attributable even for missing or duplicate IDs."""
    items = entry.get('mechanisms', [])
    if not isinstance(items, list):
        return {'mechanisms': 'mechanisms must be a list'}
    seen, errors = set(), {}
    for i, unit in enumerate(items):
        key = unit.get('id') if isinstance(unit, dict) else None
        try:
            mechanism(unit)
            require(key not in seen, 'duplicate mechanism id')
            seen.add(key)
        except (ValueError, KeyError, TypeError) as exc:
            label = f'mechanisms[{i}]'
            if isinstance(key, str):
                label += ' ' + key
            errors[label] = str(exc)
    if 'primary_mechanism' in entry:
        primary = entry['primary_mechanism']
        selected = next((unit for unit in items if isinstance(unit, dict) and unit.get('id') == primary), None)
        if (name == 'other' or not isinstance(primary, str) or not selected
                or any(k not in entry or k not in selected or entry[k] != selected[k] for k in ('logic', 'proofs'))):
            errors['primary_mechanism'] = 'primary_mechanism must identify the mechanism supplying this chapter’s C and proofs'
    return errors


def recompute_other_status(other_report):
    surviving = other_report.get('findings', [])
    if not surviving:
        other_report['status'] = 'not_found'
        return other_report
    statuses = [f['status'] for f in surviving]
    if all(s == 'hardware_asic' for s in statuses):
        other_report['status'] = 'hardware_asic'
        return other_report
    rank = {'hypothesis': 0, 'inferred': 1, 'hardware_asic': 1, 'verified': 2}
    lowest = min(rank[s] for s in statuses)
    other_report['status'] = {0: 'hypothesis', 1: 'inferred', 2: 'verified'}[lowest]
    return other_report


def report(name, r):
    if 'mechanisms' in r or 'primary_mechanism' in r:
        errors = mechanism_errors(name, r)
        require(not errors, str(errors))
    if name == 'other':
        require(set(r) - {'mechanisms'} == {'status', 'scope', 'findings', 'constants', 'structs', 'unknowns'}, 'other fields')
        require(r['status'] in STATUSES, 'other status')
        require(isinstance(r['scope'], str) and r['scope'], 'scope required')
        require(isinstance(r['findings'], list), 'findings list')
        ids = [f['id'] for f in r['findings']]
        require(len(ids) == len(set(ids)), 'duplicate finding id')
        for f in r['findings']:
            finding(f)
        if r['status'] not in {'not_found', 'hardware_asic'}:
            require(bool(r['findings']), 'positive other report requires findings')
        require(isinstance(r['unknowns'], list) and all(isinstance(v, str) for v in r['unknowns']), 'unknowns list')
        for c in r['constants']: constant(c)
        for s in r['structs']: structure(s)
        recompute_other_status(r)
        return r
    require(name in SUBSYSTEMS, 'unknown subsystem')
    require(set(r) - {'hypotheses', 'mechanisms', 'primary_mechanism'} ==
            {'status', 'scope', 'summary', 'logic', 'proofs', 'constants', 'structs', 'unknowns'}, 'subsystem fields')
    require(r['status'] in STATUSES, 'subsystem status')
    require(isinstance(r['scope'], str) and r['scope'], 'scope required')
    require(isinstance(r['summary'], list) and all(isinstance(s, str) for s in r['summary']), 'summary list')
    if r['status'] not in {'not_found', 'hardware_asic'}:
        minimum = 1 if r['status'] == 'hypothesis' and r['proofs'] else 3
        require(minimum <= len(r['summary']) <= 7, f'{minimum}–7 bullets required')
        require(r['status'] == 'hypothesis' or r['proofs'], 'proofs required')
    else:
        require(len(r['summary']) <= 3, 'short absent/ASIC result required')
    require(isinstance(r['logic'], str) and '```' not in r['logic'], 'logic must be plain C')
    require(isinstance(r['unknowns'], list) and all(isinstance(v, str) for v in r['unknowns']), 'unknowns list')
    for p in r['proofs']: proof(p)
    hypotheses(r)
    for c in r['constants']: constant(c)
    for s in r['structs']: structure(s)
    return r


def located_claims(reports):
    """Map each review ID to the original object and its path inside the section."""
    out = {}
    for name, r in reports.items():
        if name != 'other' or not r.get('findings'):
            out[name] = (r, [])
        else:
            for i, finding in enumerate(r['findings']):
                out['other.finding.' + finding['id']] = (finding, ['findings', i])
        for collection, kind, key in (('mechanisms', 'mechanism', 'id'),
                                      ('constants', 'constant', 'name'), ('structs', 'struct', 'name')):
            for i, item in enumerate(r.get(collection, [])):
                out[name + '.' + kind + '.' + item[key]] = (item, [collection, i])
    for key, (unit, path) in list(out.items()):
        for i, h in enumerate(unit.get('hypotheses', [])):
            out[key + '.hypothesis.' + h['id']] = (h, [*path, 'hypotheses', i])
    return out


def claims(reports):
    return {key: unit for key, (unit, _) in located_claims(reports).items()}


def mechanisms_complete(reports, reviews=()):
    accepted = {name + '.mechanism.' + m['id']: m['status']
                for name, result in reports.items() for m in result.get('mechanisms', [])}
    return all(status == 'verified' for status in accepted.values()) and all(
        not row.get('needs_revision') and (row.get('status') == 'reject' or row['id'] in accepted)
        for row in reviews if '.mechanism.' in row['id'])


def validate_verdict_envelope(reports, verdict):
    require(isinstance(verdict, dict), 'verdict must be an object')
    require(verdict.get('draft_sha256') == digest(canonical(reports)), 'skeptic reviewed different draft')
    items = claims(reports)
    reviews = verdict.get('reviews', [])
    require(isinstance(reviews, list), 'reviews must be a list')
    ids = [r.get('id') if isinstance(r, dict) else None for r in reviews]
    require(all(isinstance(value, str) for value in ids)
            and len(ids) == len(items) and set(ids) == set(items),
            'missing/duplicate skeptic reviews')
    return items


def validate_review_entry(entry, export=None, unit=None):
    fields = {'id', 'status', 'dataflow_checked', 'reason', 'evidence'}
    require(isinstance(entry, dict)
            and fields <= set(entry) <= fields | {'target_subsystem', 'needs_revision', 'follow_up'}, 'review fields')
    require(isinstance(entry['id'], str), 'invalid review id')
    require(type(entry['dataflow_checked']) is bool and isinstance(entry['reason'], str) and entry['reason'],
            'review reason/dataflow')
    require(isinstance(entry['status'], str) and entry['status'] in STATUSES | {'reject'}, 'review status')
    if 'needs_revision' in entry:
        require(type(entry['needs_revision']) is bool, 'needs_revision must be boolean')
    if 'follow_up' in entry:
        require(entry.get('needs_revision') is True and isinstance(entry['follow_up'], str)
                and entry['follow_up'].strip(), 'follow_up requires a question and needs_revision=true')
        require(isinstance(entry['evidence'], list) and any(isinstance(r, str) and '.asm#' in r
                for r in entry['evidence']), 'follow_up requires an ASM starting point')
    if 'target_subsystem' in entry:
        target = entry['target_subsystem']
        require(entry['status'] == 'reject' and re.fullmatch(r'other\.finding\.\w+', entry['id'])
                and isinstance(target, str) and target in SUBSYSTEMS, 'invalid finding transfer')
    evidence = entry['evidence']
    require(isinstance(evidence, list), 'evidence must be a list')
    for ref in evidence:
        require(isinstance(ref, str), 'invalid evidence reference')
        if export is None:
            parse_ref(ref)
        else:
            check_ref(ref, export)
    if entry['status'] in {'verified', 'inferred'}:
        require(any('.asm#' in ref for ref in evidence), 'review needs ASM')
    if '.mechanism.' in entry['id']:
        require(entry['status'] in {'verified', 'inferred', 'hypothesis', 'reject'}, 'invalid mechanism review status')
        if unit is not None and entry['status'] != 'reject':
            anchors = intervals(ref for p in unit['proofs'] for ref in p['evidence'])
            require(any(covered(ref, anchors) for ref in evidence), 'mechanism review needs ASM from its own proofs')


def validate_verdict(reports, verdict, export):
    items = validate_verdict_envelope(reports, verdict)
    require(verdict.get('export_sha256') == digest(canonical(export)), 'skeptic reviewed different export')
    for entry in verdict['reviews']:
        validate_review_entry(entry, export, items[entry['id']])
    return items


def apply_review_entry(reports, items, r, export=None):
    """Apply one hash-bound claim decision to its owning report."""
    rank = {'hypothesis': 0, 'inferred': 1, 'verified': 2}
    original = items[r['id']]
    validate_review_entry(r, export, original)
    target = r['status']
    if '.hypothesis.' in r['id']:
        if target not in rank:
            parent = r['id'].split('.')[0]
            owner = items[r['id'].rsplit('.hypothesis.', 1)[0]]
            if 'hypotheses' in owner:
                owner['hypotheses'] = [h for h in owner['hypotheses'] if h is not original]
            reports[parent]['unknowns'].append(r['id'] + ': ' + r['reason'])
        return
    if target == 'verified' and not r['dataflow_checked']:
        target = 'hypothesis'
    if original['status'] in rank:
        if target not in rank:
            target = 'hypothesis'
        original['status'] = min([original['status'], target], key=rank.get)
    elif original['status'] == 'not_found' and 'mechanisms' in original and target in rank:
        original['unknowns'].append('Независимое замечание о назначении локальной операции: ' + r['reason'])
    elif target not in {original['status'], 'reject'}:
        original['status'] = 'hypothesis'
    parent = r['id'].split('.')[0]
    note = r['reason'] if r['id'] == parent else r['id'].split('.', 1)[1] + ': ' + r['reason']
    if r.get('needs_revision'):
        note = 'Требует доработки (' + r['id'] + '): ' + r['reason']
        if r.get('follow_up'):
            note += ' Проверить: ' + r['follow_up']
    if r['status'] == 'reject':
        reports[parent]['unknowns'].append(note)
        if '.constant.' in r['id']:
            reports[parent]['constants'] = [c for c in reports[parent]['constants'] if c is not original]
        elif '.struct.' in r['id']:
            reports[parent]['structs'] = [s for s in reports[parent]['structs'] if s is not original]
        elif '.finding.' in r['id']:
            reports[parent]['findings'] = [f for f in reports[parent]['findings'] if f is not original]
        elif '.mechanism.' in r['id']:
            reports[parent]['mechanisms'] = [m for m in reports[parent]['mechanisms'] if m is not original]
        elif parent == 'other':
            original.update(status='not_found', scope='Находки не выдержали независимую проверку.', findings=[])
        else:
            original.update(status='not_found', scope='Выводы не выдержали независимую проверку.',
                            summary=[], logic='', proofs=[])
            original.pop('hypotheses', None)
    elif r['status'] == 'hypothesis' or not r['dataflow_checked'] and original['status'] in rank:
        if original['status'] == 'verified': original['status'] = 'hypothesis'
        reports[parent]['unknowns'].append(note)
    elif r.get('needs_revision'):
        reports[parent]['unknowns'].append(note)


def reconcile_primary(section, primary):
    """Keep the chapter's linked fragment within its own accepted claim."""
    section.pop('primary_mechanism', None)
    if not section.get('proofs'):
        return  # The chapter itself was rejected or quarantined.
    unit = next((m for m in section.get('mechanisms', []) if m['id'] == primary), None)
    if unit is None:
        section.update(status='not_found', scope='Основание для вывода о политике раздела не подтверждено.',
                       summary=[], logic='', proofs=[])
        section.pop('hypotheses', None)
        section['unknowns'].append('Первичный механизм ' + primary + ' исключён из принятых результатов.')
        return
    section['primary_mechanism'] = primary
    rank = {'hypothesis': 0, 'inferred': 1, 'verified': 2}
    if section['status'] in rank:
        section['status'] = min(section['status'], unit['status'], key=rank.get)


def review(reports, result, frozen_hash, export=None):
    items = validate_verdict_envelope(reports, result)
    require(result.get('export_sha256') == frozen_hash, 'skeptic reviewed different export')
    for r in result['reviews']:
        apply_review_entry(reports, items, r, export)
    for section in reports.values():
        if 'primary_mechanism' in section:
            reconcile_primary(section, section['primary_mechanism'])
    if 'other' in reports and reports['other'].get('findings') is not None:
        recompute_other_status(reports['other'])
    return reports
