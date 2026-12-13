"""Reuse independent reviews only while their report and frozen inputs still hold."""
from ..common import canonical, digest, read_json
from ..model import claims, require, validate_verdict


def actionable_remarks(verdict, reports):
    items = claims(reports)
    remarks = []
    for r in verdict.get('reviews', []):
        orig = items[r['id']]
        if 'needs_revision' in r:
            if r['needs_revision'] or r.get('target_subsystem'):
                remarks.append(dict(r))
            continue
        if r['status'] == 'hypothesis' and ('.hypothesis.' in r['id'] or
                ('.mechanism.' in r['id'] and orig.get('status') == 'hypothesis')):
            continue
        if orig.get('status') == 'not_found' and r['status'] == 'not_found':
            continue
        if r['status'] == 'reject':
            remarks.append(dict(r))
        elif r['status'] in ('hypothesis', 'inferred') and (not r['dataflow_checked'] or r['status'] != orig.get('status')):
            remarks.append({k: r[k] for k in ('id', 'status', 'dataflow_checked', 'reason', 'evidence')})
    return remarks


def _prior(work, meta):
    base = meta['review_base']
    folder = work / 'revisions' / f"r{base['snapshot']}"
    old = read_json(folder / 'draft-frozen.json')
    export = read_json(folder / 'ghidra-export.json')
    verdict = read_json(folder / 'verdict.json')
    require(digest(canonical(verdict)) == base['verdict_sha256'], 'prior review changed')
    validate_verdict(old, verdict, export)
    return old, export, verdict


def _module_metadata(module):
    # Opening an existing function registers its current name as an alias.
    functions = {}
    for entry, fn in module['functions'].items():
        functions[entry] = dict(fn, aliases=set(fn.get('aliases', ())) - {fn['name']})
    return {k: v for k, v in module.items() if k not in ('references', 'data_windows')} | {'functions': functions}


def _preserves_export(old, new):
    # A revision can add cited functions. Every previously available function,
    # byte range, type, evidence file and outgoing reference must still agree.
    if {k: v for k, v in old.items() if k not in ('modules', 'evidence')} != {
            k: v for k, v in new.items() if k not in ('modules', 'evidence')}:
        return False
    if old['modules'].keys() != new['modules'].keys():
        return False
    for key, entry in old['evidence'].items():
        current = new['evidence'].get(key)
        if current == entry:
            continue
        # Inspecting a machine-inventoried listing adds human coverage. Its
        # bytes, owner, line count and every other frozen field still match.
        if entry.get('inspection') != 'inventory' or current != {k: v for k, v in entry.items() if k != 'inspection'}:
            return False
    for mid, original in old['modules'].items():
        current = new['modules'][mid]
        if _module_metadata(original) != _module_metadata(current):
            return False
        if any(window not in current.get('data_windows', []) for window in original.get('data_windows', [])):
            return False
        # Ignore only references inside newly exported function bodies. Shared
        # instruction ranges belong to the old evidence and must still match.
        if original.get('references', []) == current.get('references', []):
            continue
        def ranges(entries):
            return [span for addr in entries for span in original['functions'][addr]['ranges']]
        def entries(export):
            return {f['address'] for f in export['evidence'].values()
                    if f['module'] == mid and f.get('inspection') != 'inventory'}
        before = entries(old)
        old_ranges = ranges(before)
        added_ranges = ranges(entries(new) - before)
        retained = [r for r in current.get('references', [])
                    if not any(lo <= r['from'] < hi for lo, hi in added_ranges)
                    or any(lo <= r['from'] < hi for lo, hi in old_ranges)]
        if retained != original.get('references', []):
            return False
    return True


def review_scope(work, meta, reports, export):
    if 'review_base' not in meta:
        return None
    old, previous_export, verdict = _prior(work, meta)
    if not _preserves_export(previous_export, export):
        return None
    remarks = actionable_remarks(verdict, old)
    touched = {r['id'] for r in remarks}
    sections = {key.split('.')[0] for key in touched if '.mechanism.' not in key}
    sections.update(r.get('target_subsystem') for r in remarks)
    selected, required = {}, set()
    for name, result in reports.items():
        prior = old.get(name, {})
        base = {k: v for k, v in result.items() if k != 'mechanisms'}
        old_base = {k: v for k, v in prior.items() if k != 'mechanisms'}
        check_base = base != old_base or name in sections
        if check_base:
            required.update(claims({name: base}))
        before = {m['id']: m for m in prior.get('mechanisms', [])}
        changed_types = any(base.get(k) != old_base.get(k) for k in ('constants', 'structs'))
        units = []
        for unit in result.get('mechanisms', []):
            claim = name + '.mechanism.' + unit['id']
            if claim in touched or before.get(unit['id']) != unit or changed_types:
                required.add(claim)
                units.append(unit)
        if check_base or units or prior.get('mechanisms', []) != result.get('mechanisms', []):
            # Checking a chapter summary requires the code for every operation it
            # describes, including those whose individual decisions carry over.
            if check_base:
                units = result.get('mechanisms', [])
            elif 'primary_mechanism' in base:
                units = [m for m in result['mechanisms'] if m['id'] == base['primary_mechanism'] or m in units]
            selected[name] = dict(base, mechanisms=units) if 'mechanisms' in result else base
    if not selected or required == set(claims(reports)):
        return None
    return dict(draft_sha256=digest(canonical(reports)), export_sha256=digest(canonical(export)),
                sections=selected, required_ids=sorted(required))


def complete_review(work, meta, reports, export, verdict):
    require(isinstance(verdict, dict), 'verdict must be an object')
    if 'review_pages' in meta:
        require(meta['review_pages'].get('verdict_sha256') == digest(canonical(verdict)),
                'paged review incomplete or verdict changed, run review-page')
    if 'review_scope_sha256' not in verdict:
        return verdict  # A fresh full review is also valid.
    require(meta.get('review_scope_sha256') and verdict['review_scope_sha256'] == meta['review_scope_sha256'],
            'different revision scope')
    scope = read_json(work / 'review-scope.json')
    require(digest(canonical(scope)) == meta['review_scope_sha256'],
            'different revision scope')
    require(all(verdict.get(k) == meta[k] == scope[k] for k in ('draft_sha256', 'export_sha256')),
            'different revision snapshot')
    rows = verdict.get('reviews')
    require(isinstance(rows, list) and all(isinstance(r, dict) and isinstance(r.get('id'), str) for r in rows)
            and sorted(r['id'] for r in rows) == scope['required_ids'], 'missing/extra scoped reviews')
    _, _, previous = _prior(work, meta)
    carry = set(claims(reports)) - set(scope['required_ids'])
    # The caller uses the same validation path as for a full review. In
    # particular finalize can quarantine a malformed row without losing others.
    return dict(draft_sha256=meta['draft_sha256'], export_sha256=meta['export_sha256'],
                reviews=rows + [r for r in previous['reviews'] if r['id'] in carry],
                carried_from=dict(meta['review_base'], ids=sorted(carry)))
