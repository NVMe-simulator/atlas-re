"""Evaluate the worker's recorded search coverage before freezing a draft."""

SEARCH_METHODS = {'search_scalars', 'search_bytes'}


def opened_in_pass(events, name):
    return {(e['module'], e['opened_address']) for e in events
            if e.get('pass') == name and e.get('opened_address')}


def function_limit(meta, name):
    return meta.get('revision_function_limits', {}).get(name, meta.get('function_budget'))


def remaining_openings(limit, opened):
    return None if limit is None else max(0, limit - len(opened))


def _query(event):
    return (event['method'], event['module'], event.get('query'),
            event.get('compare_only', False), event.get('group_by_function', False))


def _incomplete_queries(events):
    pages = {}
    for event in events:
        if event['method'] in SEARCH_METHODS:
            pages.setdefault(_query(event), []).append(event)

    pending = {}
    for key, rows in pages.items():
        total = max(row['page_total'] for row in rows)
        end = 0
        for row in sorted(rows, key=lambda row: row['offset']):
            if row['offset'] > end:
                break
            end = max(end, row['offset'] + row['returned'])
        capped = any(row.get('capped') for row in rows)
        if end < total or capped:
            method, module, query, compare_only, grouped = key
            pending[key] = dict(method=method, module=module, query=query,
                                compare_only=compare_only, group_by_function=grouped,
                                covered_from_start=end, page_total=total, capped=capped)

    def has_complete_filtered_query(key):
        return (key[0] == 'search_scalars' and not key[3]
                and any(k[:3] == key[:3] and k[3] and k not in pending for k in pages))

    return [detail for key, detail in pending.items() if not has_complete_filtered_query(key)]


def evaluate_search_depth(draft, audit, inventory, *, include_other=False):
    """Return concrete gaps for negative findings on nontrivial inputs."""
    counts = audit.get('function_counts', {})
    if max(counts.values(), default=0) < 32:
        return {}
    calls = [e for e in audit['calls'] if 'error' not in e]
    opened = {(e['module'], e['opened_address']) for e in calls if e.get('opened_address')}
    flagged = {}
    for name, result in draft.items():
        if (name == 'other' and not include_other) or result['status'] != 'not_found':
            continue
        candidates = (inventory.get('other_candidates', []) if name == 'other' else
                      inventory.get('subsystems', {}).get(name, []))
        if candidates and all(c['module'] in counts and counts[c['module']] < 32 for c in candidates):
            continue
        events = [e for e in calls if e['pass'] == name]
        pass_opened = {f"{e['module']}:{e['opened_address']}" for e in events if e.get('opened_address')}
        xrefs = sum(e['method'] in {'xrefs', 'xrefs_from'} or
                    (e['method'] in ('access_sites','object_paths') and bool(e.get('returned'))) for e in events)
        missing = sorted({f"{c['module']}:{hex(int(c['address'], 0))}" for c in candidates
                          if (c['module'], hex(int(c['address'], 0))) not in opened})
        incomplete = _incomplete_queries(events)
        reasons = []
        if not pass_opened:
            reasons.append('no_functions_opened')
        elif not xrefs and (len(pass_opened) == 1 or not (result.get('proofs') or result.get('mechanisms'))):
            reasons.append('untraced_candidate')
        if missing:
            reasons.append('unopened_inventory_candidates')
        if incomplete:
            reasons.append('truncated_search')
        if reasons:
            flagged[name] = dict(reasons=reasons, truncated_queries=incomplete[:8],
                                 unopened_inventory=missing[:12], opened_in_pass=sorted(pass_opened)[:12],
                                 functions_opened=len(pass_opened), xrefs_in_pass=xrefs)
    return flagged


def limited_summary(details):
    summary = (f"Поиск ограничен: открыто функций — {details['functions_opened']}, "
               f"запросов перекрёстных ссылок — {details['xrefs_in_pass']}.")
    if details['unopened_inventory']:
        candidates = (f'{mid} literal({address})' for mid, address in
                      (candidate.split(':', 1) for candidate in details['unopened_inventory']))
        summary += ' Остались кандидаты: ' + ', '.join(candidates) + '.'
    if details['truncated_queries']:
        queries = (f"{q['module']} число {int(q['query'], 0)}" if q['method'] == 'search_scalars'
                   else f"{q['module']} байты {q['query'][:32]}"
                   for q in details['truncated_queries'])
        summary += ' Просмотрены частично: ' + ', '.join(queries) + '.'
    return summary
