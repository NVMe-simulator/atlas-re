"""Ranked leads and resumable evidence traces for subsystem analysis."""
import re
from functools import partial

from .backend import rpc
from ..common import SUBSYSTEMS, read_json, write_json
from ..dossier.evidence import covered, intervals, parse_ref
from ..model import proof, require
from .state import current
from .survey import observations
from ..dossier.pseudocode import logic_issues

PILOTS = ('gc', 'host_and_cache')
SECTIONS = (*SUBSYSTEMS, 'other')
FIRST_FAMILIES = 6
QUESTIONS = {
    'gc': 'Проследи индекс от чтения и условия выбора до вызывающей функции или изменения записи. Где обрывается проверенный путь?',
    'host_and_cache': 'Проследи команду или буфер до заполнения ответа, изменения состояния либо завершения ожидания. Какое условие управляет этим путём?',
}


def ledger_path(work, name):
    return work / f'candidate-queue-{name}.json'


def seed_family(row):
    # Reserve seed slots for distinct evidence, e.g. one template user and
    # one dispatcher before inspecting six functions using the same template.
    for prefix in ('data marker ', 'possible opcode slot ', 'function pointer table ', 'paired conditional', 'command 0xe'):
        key = next((r for r in row['reasons'] if r.startswith(prefix)), None)
        if key:
            return row['module'], key
    return row['module'], tuple(row['reasons'])


def seed(work, modules, name, budget=None, *, scan=None, compact=False, opened=()):
    if scan is None:
        scan = partial(rpc, work / 'session.json', 'candidate_scan')
    compact = compact or budget is not None
    rows = []
    inventory = work / 'inventory.json'
    inv = read_json(inventory) if inventory.is_file() else {}
    hints = list(inv.get('subsystems', {}).get(name, []))
    if name == 'other':
        hints.extend(inv.get('other_candidates', []))
        from .pass_result import other_candidates
        hints.extend(other_candidates(work))
    hints.extend(dict(module=r['module'], address=r['address'], reason=r['observation'])
                 for r in observations(work).values() if name in r['sections'])
    for module in modules:
        module_hints = [h for h in hints if isinstance(h, dict) and h.get('module') == module
                        and isinstance(h.get('address'), str)
                        and re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', h['address'])]
        matches = scan(module=module, subsystem=name, hints=module_hints)
        rows.extend(dict(r, module=module, depth=0) for r in matches if (module, r['address']) not in opened)
    rows.sort(key=lambda r: (-r['score'], not any(reason.startswith('possible opcode slot ')
                                                  for reason in r['reasons']),
                             r['module'], int(r['address'], 16)))
    selected = []
    families = set()
    for row in rows:
        family = seed_family(row)
        if family not in families:
            selected.append(row)
            families.add(family)
            if len(selected) == FIRST_FAMILIES:
                break
    if compact and name not in PILOTS:
        # Reserve space for inventory and for an unexplained neighborhood,
        # then distribute the remaining openings across modules and groups.
        selected = []
        for prefix in (('inventory:', 'residual neighborhood ') if name == 'other' else ('inventory:',)):
            row = next((r for r in rows if any(reason.startswith(prefix) for reason in r['reasons'])), None)
            if row and row not in selected:
                selected.append(row)
        while len(selected) < lead_count(budget):
            modules_seen = {r['module'] for r in selected}
            neighborhoods = {(r['module'], r.get('neighborhood', r['address'])) for r in selected}
            families_seen = {seed_family(r) for r in selected}
            row = min((r for r in rows if r not in selected), default=None,
                      key=lambda r: (r['module'] in modules_seen, seed_family(r) in families_seen,
                                     (r['module'], r.get('neighborhood', r['address'])) in neighborhoods))
            if row is None:
                break
            selected.append(row)
    tail = [] if compact else [row for row in rows if row not in selected]
    if budget is not None:
        selected = selected[:budget]
    return dict(subsystem=name, trace_contract=2, visited_roots=[], completed=[],
                pending=selected + tail, frontier=[], traces=[], budget=budget, compact=compact)


def lead_count(remaining):
    return FIRST_FAMILIES if remaining is None else min(remaining, FIRST_FAMILIES)


def ranked_leads(work, modules, name, remaining, opened, *, scan=None):
    count = lead_count(remaining)
    if not count:
        return []
    return seed(work, modules, name, count, opened=opened, scan=scan)['pending']


def compact_queue(queue):
    return queue.get('compact') or queue.get('budget') is not None


def restore_frontier(queue):
    """Old READY runs left eligible work outside pending, sometimes with a stale closed flag."""
    seen = {(r['module'], r['address']) for r in queue['completed']}
    pending = []
    for row in queue['pending'] + queue['frontier']:
        key = row['module'], row['address']
        if key not in seen:
            pending.append(row)
            seen.add(key)
    queue['pending'] = pending
    queue['frontier'] = []


def stop_reason(queue):
    if queue.get('budget') and len(queue['traces']) >= queue['budget']:
        return 'budget'
    if not queue['pending'] and not queue['frontier']:
        return 'budget' if queue.get('deferred_count') else 'exhausted'


def task(queue):
    reason = stop_reason(queue)
    if reason:
        return dict(status='SYNTHESIZE', reason=reason)
    candidate = queue['pending'][0]
    parent = candidate.get('parent')
    context = next((t for t in queue['traces'] if (t['module'], t['address']) ==
                    (candidate['module'], parent)), None)
    reasons = ', '.join(candidate['reasons'])
    question = f"{candidate['module']} {candidate['address']} ({reasons}). "
    detail = QUESTIONS.get(queue['subsystem']) or (
        'Проверь назначение по источнику данных, условию и результату. Область поиска: '
        + SUBSYSTEMS.get(queue['subsystem'], 'дополнительные механизмы вне восьми подсистем'))
    if 'ATA IDENTIFY LAYOUT' in reasons:
        detail = 'Куда копируется предполагаемый шаблон и какие поля результата изменяет код?'
    elif 'possible opcode slot' in reasons:
        detail = 'Проверь связь слота с функцией. Кому обработчик передаёт управление и при каком условии возвращается?'
    elif 'paired conditional' in reasons:
        detail = 'Какие два значения меняет одно условие внутри цикла? Проследи возвращённое значение у вызывающей функции.'
    if parent:
        question += f"Как значение из предыдущего наблюдения связано с {parent}? "
    return dict(status='TRACE', candidate=candidate, question=question + detail,
                previous_trace=context, open_path=queue.get('open_paths', {}).get(
                    f"{candidate['module']}:{candidate.get('root', candidate['address'])}"))


def gc_effect_checked(work, queue, candidate, goal, effect):
    anchor = parse_ref(effect)
    lines = (work / 'evidence' / anchor[1]).read_text().splitlines()
    pcs = {line.partition(':')[0] for line in lines[int(anchor[2])-1:int(anchor[3] or anchor[2])]}
    stores = [reason.partition(': ')[2].split() for table in goal['tables'] for reason in candidate['reasons']
              if reason.startswith('store sites for ' + table + ': ')]
    if not any(pcs.intersection(sites) for sites in stores):
        return False
    callers = {r.split()[-1] for r in candidate['reasons'] if r.startswith('also called by ')}
    return any(p['address'] in callers for row, trace in zip(queue['completed'], queue['traces'])
               if row['module'] == candidate['module'] and row.get('root', row['address']) == candidate['root']
               and trace['verdict'] == 'relevant' for p in trace['proofs'])


def add_trace(work, queue, trace):
    if trace in queue['traces']:
        return
    require(not stop_reason(queue), 'trace pass closed')
    c = queue['pending'][0]
    name = queue['subsystem']
    require(set(trace) - {'effect_evidence', 'logic'} == {'module', 'address', 'verdict', 'summary', 'last_link', 'proofs',
                           'shared_tables', 'follow_ups'}, 'trace fields')
    require((trace['module'], trace['address']) == (c['module'], c['address']), 'not current candidate')
    require(trace['verdict'] in ('relevant', 'not_relevant', 'inconclusive'), 'trace verdict')
    for key in ('summary', 'last_link'):
        require(isinstance(trace[key], str) and trace[key].strip(), 'missing ' + key)
    audit = read_json(work / 'search-audit.json')
    opened = {e['opened_address'] for e in audit['calls'] if e['pass'] == name and
              e['module'] == c['module'] and e.get('opened_address')}
    require(c['address'] in opened, 'open current candidate in this pass')
    require(isinstance(trace['proofs'], list) and trace['proofs'], 'trace needs ASM')
    witnessed = set()
    for p in trace['proofs']:
        proof(p)
        addr = hex(int(p['address'], 0))
        require(p['module'] == c['module'] and addr in opened, 'proof requires opened function entry')
        for ref in p['evidence']:
            match = parse_ref(ref)
            stem = f"{c['module']}_fn_{addr[2:]}"
            require(match[1].rsplit('.', 1)[0] == stem, 'proof cites another function')
            lines = (work / 'evidence' / match[1]).read_text().splitlines()
            if match[2]:
                require(int(match[2]) <= int(match[3] or match[2]) <= len(lines), 'invalid evidence range')
        witnessed.add(addr)
    require(c['address'] in witnessed, 'missing candidate proof')
    for key in ('shared_tables', 'follow_ups'):
        require(isinstance(trace[key], list) and all(isinstance(a, str) and a == hex(int(a, 0))
                for a in trace[key]), 'expected canonical hex addresses in ' + key)
    if queue.get('trace_contract') == 2 and trace['verdict'] == 'relevant':
        require('logic' in trace, 'Сохрани в logic локальную операцию по ASM текущей трассы.')
    if 'logic' in trace:
        require(isinstance(trace['logic'], str), 'trace logic must be a C fragment')
        refs = {r for p in trace['proofs'] for r in p['evidence'] if '.asm#' in r}
        errors = logic_issues(trace['logic'], refs, evidence_dir=work / 'evidence')
        require(not errors, ' '.join(errors))
    effect = trace.get('effect_evidence')
    if effect is not None:
        require(trace['verdict'] == 'relevant' and isinstance(effect, str) and '.asm#' in effect
                and any(effect in p['evidence'] and p['address'] == c['address'] for p in trace['proofs']),
                'effect needs candidate ASM')
    edges = rpc(work / 'session.json', 'candidate_scan', subsystem=name, module=c['module'],
                address=c['address'], tables=trace['shared_tables'],
                **({'follow_ups': list(set(trace['follow_ups']) | (witnessed - {c['address']}))}
                   if compact_queue(queue) else {}))
    require(witnessed - {c['address']} <= edges.keys(), 'proof function lacks a candidate edge')
    require(set(trace['follow_ups']) <= edges.keys(), 'follow-up lacks call or shared-data edge')
    queue['completed'].append(queue['pending'].pop(0))
    queue['traces'].append(trace)
    if c['depth'] == 0:
        queue['visited_roots'].append([c['module'], c['address']])
    visited = {t['address'] for t in queue['traces'] if t['module'] == c['module']}
    finished = bool(effect and not set(trace['follow_ups']) - visited)
    branch = f"{c['module']}:{c.get('root', c['address'])}"
    goals = queue.setdefault('open_paths', {})
    if not c['depth'] and trace['verdict'] != 'not_relevant':
        if name == 'gc' and 'paired conditional register updates' in c['reasons']:
            goals[branch] = dict(question='Где изменяется запись выбранной таблицы?', tables=trace['shared_tables'][:1])
        if name == 'host_and_cache' and any(r.startswith(('possible opcode slot 0xe7 ', 'possible opcode slot 0xea '))
                                             for r in c['reasons']):
            goals[branch] = dict(question='Какое условие или ожидание в обработчике управляет завершением команды?')
    goal = goals.get(branch)
    if goal:
        if name == 'gc' and finished:
            finished = gc_effect_checked(work, queue, c, goal, effect)
        elif name == 'host_and_cache':
            finished = bool(finished and c['depth'] and 'callee with conditional read loop' in c['reasons'])
        if finished:
            del goals[branch]
    if trace['verdict'] == 'not_relevant' and not trace['follow_ups']:
        return
    extend_path(queue, c, trace, edges, finished)


def extend_path(queue, c, trace, edges, finished):
    if finished or (queue.get('budget') and c['depth'] >= 4):
        return
    compact = compact_queue(queue)
    visited = {t['address'] for t in queue['traces'] if t['module'] == c['module']}
    # A caller requested by the trace can also call a consumer of the same
    # table. Keep that independently indexed continuation beside the caller.
    caller_links = {'also called by ' + addr for addr in trace['follow_ups']}
    related = {addr for addr, reasons in edges.items() if caller_links.intersection(reasons)}
    stores = ['store address uses ' + address for address in trace['shared_tables']]
    def store_priority(addr):
        return next((i for i, why in enumerate(stores) if why in edges[addr]), len(stores))

    # A trace may nominate a consumer other than the caller. Reserve the
    # strongest indexed writer and its common caller as a connected pair.
    pair = []
    writers = [a for a in edges if store_priority(a) < len(stores)]
    if queue['subsystem'] == 'gc' and writers:
        def writer_rank(addr):
            t = trace['shared_tables'][store_priority(addr)]
            return (store_priority(addr), 'increments and decrements stored at ' + t not in edges[addr],
                    addr not in related)
        writers.sort(key=lambda a: (writer_rank(a), int(a, 16)))
        writer = writers[0]
        callers = [r.split()[-1] for r in edges[writer] if r.startswith('also called by ')]
        callers = [a for a in callers if 'callers' in edges.get(a, [])]
        if callers:
            caller = min(callers, key=lambda a: (a not in trace['follow_ups'], int(a, 16)))
            pair.append(caller)
        pair.append(writer)
        if callers:
            # Siblings with the same access pattern can be alternative branches.
            tied = [a for a in writers[1:] if writer_rank(a) == writer_rank(writer)
                    and 'also called by ' + caller in edges[a]]
            pair.extend(tied[:1])

    def priority(a):
        why = edges[a]
        fan_in = next((int(r.split()[3]) for r in why if r.startswith('callee used by ')), 0)
        return (pair.index(a) if a in pair else len(pair), a not in trace['follow_ups'],
                a not in related, 'callee with conditional read loop' not in why,
                'conditional call site' not in why,
                'conditional callee with further calls' not in why,
                store_priority(a), -len(why), 'callers' not in why, fan_in, int(a, 16))

    ordered = sorted(edges.keys() - visited, key=priority)
    additions = []
    root = c.get('root', c['address'])
    scheduled = {(r['module'], r['address']): r for r in queue['pending']}
    # A heavily shared buffer can produce dozens of siblings. Keep the two
    # strongest inferred siblings alongside explicitly requested continuations.
    siblings = [addr for addr in ordered if addr in related]
    if compact:
        siblings = siblings[:2]
    preferred = set(pair) | set(siblings) | set(trace['follow_ups'])
    if not preferred and trace['verdict'] == 'relevant' and not finished:
        preferred.update(ordered[:1])
    if compact and c['depth'] >= 4:
        # Longer paths in an adaptive pass continue through nominated, checked edges.
        preferred.intersection_update(trace['follow_ups'])
    promoted = set()
    later = []
    many_callers = sum('callers' in reasons for reasons in edges.values()) > 12
    for addr in ordered:
        if many_callers and edges[addr] == ['callers'] and addr not in trace['follow_ups']:
            continue
        if compact and addr not in preferred:
            continue
        if trace['verdict'] == 'not_relevant' and addr not in preferred:
            continue
        row = dict(module=c['module'], address=addr, reasons=edges[addr], depth=c['depth'] + 1,
                   parent=c['address'], root=root)
        key = (c['module'], addr)
        if addr in preferred:
            # Keep independent host families in the seed rotation. A common helper
            # or buffer can make an opcode handler look like a peer of IDENTIFY.
            if queue['subsystem'] == 'host_and_cache' and key in scheduled and not scheduled[key]['depth']:
                continue
            additions.append(row)
            promoted.add(key)
        elif key not in scheduled:
            later.append(row)
    queue['pending'] = [r for r in queue['pending'] if (r['module'], r['address']) not in promoted]
    queue['pending'].extend(later)
    # Resolve siblings linked by a shared table and a common caller before
    # descending another level into a general-purpose helper.
    at = 0
    if c['depth']:
        while at < len(queue['pending']) and any(
                reason.startswith('also called by ') for reason in queue['pending'][at]['reasons']):
            at += 1
    queue['pending'][at:at] = additions
    # Interleave the second host family early; all deferred paths remain eligible.
    if queue['subsystem'] == 'host_and_cache' and len(queue['visited_roots']) == 1 and c['depth']:
        second = next((r for r in queue['pending'] if not r['depth']), None)
        if second:
            queue['pending'].remove(second)
            queue['pending'].insert(0, second)
    if queue.get('budget'):
        room = max(0, queue['budget'] - len(queue['traces']))
        queue['deferred_count'] = queue.get('deferred_count', 0) + max(0, len(queue['pending']) - room)
        roots = [r for r in queue['pending'] if not r['depth']][:room]
        slots = room - len(roots)
        kept = []
        for row in queue['pending']:
            if not row['depth']:
                if row in roots:
                    kept.append(row)
            elif slots:
                kept.append(row)
                slots -= 1
        queue['pending'] = kept



def append_survey_candidates(work, queue):
    if compact_queue(queue):
        return
    # A later inventory pass may recognize code created during tracing.
    known = {(r['module'], r['address']) for r in queue['completed'] + queue['pending']}
    for r in observations(work).values():
        if queue['subsystem'] in r['sections'] and (r['module'], r['address']) not in known:
            queue['pending'].append(dict(module=r['module'], address=r['address'], depth=0, score=0,
                                         reasons=['inventory: ' + r['observation']]))


def command(pointer, name, action, trace_file=None, offset=0, limit=12):
    work, meta = current(pointer)
    require(name in SECTIONS and meta['phase'] == 'READY', 'candidate pass requires READY and known subsystem')
    path = ledger_path(work, name)
    if not path.exists():
        require(action == 'next-candidate', 'initialize with next-candidate')
        compact = meta.get('bounded_passes') and not (meta.get('candidate_passes') or meta.get('full_survey'))
        queue = seed(work, meta['modules'], name, meta.get('function_budget'), compact=compact)
        write_json(path, queue)
    else:
        queue = read_json(path)
        old_count = len(queue['pending'])
        legacy = bool(queue['frontier']) or queue.get('trace_contract') != 2
        restore_frontier(queue)
        queue['trace_contract'] = 2
        append_survey_candidates(work, queue)
        if action == 'next-candidate' and (legacy or len(queue['pending']) != old_count):
            write_json(path, queue)
    if action == 'amend-trace':
        amend_trace(work, queue, read_json(trace_file))
        write_json(path, queue)
    if action == 'record-trace':
        add_trace(work, queue, read_json(trace_file))
        write_json(path, queue)
    result = task(queue)
    if action == 'synthesize':
        require(result['status'] == 'SYNTHESIZE', 'open candidate remains')
        require(offset >= 0 and limit > 0 and offset <= len(queue['traces']), 'invalid synthesis page')
        stop = offset + limit
        total = len(queue['traces'])
        result.update(subsystem=name, traces=queue['traces'][offset:stop], paths=queue['completed'][offset:stop],
                      total=total, next_offset=stop if stop < total else None,
                      open_paths=queue.get('open_paths', {}), frontier=[], frontier_count=0)
    return dict(result, inspected=len(queue['traces']), remaining=len(queue['pending']), ledger=str(path))


def amend_trace(work, queue, update):
    """Append checked ASM ranges to an existing proof without moving the queue."""
    require(set(update) == {'module', 'address', 'proof_index', 'evidence'}, 'amendment fields')
    trace = next((t for t in queue['traces'] if (t['module'], t['address']) ==
                  (update['module'], update['address'])), None)
    idx = update['proof_index']
    require(trace is not None and type(idx) is int and 0 <= idx < len(trace['proofs']), 'unknown trace proof')
    p = trace['proofs'][idx]
    expected = f"{p['module']}_fn_{int(p['address'], 0):x}.asm"
    lines = (work / 'evidence' / expected).read_text().splitlines()
    require(isinstance(update['evidence'], list) and update['evidence'], 'expected ASM references')
    for ref in update['evidence']:
        m = parse_ref(ref)
        require(m[1] == expected and 1 <= int(m[2]) <= int(m[3] or m[2]) <= len(lines),
                'invalid amendment range or function')
        if ref not in p['evidence']:
            p['evidence'].append(ref)


def coverage(work, meta, name, report, *, allow_limited=False):
    path = ledger_path(work, name)
    if not path.is_file():
        if meta.get('candidate_passes'):
            return allow_limited, 'Очередь кандидатов ещё не построена.'
        return None
    q = read_json(path)
    restore_frontier(q)
    append_survey_candidates(work, q)
    remaining = q['pending']
    reason = stop_reason(q)
    if not reason and not allow_limited and not meta.get('bounded_passes'):
        return False, 'Остался обязательный кандидат ' + q['pending'][0]['module'] + ' literal(' + q['pending'][0]['address'] + ').'
    if not reason:
        reason = 'limited'
    units = report['findings'] if name == 'other' else [report]
    units = [*units, *report.get('mechanisms', [])]
    used = {ref for unit in units for p in unit['proofs'] for ref in p['evidence'] if '.asm#' in ref}
    revision = meta.get('revision_count')
    withdrawn = set()
    if revision:
        remarks = read_json(work / 'revision-notes.json')['remarks']
        rejected = {r['id'] for r in remarks if r['status'] == 'reject'}
        if name == 'other' or any(key.startswith(name + '.mechanism.') for key in rejected):
            old = read_json(work / 'draft-frozen.json').get(name, {})
            for field, part in [('findings', 'finding'), ('mechanisms', 'mechanism')]:
                withdrawn.update(r for f in old.get(field, []) if name + '.' + part + '.' + f['id'] in rejected
                                 for p in f['proofs'] for r in p['evidence'])
    else:
        rejected = set()
        traced = {ref for t in q['traces'] for p in t['proofs'] for ref in p['evidence']}
        ranges = intervals(traced)
        if any(not covered(ref, ranges) for ref in used):
            return False, 'Ссылка ASM в отчёте отсутствует в трассировках.'
    for t in q['traces']:
        if t['verdict'] != 'relevant':
            continue
        anchors = {r for p in t['proofs'] if int(p['address'], 0) == int(t['address'], 0)
                   for r in p['evidence'] if '.asm#' in r}
        if name in rejected or anchors.intersection(withdrawn):
            continue
        used_ranges = intervals(used)
        retained = any(max(lo, other_lo, 2) <= min(hi, other_hi)
                       for file, spans in intervals(anchors).items() for lo, hi in spans
                       for other_lo, other_hi in used_ranges.get(file, []))
        if not retained:
            return False, 'В синтезе пропущено ASM-наблюдение для literal(' + t['address'] + ').'
    if reason == 'budget' or remaining or q.get('open_paths') or (not q['traces'] and not meta.get('full_survey')):
        sample = ', '.join(r['module'] + ' literal(' + r['address'] + ')' for r in remaining[:6])
        return True, (f"Остановка ({reason}). Проверено путей: {len(q['traces'])}. В очереди: {len(remaining)}. Отложено по бюджету: {q.get('deferred_count', 0)}. "
                      + (sample if remaining else '') + ' ' + ' '.join(
                          g['question'] for g in q.get('open_paths', {}).values())).strip()
    return True, ''
