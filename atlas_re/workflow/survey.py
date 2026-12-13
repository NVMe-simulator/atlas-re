"""Resumable first reading of every function recognized in the loaded modules."""
from collections import defaultdict

from .backend import rpc
from ..common import SUBSYSTEMS, read_json, write_json
from ..dossier.evidence import parse_ref
from ..model import require
from .state import current


def observations(work):
    path = work / 'function-survey.json'
    return read_json(path) if path.is_file() else {}


def function_entries(work, modules):
    return {f"{mid}:{fn['address']}": dict(module=mid, **fn)
            for mid in modules for fn in rpc(work / 'session.json', 'function_entries', module=mid)}


def page(entries, seen, size=8):
    missing = [v for k, v in entries.items() if k not in seen]
    return dict(status='SURVEY' if missing else 'SURVEY_COMPLETE', functions=missing[:size],
                total=len(entries), remaining=len(missing), inspected=len(entries)-len(missing))


def check_read(events, key):
    require(events, 'open function in inventory: ' + key)
    if any('total_lines' not in e for e in events):
        return
    end = 0
    total = events[-1]['total_lines']
    for e in sorted(events, key=lambda e: e['first_line']):
        if e['total_lines'] != total:
            continue
        if e['first_line'] > end + 1:
            break
        end = max(end, total if e['next_offset'] is None else e['next_offset'])
    require(end >= total, f'{key}: продолжи function с offset={end}, всего строк/связей {total}')


def survey(pointer, result=None, size=8):
    work, meta = current(pointer)
    require(meta['phase'] == 'READY', 'survey requires READY')
    require(size > 0, 'page size must be positive')
    entries = function_entries(work, meta['modules'])
    seen = observations(work)
    if result is not None:
        audit = read_json(work / 'search-audit.json')
        opened = defaultdict(list)
        for event in audit['calls']:
            if event.get('pass') == 'inventory' and event.get('opened_address') and 'error' not in event:
                opened[(event['module'], event['opened_address'])].append(event)
        rows = read_json(result)
        require(isinstance(rows, list) and rows, 'expected observations array')
        for row in rows:
            require(isinstance(row, dict) and set(row) == {'module', 'address', 'observation', 'sections', 'evidence'},
                    'expected module, address, observation, sections, evidence')
            mid, addr = row['module'], row['address']
            key = f'{mid}:{addr}'
            require(key in entries, 'not a current function entry: ' + key)
            check_read(opened[(mid, addr)], key)
            require(isinstance(row['observation'], str) and row['observation'].strip(), 'describe observed operation')
            require(isinstance(row['sections'], list) and all(s in (*SUBSYSTEMS, 'other') for s in row['sections']),
                    'sections must list candidate subsystems')
            require(isinstance(row['evidence'], str), 'expected an ASM reference')
            m = parse_ref(row['evidence'])
            require(m[1] == f'{mid}_fn_{addr[2:]}.asm', 'cite ASM of surveyed function')
            lines = (work / 'evidence' / m[1]).read_text().splitlines()
            require(int(m[2]) <= int(m[3] or m[2]) <= len(lines), 'invalid survey ASM range')
            require(key not in seen or seen[key] == row, 'conflicting survey result for ' + key)
            seen[key] = row
        write_json(work / 'function-survey.json', seen)
    return page(entries, seen, size)
