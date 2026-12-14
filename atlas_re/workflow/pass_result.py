"""Store a role response once and derive cross-pass notes from the current draft."""
import copy
import re

from ..common import SUBSYSTEMS, canonical, digest, read_json, write_json
from ..dossier.evidence import parse_ref
from ..model import report, require
from .state import current


def _amend(work, section, request):
    """Apply small corrections to an immutable receipt from this pass."""
    checksum = request.get('amend_sha256')
    edits = request.get('changes')
    require(set(request) == {'amend_sha256', 'changes'} and isinstance(checksum, str)
            and re.fullmatch('[a-f0-9]{64}', checksum) and isinstance(edits, list) and edits,
            'expected amend_sha256 and a nonempty changes list')
    path = work/'role-results'/f'{section}-{checksum}.json'
    require(path.is_file() and not path.is_symlink(), 'unknown staged response for this section')
    report = read_json(path)
    require(digest(canonical(report)) == checksum, 'staged response changed')
    for edit in edits:
        require(isinstance(edit, dict) and set(edit) == {'path','value'} and
                isinstance(edit['path'], list) and edit['path'], 'each change needs path and value')
        node = report
        for i, key in enumerate(edit['path']):
            last = i == len(edit['path'])-1
            if isinstance(node, list) and key == '-' and last:
                node.append(edit['value'])
                break
            require((isinstance(node, dict) and isinstance(key, str) and (last or key in node))
                    or (isinstance(node, list) and type(key) is int and 0 <= key < len(node)),
                    'invalid field path in staged response')
            if last:
                node[key] = edit['value']
            else:
                node = node[key]
    return report


def _receipt(work, section, report):
    checksum = digest(canonical(report))
    path = work / 'role-results' / f'{section}-{checksum}.json'
    write_json(path, report)
    return dict(section=section, result=str(path), sha256=checksum)


def revision_input(work, section):
    """Derive a fresh, editable response from the current validated draft."""
    require(section in (*SUBSYSTEMS, 'other'), 'expected a subsystem')
    remarks = [r for r in read_json(work / 'revision-notes.json')['remarks']
               if section in (r['id'].split('.')[0], r.get('target_subsystem'))]
    unit = read_json(work / 'draft.json').get(section)
    if unit and 'primary_mechanism' in unit:
        # checked_section reconstructs both fields. Leaving the copies here
        # would require the author to make the same C correction twice.
        unit.pop('logic', None)
        unit.pop('proofs', None)
    return unit, remarks


def revision_handoff(work, section):
    unit, remarks = revision_input(work, section)
    result = dict(remarks=remarks)
    if unit and remarks:
        receipt = _receipt(work, section, unit)
        result['revision'] = dict(amend_sha256=receipt['sha256'], ids=[r['id'] for r in remarks])
    return result


def stage_report(work, section, report):
    require(section in (*SUBSYSTEMS, 'inventory', 'other') and isinstance(report, dict),
            'expected a JSON object for inventory or a subsystem')
    if 'amend_sha256' in report:
        report = _amend(work, section, report)
    receipt = _receipt(work, section, report)
    unit, issue = check_response(section, report, read_json(work / 'meta.json')['modules'])
    if not issue and section != 'inventory':
        from ..dossier.evidence import address_issues, live_citation_issues
        from ..dossier.pseudocode import section_issues
        reading_hints = {}
        checks = dict(logic=section_issues(section, unit, work / 'evidence', reading_hints=reading_hints),
                      addresses=address_issues(work, {section: unit}),
                      citations=live_citation_issues(unit, work / 'evidence'))
        if details := {key: errors for key, errors in checks.items() if errors}:
            issue = dict(status='REFINEMENT_REQUIRED', subsystem=section, details=details)
        elif reading_hints:
            receipt['reading_hints'] = reading_hints
    return dict(receipt, **(issue or {'status': 'STAGED'}))


def check_leads(rows, modules):
    require(isinstance(rows, list) and all(
        isinstance(row, dict) and row.get('module') in modules and
        isinstance(row.get('address'), str) and re.fullmatch(r'0x[0-9a-fA-F]+', row['address']) and
        isinstance(row.get('reason'), str) and row['reason'].strip() for row in rows),
        'each lead needs a module, address and reason')


def other_candidates(work, draft=None):
    legacy = work / 'other_candidates.json'
    rows = read_json(legacy) if legacy.is_file() else []
    if draft is None:
        path = work / 'draft.json'
        draft = read_json(path) if path.is_file() else {}
    seen = set()
    result = []
    for row in [*rows, *(r for unit in draft.values() if isinstance(unit, dict) for r in unit.get('other_findings', []))]:
        signature = canonical(row)
        if signature not in seen:
            result.append(row)
            seen.add(signature)
    return result


def handoff(work, name):
    path = work / 'draft.json'
    if not path.is_file():
        return {}
    draft = read_json(path)
    result = {}
    for section, unit in draft.items():
        if section == name or not isinstance(unit, dict):
            continue
        observations = []
        for item in [*unit.get('mechanisms', []), *unit.get('findings', []), unit]:
            proofs = item.get('proofs', []) if isinstance(item, dict) else []
            if not proofs:
                continue
            proof = proofs[0]
            if not isinstance(proof, dict) or not {'module', 'address', 'claim', 'evidence'} <= proof.keys():
                continue
            refs = [ref for ref in proof['evidence'] if isinstance(ref, str) and '.asm#' in ref]
            if not refs:
                continue
            if item is unit and any(row['asm'] == refs[0] and row['observation'] == proof['claim']
                                    for row in observations):
                continue
            row = dict(module=proof['module'], address=proof['address'], observation=proof['claim'], asm=refs[0])
            if 'id' in item:
                row.update(id=item['id'], title=item.get('title'))
            if 'consumer' in item:
                row['consumer'] = item['consumer']
            observations.append(row)
        if observations:
            result[section] = observations
    data = dict(observations=result)
    if name == 'other':
        data['other_candidates'] = other_candidates(work, draft)
    return data


def checked_inventory(response, modules):
    require(isinstance(response, dict) and set(response) ==
            {'subsystems', 'other_candidates', 'map_warnings', 'unknowns'}, 'inventory fields')
    sections = response['subsystems']
    require(isinstance(sections, dict) and sections.keys() == SUBSYSTEMS.keys(), 'inventory subsystem names')
    for rows in (*sections.values(), response['other_candidates']):
        check_leads(rows, modules)
    for key in ('map_warnings', 'unknowns'):
        require(isinstance(response[key], list) and all(isinstance(s, str) for s in response[key]),
                'inventory ' + key + ' must be a list of strings')
    return response


def checked_section(name, response, modules):
    require(name in (*SUBSYSTEMS, 'other') and isinstance(response, dict), 'expected a subsystem report object')
    unit = copy.deepcopy(response)
    for key in ('mechanisms', 'findings', 'structs'):
        values = unit.get(key, [])
        require(isinstance(values, list) and all(isinstance(item, dict) for item in values),
                key + ' must be a list of objects')
    owners = (unit, *unit.get('mechanisms', []), *unit.get('findings', []), *unit.get('structs', []))
    for owner in owners:
        for item in (*owner.get('proofs', []), *owner.get('hypotheses', []),
                     *owner.get('fields', []), *owner.get('constants', [])):
            if isinstance(item, dict) and isinstance(item.get('evidence'), str):
                parse_ref(item['evidence'])
                item['evidence'] = [item['evidence']]
    suggestions = unit.pop('other_findings', [])
    check_leads(suggestions, modules)
    primary = unit.get('primary_mechanism')
    if primary is not None:
        require(name != 'other' and isinstance(primary, str), 'primary_mechanism needs a subsystem mechanism ID')
        selected = next((row for row in unit.get('mechanisms', []) if row.get('id') == primary), None)
        require(selected is not None, 'primary_mechanism missing from mechanisms')
        for field in ('logic', 'proofs'):
            require(field not in unit or unit[field] == selected[field], 'conflicting primary_mechanism ' + field)
            unit[field] = selected[field]
    findings = unit.get('findings', []) if name == 'other' else [unit]
    if not unit.get('mechanisms') and any(item.get('proofs') and item.get('logic', '').strip() for item in findings):
        raise ValueError('mechanisms: опиши наблюдаемый переход отдельно. Через primary_mechanism можно сослаться на его C и ASM.')
    report(name, unit)
    if suggestions:
        unit['other_findings'] = suggestions
    return unit


def check_response(name, response, modules):
    try:
        unit = checked_inventory(response, modules) if name == 'inventory' else checked_section(name, response, modules)
        return unit, None
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        return None, dict(status='REFINEMENT_REQUIRED', subsystem=name, details={'report': str(exc)})


def record_pass(pointer, name, response):
    from ..flow import check_pass

    work, meta = current(pointer)
    require(meta['phase'] == 'READY', 'record-pass requires READY')
    unit, issue = check_response(name, response, meta['modules'])
    if issue:
        return issue
    if name == 'inventory':
        write_json(work / 'inventory.json', unit)
        return dict(status='OK', subsystem=name, leads=sum(len(rows) for rows in unit['subsystems'].values()),
                    other_candidates=len(unit['other_candidates']))
    path = work / 'draft.json'
    draft = read_json(path) if path.is_file() else {}
    draft[name] = unit
    write_json(path, draft)
    return check_pass(pointer, name)
