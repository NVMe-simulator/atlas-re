"""Published records of individual, independently reviewed storage operations."""
import re

from ..common import SUBSYSTEMS, read_json
from .evidence import check_ref
from ..model import mechanism, require
from .pseudocode import logic_issues


def mechanism_document(reports):
    rows = []
    for name in (*SUBSYSTEMS, 'other'):
        for unit in reports.get(name, {}).get('mechanisms', []):
            proofs = [dict(p, evidence=['evidence/' + ref for ref in p['evidence']]) for p in unit['proofs']]
            rows.append(dict(unit, claim_id=name + '.mechanism.' + unit['id'], subsystem=name, proofs=proofs,
                             behavioral_test='not_run_by_atlas'))
    return {'schema_version': 1, 'mechanisms': rows}


def chapter_link(name, ids, primary=None):
    prefix = '' if name == 'other' else '../'
    link = f'[Локальные механизмы]({prefix}mechanisms.json) — ' + ', '.join(f'`{key}`' for key in ids) + '.'
    return link + f' C-фрагмент раздела — `{primary}`.' if primary else link


def primary_in_chapter(text):
    match = re.search(r'^\[Локальные механизмы\]\([^\n)]+\)[^\n]+? C-фрагмент раздела — `(\w+)`\.$', text, re.M)
    return match[1] if match else None


def _validate_record(row, export, types, folder):
    # Validate exactly the same fields that the author and reviewer saw. Only
    # the additional identity, publication metadata and relative paths differ.
    from ..validator import BANNED, HEX, LINK, exists

    unit = dict(row)
    owner = unit.pop('subsystem')
    claim = unit.pop('claim_id')
    require(owner in (*SUBSYSTEMS, 'other') and claim == owner + '.mechanism.' + unit['id'],
            'mechanism claim id does not match subsystem and id')
    require(unit.pop('behavioral_test') == 'not_run_by_atlas', 'unsupported behavioral test result')
    require(isinstance(unit.get('proofs'), list), 'mechanism proofs must be a list')
    proofs = []
    for p in unit['proofs']:
        require(isinstance(p, dict) and isinstance(p.get('evidence'), list)
                and all(isinstance(ref, str) and ref.startswith('evidence/') for ref in p['evidence']),
                'mechanism evidence must be dossier-relative')
        proofs.append(dict(p, evidence=[ref.removeprefix('evidence/') for ref in p['evidence']]))
    unit['proofs'] = proofs
    mechanism(unit)
    cited, anchors = set(), set()
    for p in proofs:
        for ref in p['evidence']:
            filename = check_ref(ref, export)
            entry = export['evidence'][filename]
            fn = export['modules'].get(p['module'], {}).get('functions', {}).get(entry['address'])
            pc = int(p['address'], 16)
            require(entry['module'] == p['module'] and fn and fn['name'] == p['function']
                    and any(lo <= pc < hi for lo, hi in fn['ranges']), 'mechanism proof function/address mismatch')
            cited.add(filename)
            if filename.endswith('.asm'):
                anchors.add(ref)
    errors = logic_issues(unit['logic'], anchors, types, folder)
    require(not errors, ' '.join(errors))

    prose = [unit['title'], unit['guard'], unit['ordering'], *unit['consumer'].values(),
             *unit['inputs'], *unit['state'], *unit['effects'],
             *unit.get('unknowns', []), *(p['claim'] for p in proofs)]
    # Test vectors, widths and C commonly include synthetic masks and operand
    # values outside the image. A module qualifier still asserts a real VA.
    numeric = [unit['logic'], unit['widths'], *unit['example'].values()]
    for text in [*prose, *numeric]:
        require(not any(phrase.lower() in text.lower() for phrase in BANNED), 'mechanism prose style')
        for link in LINK.finditer(text):
            ref = link['path'].split('evidence/', 1)[1].rstrip('`"\'')
            cited.add(check_ref(ref, export))
    for text in prose:
        text = re.sub(r'\b(?:literal|offset)\(0x[0-9a-fA-F]+\)', '', text)
        for match in HEX.finditer(text):
            require(len(exists(export, match[1], int(match[2], 16))) == 1,
                    'absent or ambiguous mechanism address ' + match[0])
    for text in numeric:
        for match in HEX.finditer(text):
            if match[1]:
                require(len(exists(export, match[1], int(match[2], 16))) == 1,
                        'absent mechanism address ' + match[0])
    return owner, unit['id'], cited


def validate_mechanisms(root, export, types, sources=None):
    doc = read_json(root / 'mechanisms.json')
    require(isinstance(doc, dict) and set(doc) == {'schema_version', 'mechanisms'}
            and type(doc['schema_version']) is int and doc['schema_version'] == 1
            and isinstance(doc['mechanisms'], list), 'mechanisms.json schema')
    by_section, cited = {}, set()
    for row in doc['mechanisms']:
        require(isinstance(row, dict), 'mechanism must be an object')
        owner, key, files = _validate_record(row, export, types, root / 'evidence')
        records = by_section.setdefault(owner, {})
        require(key not in records, 'duplicate mechanism claim id')
        records[key] = row
        cited.update(files)
    require('[mechanisms.json](mechanisms.json)' in (root / 'README.md').read_text(encoding='utf-8'),
            'README mechanism index missing')
    for name in (*SUBSYSTEMS, 'other'):
        path = root / ('other.md' if name == 'other' else f'subsystems/{name}.md')
        text = sources[path.relative_to(root).as_posix()] if sources else path.read_text(encoding='utf-8')
        lines = [line for line in text.splitlines() if line.startswith('[Локальные механизмы](')]
        primary = primary_in_chapter(text)
        records = by_section.get(name, {})
        expected = [chapter_link(name, records, primary)] if records else []
        require(lines == expected, 'chapter mechanism ids differ: ' + name)
        if primary:
            from .render import proof_table
            require(name != 'other' and primary in records, 'unknown primary mechanism')
            selected = records[primary]
            block = re.search(r'^```c\n(.*?)^```$', text, re.S | re.M)
            require(block and block[1].strip() == selected['logic'].strip(), 'primary mechanism C differs from chapter')
            proofs = [dict(p, evidence=[ref.removeprefix('evidence/') for ref in p['evidence']]) for p in selected['proofs']]
            require(text.partition('## Пруфы\n')[2].strip() == proof_table(proofs), 'primary mechanism proofs differ from chapter')
    return cited
