"""Render the complete reviewed operation set without changing the simulator's C contract.

A chapter has one representative fragment in the v3 index. Keep that projection
independent from the number of operations shown to a reader. The compact outline
also lets a recipient regenerate the pages without a project, image or model.
"""
from collections import Counter, defaultdict
import html
import re

from ..common import SUBSYSTEMS, read_json, write_json
from ..model import require
from .mechanisms import primary_in_chapter
from .render import logic_block, proof_table
from .symbols import check_names, display


TITLES = {
    'ftl_mapping': 'Преобразование адресов FTL', 'gc': 'Сборка мусора',
    'wear_leveling': 'Выравнивание износа', 'slc_cache': 'SLC-кэш',
    'scheduling': 'Планирование запросов', 'host_and_cache': 'Интерфейс хоста и кэш',
    'rain': 'RAIN и восстановление данных', 'reliability': 'Надёжность',
    'other': 'Дополнительные находки',
}
OUTLINE = 'reading.json'


def _path(name):
    return 'other.md' if name == 'other' else f'subsystems/{name}.md'


def _records(root):
    path = root / 'mechanisms.json'
    groups = defaultdict(dict)
    if path.exists():
        doc = read_json(path)
        require(isinstance(doc, dict) and isinstance(doc.get('mechanisms'), list), 'mechanisms.json schema')
        for row in doc['mechanisms']:
            require(isinstance(row, dict) and row.get('subsystem') in TITLES and isinstance(row.get('id'), str),
                    'invalid operation record')
            groups[row['subsystem']][row['id']] = row
    return groups


def _navigation(root):
    groups = _records(root)
    if not groups:
        return ''
    lines = ['## Операции для симулятора', '',
             '| Раздел | Операций | Статус операций |', '|---|---:|---|']
    for chapter, title in TITLES.items():
        if units := groups.get(chapter):
            counts = Counter(unit['status'] for unit in units.values())
            statuses = ', '.join(f'`{key}` × {n}' for key, n in sorted(counts.items()))
            lines.append(f'| [{title}]({_path(chapter)}#операции) | {len(units)} | {statuses} |')
    total = sum(map(len, groups.values()))
    lines.extend(['', f'Всего операций — **{total}**. В каждой главе есть условия, псевдокод, примеры и ссылки на ASM.',
                  '`inferred` означает вывод по наблюдаемому коду. Имя поля или функции отражает его роль в данном месте.',
                  'Для симулятора используйте [исходный C и параметры операций](mechanisms.json). '
                  'Границы анализа собраны в [unknowns.md](unknowns.md).', '', ''])
    return '\n'.join(lines)


def _fragment(text, depth):
    intro, sep, body = text.partition(depth + ' Логика\n')
    require(sep, 'missing chapter logic')
    primary = primary_in_chapter(text)
    if primary:
        return dict(intro=intro.strip(), primary=primary)
    block = re.search(r'^```c\n(.*?)^```$', body, re.S | re.M)
    require(block, 'missing chapter fragment')
    return dict(intro=intro.strip(), logic=block[1].strip(),
                proofs=body.partition(depth + ' Пруфы\n')[2].strip())


def _capture(root):
    sections = {}
    for name in SUBSYSTEMS:
        sections[name] = _fragment((root / _path(name)).read_text(encoding='utf-8'), '##')
    text = (root / 'other.md').read_text(encoding='utf-8')
    parts = re.split(r'(?=^## [^\n]+ \(`\w+`\)$)', text, flags=re.M)
    sections['other'] = dict(intro=parts[0].strip(), findings=[_fragment(p, '###') for p in parts[1:]])
    return sections


def _original(section, records, depth):
    """Rebuild the original single-fragment view for v3 readers and proof validation."""
    require(isinstance(section, dict) and isinstance(section.get('intro'), str), 'invalid outline in reading.json')
    intro = section['intro']
    if 'primary' in section:
        require(set(section) == {'intro', 'primary'} and section['primary'] in records
                and primary_in_chapter(intro) == section['primary'], 'invalid primary operation in reading.json')
        unit = records[section['primary']]
        proofs = proof_table([dict(p, evidence=[ref.removeprefix('evidence/') for ref in p['evidence']])
                              for p in unit['proofs']])
    else:
        require(set(section) == {'intro', 'logic', 'proofs'} and not primary_in_chapter(intro)
                and all(isinstance(v, str) for v in section.values()),
                'invalid chapter in reading.json')
        unit, proofs = section, section['proofs']
    prefix = '../evidence/' if depth == '##' else 'evidence/'
    return f"{intro}\n\n{depth} Логика\n\n{logic_block(unit, prefix)}\n\n{depth} Пруфы\n\n{proofs}\n"


def source_pages(root):
    """Return canonical chapter texts. An empty mapping denotes the older on-disk layout."""
    if not (root / OUTLINE).is_file():
        return {}
    doc = read_json(root / OUTLINE)
    require(isinstance(doc, dict) and doc.keys() == {'schema_version', 'source_sha256', 'names', 'sections'}
            and type(doc['schema_version']) is int and doc['schema_version'] == 1
            and doc['source_sha256'] == read_json(root / 'provenance.json')['source_sha256']
            and isinstance(doc['sections'], dict) and doc['sections'].keys() == TITLES.keys(),
            'invalid reading.json')
    sections = doc['sections']
    records = _records(root)
    pages = {_path(name): _original(sections[name], records[name], '##') for name in SUBSYSTEMS}
    other = sections['other']
    require(isinstance(other, dict) and set(other) == {'intro', 'findings'} and isinstance(other['intro'], str)
            and isinstance(other['findings'], list), 'invalid other outline')
    pages['other.md'] = '\n'.join([other['intro'] + '\n', *(_original(s, {}, '###') for s in other['findings'])])
    return pages


def _literals(text):
    return re.sub(r'\b(?:literal|offset)\((0x[0-9a-fA-F]+)\)', r'`\1`', text)


def _text(value):
    return _literals(html.escape(' '.join(value.split()), quote=False).replace('|', '\\|'))


def _example(unit):
    ex = unit['example']
    return ['**Пример**', '', '- Вход — ' + _text(ex['given']), '- Результат — ' + _text(ex['expected']),
            '- Что различает этот пример — ' + _text(ex['distinguishes']), '']


def _code(view, prefix):
    lines = []
    if view.code:
        require('```' not in view.code, 'unexpected fence in pseudocode')
        lines.extend(['```c', view.code, '```', ''])
    if view.calls:
        lines.extend(['**Внешние вызовы**', '',
                      '| Функция | Что известно из кода | Основание |', '|---|---|---|'])
        calls = defaultdict(dict)
        for original, name, behavior, ref, explanation in view.calls:
            calls[original, name].setdefault(explanation or behavior, {})[ref] = None
        for (original, name), notes in calls.items():
            label = f'`{name}`' + (f' (в C `{original}`)' if name != original else '')
            description = ' '.join(map(_text, notes))
            refs = dict.fromkeys(ref for group in notes.values() for ref in group)
            anchors = ' · '.join(f'[ASM]({prefix}evidence/{ref})' for ref in refs)
            lines.append(f'| {label} | {description} | {anchors} |')
        lines.append('')
    if view.fields:
        lines.extend(['<details><summary>Имена и адреса состояния</summary>', '',
                      '| Поле `state` | Адрес | Разрядность доступа |', '|---|---|---|'])
        for addr, (label, widths) in view.fields.items():
            sizes = ', '.join(str(w) for w in sorted(widths - {'base'})) or 'адрес'
            lines.append(f'| `{label}` | `{addr}` | {sizes} |')
        lines.extend(['', '</details>', ''])
    return lines


def _proofs(rows, prefix):
    lines = ['<details><summary>Доказательства по функциям и строкам ASM</summary>', '']
    for row in rows:
        refs = []
        for ref in row['evidence']:
            title = ref.split('#', 1)[1] if '.asm#' in ref else 'C'
            refs.append(f'[{title}]({prefix}{ref})')
        lines.append(f"- `{row['module']}:{row['address']}` `{row['function']}` · " + ' · '.join(refs)
                     + '\n\n  ' + _text(row['claim']))
    return [*lines, '', '</details>', '']


def _operation(row, prefix, view, aliases):
    lines = [f"### {row['id']}", '', f"**{_text(row['title'])}** · `{row['status']}`", '',
             '**Условие** — ' + _text(row['guard']), '', '**Что меняется**', '',
             *('- ' + _text(effect) for effect in row['effects']), '', *_code(view, prefix)]
    prose = ' '.join([row['guard'], *row['inputs'], *row['state'], *row['effects'], row['widths'],
                      row['ordering'], *row['consumer'].values(), *row['example'].values()])
    mentioned = set(re.findall(r'\b[A-Za-z_]\w*\b', prose))
    glossary = [f'`{key}` → `{aliases[key]}`' for key in sorted(aliases.keys() & mentioned)]
    if glossary:
        lines.extend(['**Имена из описания в псевдокоде** — ' + ', '.join(glossary), ''])
    if row['inputs'] or row['state']:
        lines.extend(['<details><summary>Входные данные и состояние</summary>', ''])
        for field, label in [('inputs', 'Вход'), ('state', 'Состояние')]:
            lines.extend(f'- **{label}** — ' + _text(v) for v in row[field])
        lines.extend(['', '</details>', ''])
    lines.extend(['**Порядок** — ' + _text(row['ordering']), '',
                  '**Разрядность** — ' + _text(row['widths']), '', *_example(row)])
    consumer = row['consumer']
    label = 'Кто использует результат' if 'known' in consumer else 'Что осталось установить'
    lines.extend([f'**{label}** — ' + _text(next(iter(consumer.values()))), ''])
    for item in row.get('unknowns', []):
        lines.extend(['**Ограничение** — ' + _text(item), ''])
    return [*lines, *_proofs(row['proofs'], prefix), '[К списку операций](#операции)', '']


def _finding_id(part):
    match = re.match(r'^## [^\n]+ \(`(\w+)`\)', part['intro'])
    require(match, 'missing finding id in reading.json')
    return 'other.' + match[1]


def _pages(root, doc, types):
    records = _records(root)
    names = doc['names']
    sections = doc['sections']
    keys = {row['claim_id'] for group in records.values() for row in group.values()}
    keys.update(name for name in SUBSYSTEMS if 'primary' not in sections[name])
    keys.update(_finding_id(s) for s in sections['other']['findings'])
    check_names(names, keys)
    seen = set()

    def present(code, key):
        view = display(code, types, key, names)
        seen.update(view.fields)
        return view

    for name, title in TITLES.items():
        chapter = sections[name]
        units = records[name]
        prefix = '' if name == 'other' else '../'
        intro = re.sub(r'^\[Локальные механизмы\].*\n?', '', chapter['intro'], flags=re.M)
        intro = re.sub(r'\n{3,}', '\n\n', intro).strip()
        links = f'[К досье]({prefix}README.md)'
        if units:
            links += f' · [Все операции ({len(units)})](#операции)'
        lines = [f'# {title}', '', links, '', _literals(intro), '']
        if name == 'other':
            for part in chapter['findings']:
                view = present(part['logic'], _finding_id(part))
                lines.extend([_literals(part['intro']), '', '### Логика', '', *_code(view, prefix),
                              '### Пруфы', '', part['proofs'], ''])
        elif 'primary' not in chapter:
            view = present(chapter['logic'], name)
            if view.code or view.calls:
                lines.extend(['## Логика', '', *_code(view, prefix)])
            if 'evidence/' in chapter['proofs']:
                lines.extend(['## Пруфы', '', chapter['proofs'], ''])
        if units:
            lines.extend(['## Операции', '', f'[Локальные механизмы]({prefix}mechanisms.json) · {len(units)}', '',
                          '| Операция | Что делает | Статус |', '|---|---|---|'])
            anchors = Counter()
            for key, row in units.items():
                slug = key.lower()
                suffix = f'-{anchors[slug]}' if anchors[slug] else ''
                anchors[slug] += 1
                lines.append(f"| [`{key}`](#{slug}{suffix}) | {_text(row['title'])} | `{row['status']}` |")
            lines.extend(['', 'В псевдокоде `state` обозначает именованные поля, `&` перед полем — его байтовый адрес. '
                          '`mem8`, `mem16`, `mem32` и `mem64` читают или записывают указанное число бит по байтовому адресу. '
                          'Имена отражают роль данных в этой операции. Точные выражения C сохранены в JSON.', ''])
            for row in units.values():
                view = present(row['logic'], row['claim_id'])
                lines.extend(_operation(row, prefix, view, names.get('operations', {}).get(row['claim_id'], {})))
        yield _path(name), '\n'.join(lines).rstrip() + '\n'
    unused = names.get('addresses', {}).keys() - seen
    require(not unused, f'unused addresses in symbol map: {sorted(unused)}')


def check_pages(root, types):
    doc = read_json(root / OUTLINE)
    nav = _navigation(root)
    if nav:
        require(nav.rstrip() + '\n' in (root/'README.md').read_text(encoding='utf-8'),
                'README operation table differs')
    for file, body in _pages(root, doc, types):
        require((root/file).read_bytes() == body.encode('utf-8'),
                'Markdown differs from reviewed data in simulator dossier: ' + file)


def stage_reading(root, names=None):
    """Works on a private staging directory after the evidence set is complete."""
    if (root / OUTLINE).is_file():
        doc = read_json(root / OUTLINE)
    else:
        doc = dict(schema_version=1, source_sha256=read_json(root/'provenance.json')['source_sha256'],
                   sections=_capture(root), names={})
        if nav := _navigation(root):
            path = root/'README.md'
            text = path.read_text(encoding='utf-8')
            marker = '## Сводка\n'
            if marker in text:
                text = text.replace(marker, nav + marker, 1)
            else:
                text = text.rstrip() + '\n\n' + nav.rstrip() + '\n'
            path.write_text(text, encoding='utf-8')
    if names is not None:
        require(isinstance(names, dict), 'expected a JSON object with symbol names')
        if 'names' in names:
            require(names.get('source_sha256') == doc['source_sha256'], 'symbol names belong to a different source')
            names = names['names']
        doc['names'] = names
    write_json(root / OUTLINE, doc)
    types = re.findall(r'^} (\w+);$', (root/'structs.h').read_text(encoding='utf-8'), re.M)
    for file, body in _pages(root, doc, types):
        (root/file).write_text(body, encoding='utf-8')
