import html
import re
import shutil
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
import yaml
from .artifacts import artifact_coverage, artifact_records
from ..common import RESOURCES, SUBSYSTEMS, sha, write_json
from .mechanisms import chapter_link, mechanism_document
from ..model import SIZES, mechanisms_complete
from ..containers.release import releases
from .portable import frozen_file
from .pseudocode import notes
from ..cli.inspection_summary import LOCKED, encryption_lines, peer_name
from ..representation import encryption_risk, locked_archives, targets


def clean(text):
    return str(text).replace('\r', '').strip()


def cell(text):
    return clean(text).replace('|', '\\|').replace('\n', ' ')


def label_text(value):
    """Keep package labels literal. A name can look like an address or an ASM citation."""
    text = ''.join(c if c.isprintable() else ' ' for c in str(value))
    text = html.escape(text, quote=False)
    text = re.sub(r'[\\|`\[\]*~]', lambda m: f'&#{ord(m[0])};', text)
    return text.replace('0x', '0&#120;').replace('evidence/', 'evidence&#47;')


def links(refs, prefix):
    return ', '.join(f'[{ref}]({prefix}{ref})' for ref in refs)


def proof_table(proofs, prefix='../evidence/'):
    lines = ['| Что | Адрес + функция | Пруф |', '|---|---|---|']
    for p in proofs:
        lines.append(f"| {cell(p['claim'])} | `{p['module']}:{p['address']}` `{p['function']}` | {links(p['evidence'], prefix)} |")
    return '\n'.join(lines)


def interpretations(unit, prefix):
    return [f"**Гипотеза.** {cell(h['interpretation'])} **Как проверить.** {cell(h['check'])} {links(h['evidence'], prefix)}"
            for h in unit.get('hypotheses', [])]


def logic_block(unit, prefix):
    code = clean(unit['logic']) or '/* Недостаточно данных. */'
    refs = list(dict.fromkeys(note['ref'] for note in notes(code)))
    anchors = ['ASM объявлений: ' + links(refs, prefix), ''] if refs else []
    return '\n'.join([*anchors, '```c', code, '```'])


def struct_header(structs):
    lines = ['#pragma once', '#include <stdint.h>', '#include <stddef.h>', '', '#pragma pack(push, 1)']
    if not structs:
        lines.append('// Структуры контроллера не восстановлены.')
    names = set()
    for s in structs:
        if s['name'] in names:
            raise ValueError('duplicate structure: ' + s['name'])
        names.add(s['name'])
        lines += ['', f"// {s['memory']}, status: {s['status']}, size: {s['size']} bytes",
                  '// R: ' + ', '.join(s['readers']) + '; W: ' + ', '.join(s['writers'])]
        for p in s['proofs']:
            lines.append(f"// {p['module']}:{p['address']} {p['function']}; " + ' '.join('evidence/' + r for r in p['evidence']))
        lines.append('typedef struct {')
        offset = 0; fields = []
        for f in s['fields']:
            if f['offset'] > offset:
                fields.append((f'unk_0x{offset:x}', offset))
                lines.append(f"    uint8_t unk_0x{offset:x}[{f['offset'] - offset}]; // offset: {offset}")
            count = '[' + str(f['count']) + ']' if f['count'] > 1 else ''
            fields.append((f['name'], f['offset']))
            lines.append(f"    {f['type']} {f['name']}{count}; // offset: {f['offset']}; " + ' '.join('evidence/' + r for r in f['evidence']))
            offset = f['offset'] + SIZES[f['type']] * f['count']
        if offset < s['size']:
            fields.append((f'unk_0x{offset:x}', offset))
            lines.append(f"    uint8_t unk_0x{offset:x}[{s['size'] - offset}]; // offset: {offset}")
        lines.append('} ' + s['name'] + ';')
        lines.append(f'_Static_assert(sizeof({s["name"]}) == {s["size"]}, "size");')
        for name, off in fields:
            lines.append(f'_Static_assert(offsetof({s["name"]}, {name}) == {off}, "offset");')
    return '\n'.join(lines + ['#pragma pack(pop)', ''])


def render_other(r):
    if not r:
        return (RESOURCES / 'templates' / 'other.md').read_text(encoding='utf-8')
    lines = [f"**Статус:** {r['status']} — {clean(r['scope'])}", '']
    findings = r.get('findings', [])
    if not findings:
        lines += ['## Находки', '', '- Для публикации нет принятых находок. Границы проверки см. в unknowns.md.', '']
        return '\n'.join(lines)
    for f in findings:
        lines += [
            f"## {cell(f['title'])} (`{f['id']}`)",
            '',
            f"**Категория:** {f['category']} | **Статус:** {f['status']}",
            '',
            f"**Почему нестандартно:** {cell(f['why_nonobvious'])}",
            '',
            '### Суть',
            '',
            *('- ' + cell(v) for v in f['summary']),
            '',
            *interpretations(f, 'evidence/'),
            '### Логика',
            '',
            logic_block(f, 'evidence/'),
            '',
            '### Пруфы',
            '',
            proof_table(f['proofs'], prefix='evidence/'),
            '',
        ]
    return '\n'.join(lines)


def render(out, source, triage, reports=None, export=None, evidence_dir=None, status=None, reason='', metadata=None):
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    (out / 'subsystems').mkdir(); (out / 'evidence').mkdir()
    reports = reports or {}
    with_mechanisms = any('mechanisms' in r for r in reports.values())
    if with_mechanisms:
        write_json(out / 'mechanisms.json', mechanism_document(reports))
    sub_complete = all(k in reports and reports[k]['status'] == 'verified' for k in SUBSYSTEMS)
    other_ok = 'other' not in reports or reports['other']['status'] in ('verified', 'not_found')
    state = status or ('COMPLETE' if sub_complete and other_ok and mechanisms_complete(reports) else 'PARTIAL')
    metadata = metadata or {}
    source_sha = sha(source)
    model = metadata.get('model')
    if not model:
        from ..simulation.replay_bundle import recipe_for
        model = (recipe_for(source_sha) or {}).get('model')
    name = label_text(Path(source).name)
    lines = [f'# {name}', '', f'**Статус:** {state}', '',
             '| Поле | Значение |', '|---|---|',
             f'| Вход | {name} |', f'| SHA-256 | `{source_sha}` |',
             f"| Модель | {label_text(model or 'unknown')} |",
             f"| Контроллер | {label_text(metadata.get('controller') or 'unknown')} |"]
    if 'survey_coverage' in metadata:
        survey = metadata['survey_coverage']
        lines.append(f"| Обзор функций Ghidra по ASM | {survey['inspected']} из {survey['total']} |")
    if metadata.get('url'):
        # A download URL can carry credentials, a signed query or a fragment.
        url = urlsplit(metadata['url'])
        public_url = urlunsplit((url.scheme, url.netloc.rsplit('@', 1)[-1], url.path, '', ''))
        lines.append(f"| URL | {label_text(public_url)} |")
    for label in releases(triage.get('artifacts', [])):
        text = label.get('summary') or label['name']
        lines.append(f"| Выпуск {label['member']} по манифесту {label['manifest']} | "
                     f"{label_text(text)}, версия `{label_text(label['version'])}`. SHA-256 вложения совпал |")
    if export:
        for mid, m in export['modules'].items():
            lines.append(f"| {mid}: ISA / endian / base | {cell(m['language'])} / {m['endian']} / `{mid}:{hex(m['base'])}` ({m['load_status']}) |")
    else:
        lines.append('| ISA / base | не подтверждены |')
    selected = export['modules'] if export else ()
    coverage = metadata.get('coverage', {})
    if 'unidentified' not in coverage:
        coverage = artifact_coverage(triage, selected, export=export) | coverage
    records = artifact_records(triage, coverage, selected)
    risk = encryption_risk(records, selected)
    diagnostic = encryption_lines(risk, records)
    locked = locked_archives(records)
    if locked and reason != LOCKED:
        diagnostic.append(LOCKED)
    lines += ['', '## Сводка', '']
    if reason:
        lines.append('- ' + cell(reason))
    lines.extend('- ' + item for item in diagnostic)
    if reports:
        for name, r in reports.items():
            target = 'other.md' if name == 'other' else f'subsystems/{name}.md'
            lines.append(f"- [{name}]({target}): {r['status']}. {cell(r['scope'])}")
    if risk:
        lines += ['', 'Измерения по каждому фрагменту сохранены в `coverage.artifacts[].profile` файла `simulator.json`.']
    signed = [r for r in triage.get('artifacts', []) if r.get('signed_ranges')]
    if signed:
        lines += ['', '## Подписанные данные', '',
                  'Подписи проверены открытыми ключами из самих файлов. Доверие к этим ключам не установлено. '
                  'Интервалы в байтах отсчитываются от начала указанного вложения. Правая граница исключена.', '']
        for r in signed:
            for item in r['signed_ranges']:
                parts = []
                for part in item.get('segments', [item]):
                    if 'fill' in part:
                        parts.append(f"{part['size']} байт со значением {part['fill']} вместо данных файла")
                    else:
                        start = part['offset']
                        parts.append(f"[`{start}`, `{start+part['size']}`)")
                lines.append(f"- {r['id']} {' + '.join(parts)} — {item['algorithm']}.")
        lines += ['', 'Хеши и смещения записей доступны в `coverage.signed_ranges` файла `simulator.json`.', '']
    if with_mechanisms:
        lines += ['', 'Входы, условия, эффекты и различающие примеры локальных операций приведены в [mechanisms.json](mechanisms.json).']
    for record in triage.get('artifacts', []):
        if record.get('transport_metadata', {}).get('code_scope') == 'boot_loader':
            lines.append(f"- В {record['id']} распознаны только загрузочные записи. Поведение основного кода SSD неизвестно.")
    from ..observations import descriptions
    if notes := descriptions(triage.get('artifacts', [])):
        lines += ['', '## Параметры из конфигурации', '',
                  'Наблюдения находятся в [simulator.json](simulator.json), исходные байты и смещения в [provenance.json](provenance.json).',
                  '', *('- ' + note for note in notes), '']
    if coverage['opaque'] and not risk:
        lines += ['', 'Высокая энтропия у фрагментов ' + ', '.join(coverage['opaque']) + '.']
    if coverage['unplaced']:
        lines += ['', '## Неотображённые байты (смещения в извлечённом файле, не VA)', '']
        lines.extend(f"- {v['module']}: offset={v['offset']}, size={v['size']}." for v in coverage['unplaced'])
    if coverage['unselected']:
        lines += ['', 'Без подтверждённой карты остались ' + ', '.join(coverage['unselected']) + '.']
    if coverage['unresolved_packages']:
        lines += ['', 'Частично раскрытые контейнеры — ' + ', '.join(coverage['unresolved_packages']) + '.']
    if coverage['unidentified']:
        lines += ['', 'Файлы с неустановленным назначением — ' + ', '.join(coverage['unidentified']) + '.']
    if coverage.get('unsubmitted_sections'):
        lines.append('Разделы без представленного результата — ' + ', '.join(coverage['unsubmitted_sections']) + '.')
    unresolved = targets(records) if not export else []
    pending = [t for t in unresolved if t['artifact'] not in locked and (not risk or t['artifact'] not in risk['artifacts'])]
    if pending and not (risk and risk['action'] == 'stop'):
        lines += ['', '## Как продолжить', '',
                  'В `simulator.json` список `coverage.targets` содержит идентификаторы и SHA-256 вложений. '
                  'Ниже приведён пример для самого большого неразобранного файла. Укажите путь к исходной поставке вместо `SOURCE`.', '',
                  '```bash', f"./run.py extract SOURCE --member {pending[0]['sha256']} --out member.bin", '```', '']
        if pending[0]['needs'] == 'integrity':
            lines.append('Контрольные поля каталога не совпали с хешами хранимых байтов. Проверьте целостность '
                         'поставки и выясните, к какому представлению относятся эти поля. '
                         'Автоматический разбор содержимого таких секций отключён.')
        elif pending[0]['needs'] == 'companion':
            bank = next(r for r in records if r['id'] == pending[0]['artifact'])
            peer = peer_name(bank['transport_metadata']['required_peer'])
            lines.append(f"Для {bank['id']} нужен {cell(peer)}. Поместите оба банка одного выпуска "
                         "рядом в папку или в один ZIP.")
        elif pending[0]['needs'] == 'map_validation':
            lines.append('Нужны дополнительные признаки ISA, точек входа или виртуальных адресов. '
                         'Сверьте переходы с таблицей адресов и границами секций.')
        elif pending[0]['needs'] == 'archive':
            lines.append('Сначала проверьте ошибки чтения архива и целостность поставки.')
        else:
            lines.append('Если есть проверенный декодер этого вложения, передайте его явно. '
                         'Происхождение полученного кода останется внешним.')
            lines += ['', '```bash',
                      f"./run.py SOURCE --member {pending[0]['sha256']} --decoder ./decoder --out decoded", '```']
        if len(pending) > 1:
            lines += ['', 'Чтобы выгрузить сразу все фрагменты, выполните первую команду. '
                      'Поместите доступные результаты в `targets/decoded/` по именам из `targets/targets.json`. '
                      'Вторая команда проверит привязку к исходной поставке и проанализирует все переданные файлы.', '',
                      '```bash', './run.py extract SOURCE --targets --out targets',
                      './run.py SOURCE --decoded-dir targets --out with-results', '```']
        if not risk and any('profile' in r for r in records):
            lines += ['', 'В `coverage.artifacts[].profile` подсчитаны повторные 16-байтные блоки '
                      'и совпадения их позиций внутри 512-байтных секторов. Эти измерения не определяют способ кодирования.']
    if not export:
        extents = [t for t in unresolved if 'parent_file_offset' in t]
        if extents:
            lines += ['', '## Фрагменты для разбора', '',
                      'Смещение отсчитывается от начала указанного родителя. Группа и адрес взяты из заголовка. '
                      'Соответствие виртуальным адресам контроллера требует отдельной проверки.', '',
                      '| ID | Родитель | Смещение | Размер, Б | Запись | Часть | Группа | Адрес в заголовке |',
                      '|---|---|---:|---:|---|---:|---:|---:|']
            for t in extents[:32]:
                address = f"literal({t['transport_address']:#x})" if 'transport_address' in t else '—'
                lines.append(f"| {t['artifact']} | {t['parent']} | offset({t['parent_file_offset']:#x}) | {t['size']} | "
                             f"{label_text(t.get('member', '—'))} | {t.get('part','—')} | {t.get('section_group','—')} | {address} |")
            if len(extents) > 32:
                lines += ['', 'Остальные фрагменты перечислены в `coverage.targets`.']
            if any('gb_layout' in t for t in extents):
                lines += ['', 'Для GB поле `gb_layout.parts` задаёт гипотезу о смещениях пяти частей от начала GB. '
                          'Сумма длин проверена по внешнему каталогу. Назначение и формат частей неизвестны.']
    lines += ['', '## Метаданные контейнеров', '',
              '| Модуль | Имя | Размер, B | Энтропия, bit/B | Состояние | Извлечение |', '|---|---|---:|---:|---|---|']
    for r, desc in zip(triage.get('artifacts', []), records):
        loc = desc['location']
        origin = f"{cell(r['method'])}, {r['parent']}, {loc['kind']}" if r['parent'] else 'Исходный файл'
        for field in ('parent_file_offset', 'parent_stream_offset'):
            if field in loc:
                origin += f" {field}={loc[field]}"
        role = f" ({desc['role']})" if desc['role'] != 'unknown' else ''
        lines.append(f"| {r['id']} | {label_text(r['name'])} | {r['size']} | {r['entropy']} | {desc['status']}{role} | {origin} |")
    if coverage['extraction_issues']:
        lines += ['', '### Ошибки извлечения', '']
    for mid, issues in coverage['extraction_issues'].items():
        lines.extend(f"- {mid} · {label_text(issue.get('name', 'контейнер'))} · {issue['reason']}" for issue in issues)
    (out / 'README.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    constants, structs, unknowns = [], [], []
    for name in SUBSYSTEMS:
        r = reports.get(name)
        if not r:
            text = (RESOURCES / 'templates' / 'subsystem.md').read_text(encoding='utf-8')
        elif r['status'] in {'not_found', 'hardware_asic'} and not r['proofs']:
            bullets = '\n'.join('- ' + cell(v) for v in r['summary'] or ['Реализация не установлена.'])
            text = f"**Статус:** {r['status']} — {clean(r['scope'])}\n\n## Суть\n\n{bullets}\n\n## Логика\n\n```c\n/* Недостаточно данных. */\n```\n\n## Пруфы\n\n{proof_table([])}\n"
        else:
            text = f"**Статус:** {r['status']} — {clean(r['scope'])}\n\n## Суть\n\n"
            text += '\n'.join('- ' + cell(v) for v in r['summary'])
            for interpretation in interpretations(r, '../evidence/'):
                text += '\n\n' + interpretation
            text += '\n\n## Логика\n\n' + logic_block(r, '../evidence/') + '\n\n## Пруфы\n\n' + proof_table(r['proofs']) + '\n'
        if r and r.get('mechanisms'):
            first, rest = text.split('\n', 1)
            link = chapter_link(name, [unit['id'] for unit in r['mechanisms']], r.get('primary_mechanism'))
            text = first + '\n\n' + link + '\n' + rest
        (out / 'subsystems' / (name + '.md')).write_text(text, encoding='utf-8')
        if r:
            constants.extend(r['constants']); structs.extend(r['structs'])
            unknowns.extend(name + ': ' + s for s in r['unknowns'])
    other = reports.get('other')
    text = render_other(other)
    if other and other.get('mechanisms'):
        first, rest = text.split('\n', 1)
        text = first + '\n\n' + chapter_link('other', [unit['id'] for unit in other['mechanisms']]) + '\n' + rest
    (out / 'other.md').write_text(text, encoding='utf-8')
    if other:
        constants.extend(other['constants']); structs.extend(other['structs'])
        unknowns.extend('other: ' + s for s in other['unknowns'])
    names = [c['name'] for c in constants]
    if len(set(names)) != len(names): raise ValueError('duplicate constant names')
    yaml_constants = [dict(c, evidence=['evidence/' + ref for ref in c['evidence']]) for c in constants]
    (out / 'constants.yaml').write_text(yaml.safe_dump({'schema_version': 1, 'constants': yaml_constants}, allow_unicode=True, sort_keys=False), encoding='utf-8')
    (out / 'structs.h').write_text(struct_header(structs), encoding='utf-8')
    unknowns.extend(label_text(s) for s in triage.get('warnings', []))
    unknowns.extend(diagnostic)
    if reason: unknowns.append(reason)
    if export:
        unknowns.append('Права доступа на карте сами по себе не определяют физический тип памяти.')
    (out / 'unknowns.md').write_text('# Неизвестное\n\n' + '\n'.join('- ' + cell(s) for s in unknowns) + '\n', encoding='utf-8')
    if evidence_dir:
        required = set()
        for p in out.rglob('*'):
            if p.is_file():
                required.update(re.findall(r'evidence/(m\d+_fn_[0-9a-f]+\.(?:c|asm))\b', p.read_text()))
        for name in required:
            shutil.copyfile(frozen_file(evidence_dir, name), out / 'evidence' / name)
