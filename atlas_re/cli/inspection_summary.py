"""Short terminal views of inspect and scan. Never print instructions from package text."""
from collections import Counter
from pathlib import Path
from shlex import quote

from ..representation import HIGH_WINDOW, locked_archives


LOCKED = 'Архив содержит защищённое вложение. Для его чтения нужна открытая копия.'


_NEEDS = {
    'archive': 'проверить распаковку',
    'companion': 'нужен соседний банк',
    'integrity': 'проверить целостность',
    'map_validation': 'проверить карту',
    'representation': 'неясен способ хранения',
    'format_or_map': 'неизвестны формат или карта',
}
_PEERS = {
    'v001_resident': 'общий банк V001 с таблицей обработчиков',
    'smi_dispatch': 'банк диспетчера SMI',
    'micron_reset': 'начальный банк Micron',
    'micron_program': 'банк программы Micron с таблицей вызовов',
    'a32_branch_vectors': 'основной банк с векторами A32',
    'ech_main': 'основной банк ECH',
    'smi_boot_extension': 'расширение загрузчика SMI',
}


def _safe(value, width=60):
    # File names can include terminal escapes, newlines and bidi formatting.
    text = ''.join(c if c.isprintable() else '?' for c in str(value)[:width+1])
    return text if len(text) <= width else text[:width-1]+'…'


def _counts(values):
    return ', '.join(f'{_safe(name, 32)} × {n}' for name, n in Counter(values).most_common(8))


def peer_name(key):
    return _PEERS.get(key, _safe(key))


def encryption_lines(risk, records):
    """Keep the same explanation in the terminal and the transferable report."""
    if not risk:
        return []
    ids = set(risk['artifacts'])
    largest = max((r for r in records if r['id'] in ids), key=lambda r: r['size'])
    p = largest['profile']
    interval = (f" Окна выбраны по всему фрагменту из {p['source_windows']} полных окон."
                if 'source_windows' in p else '')
    if 'sample_offset' in p:
        interval += (f" Первое учтённое окно начинается с offset({p['sample_offset']:#x}). "
                     f"В выборке из {p['sample_bytes']} Б получено {p['sample_entropy']:.5f} бит/байт.")
    repeated = p['repeated_blocks_16b']
    pattern = (f'Повторов 16-байтных блоков {repeated}, все на одинаковых позициях внутри секторов по 512 Б.'
               if repeated else 'Совпадений 16-байтных блоков нет.')
    return [f"Возможно шифрование. Подозрительных фрагментов {len(ids)}, "
            f"{risk['affected_bytes']} из {risk['unresolved_bytes']} Б неразобранных данных.",
            f"{largest['id']} · {largest['entropy']:.5f} бит/байт.{interval} В {p['high_entropy_windows']} "
            f"из {p['windows']} окон по {p['window_bytes']} Б энтропия ≥ {HIGH_WINDOW:.2f}. {pattern}",
            'Сжатие и неизвестное кодирование могут дать такую же картину.',
            ('Анализ остановлен. Продолжайте только с описанием формата, новым декодером или открытым образом.'
             if risk['action'] == 'stop' else 'Пропустите эти фрагменты и работайте с остальными данными.')]


def summary(report, *, installed=False):
    reader = 'atlas-re' if installed else './run.py'
    records = {r['id']: r for r in report['artifacts']}
    selected = report['candidates']
    loaders = {mid for mid in selected if report['code_scope'].get(mid) == 'boot_loader'}
    unresolved = [r for r in report['targets'] if r['artifact'] not in selected]
    lines = [f"SHA-256  {report['source_sha256']}",
             f"Объектов {len(records)} · кандидатов {len(selected)} · из них загрузчиков {len(loaders)}"
             f" · без карты {len(unresolved)}",
             'Ghidra ещё не запускалась.']
    if formats := _counts(r['container'] for r in records.values() if r.get('container')):
        lines.append('Контейнеры  '+formats)
    if observations := _counts(r['kind'] for r in report['observations']):
        lines.append('Наблюдения  '+observations)
    risk = report.get('encryption')
    if risk:
        lines.extend(('', *encryption_lines(risk, records.values())))
    locked = locked_archives(records.values())
    if locked:
        lines.append(LOCKED)
    if selected:
        lines.extend(('', 'Первые варианты карт'))
        for mid in selected[:8]:
            r = records[mid]
            options = r['candidates']
            first = options[0]
            arch = first.get('language') or first.get('isa')
            scope = ' · загрузчик' if mid in loaders else ''
            more = f' · ещё {len(options)-1}' if len(options) > 1 else ''
            lines.append(f"  {mid}  {_safe(arch)}  база {first['base']:#x}  {_safe(r['name'])}{scope}{more}")
        if len(selected) > 8:
            lines.append(f'  Ещё {len(selected)-8} в полном JSON.')
    if unresolved:
        lines.extend(('', 'Где разбор остановился',
                      _counts(_NEEDS[t['needs']] for t in unresolved)))
        for t in unresolved[:6]:
            mid = t['artifact']
            label = t.get('member') or t['name']
            parent = (f"  {t['parent']}+{t['parent_file_offset']:#x}" if 'parent_file_offset' in t else '')
            peer = records[mid].get('transport_metadata', {}).get('required_peer')
            reason = _NEEDS[t['needs']]
            if risk and mid in risk['artifacts']:
                reason = 'возможно шифрование'
            elif mid in locked:
                reason = 'защищённое вложение'
            elif peer:
                reason += ' · '+peer_name(peer)
            lines.append(f"  {mid}  {t['size']} Б{parent}  {_safe(label)}  · {reason}")
        if len(unresolved) > 6:
            lines.append(f'  Ещё {len(unresolved)-6} в полном JSON.')
    if report['warnings']:
        lines.append(f"Предупреждений {len(report['warnings'])}. См. warnings в полном JSON.")
    lines.append('')
    if selected:
        if len(loaders) == len(selected):
            lines.append('Пока найдены только известные загрузчики.')
        lines.append('Проверить карты и сохранить листинги' + (' из корня проекта с Ghidra' if installed else ''))
        lines.append('  ./run.py SOURCE --out devices/result --require-firmware')
    needs = {t['needs'] for t in unresolved}
    if 'integrity' in needs:
        lines.append('До анализа повреждённых частей сверьте хеш пакета и контрольные суммы.')
    if 'companion' in needs:
        lines.append('Положите банки этого выпуска рядом и передайте папку вместо отдельного файла.')
    actionable = [t for t in unresolved if t['artifact'] not in locked and (not risk or t['artifact'] not in risk['artifacts'])]
    if actionable and not (risk and risk['action'] == 'stop'):
        lines.append('Извлечь выбранный фрагмент для работы с форматом')
        mid = actionable[0]['artifact']
        lines.append(f'  {reader} extract SOURCE --member {mid} --out inputs/{mid}.bin')
    elif not selected and not unresolved:
        lines.append('Нет доступных фрагментов для импорта. Проверьте вложения в полном JSON.')
    lines.append(f'Все координаты, хеши и варианты карт  {reader} inspect SOURCE')
    return '\n'.join(lines)


def scan_summary(report, index):
    coverage = index['coverage']
    counts = coverage['functions']
    validation = report['validation']
    lines = [f"{_safe(report['status'])} · {_safe(report['mode'])}",
             f"SHA-256  {report['source_sha256']}",
             f"Индекс  {_safe(report['index'], 240)}",
             f"Модулей {len(report['modules'])} · с ASM вне известных загрузчиков "
             f"{len(report['asm_outside_known_loaders'])} · наблюдений {report['observations']}"]
    if counts['recognized_functions']:
        lines.append(f"Функций с ASM {counts['archived_functions']}/{counts['recognized_functions']}"
                     f" · инструкций {validation['asm_instructions']} · декомпиляций {coverage['decompiled_functions']}")
    if report['experiment_cases']:
        tests = validation.get('instruction_tests')
        outcome = _safe(tests['status']) if tests else 'исполнение не запускалось'
        lines.append(f"Сценариев {report['experiment_cases']} · {outcome}")
    if report['loader_only']:
        lines.append('ASM найден только в известных загрузчиках.')
    if not validation['asm_instructions']:
        lines.append('Исполняемый код не подтверждён.')
    else:
        lines.append('Интерпретация подсистем и независимое ревью ещё не выполнены.')
    locked = locked_archives(coverage['artifacts'])
    if locked:
        lines.append(LOCKED)
    if coverage.get('encryption'):
        lines.extend(encryption_lines(coverage['encryption'], coverage['artifacts']))
    elif pending := sum(t['artifact'] not in locked for t in coverage['targets']):
        lines.append(f"Фрагментов для дальнейшего разбора {pending}. "
                     'См. ./run.py inspect SOURCE --summary')
    if not report['asm_outside_known_loaders']:
        lines.append('Ограничения и причины остановки записаны в unknowns.md.')
    else:
        lines.append('Откройте examples/explorer.html и выберите папку с индексом.')
    folder = Path(report['index']).parent
    if folder.is_relative_to(Path.cwd()):
        folder = folder.relative_to(Path.cwd())
    arg = str(folder)
    if arg.startswith('-'):
        arg = './' + arg
    arg = quote(arg) if folder.name and arg.isprintable() and len(arg) <= 240 else 'DIR'
    lines.extend(('Передать досье в atlas-results', f'  ./run.py validate {arg} --to-results'))
    return '\n'.join(lines)
