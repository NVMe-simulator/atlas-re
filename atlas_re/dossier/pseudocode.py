"""Check the shape of an ASM-backed local C fragment. Semantics belong to the reviewer."""
import os
import re
from functools import lru_cache
from pycparser import c_ast, c_parser

from ..common import command
from .evidence import covered, intervals, parse_ref

ASM = r'm\d+_fn_([0-9a-f]+)\.asm#L\d+(?:-L\d+)?'
NOTE = re.compile(r'^\s*//\s*(?P<behavior>.+?)\s*\|\s*(?P<ref>' + ASM + r')\s*$')
LITERAL = re.compile(r'"(?:\\[^\n]|[^"\\\n])*"' + '|' + r"'(?:\\[^\n]|[^'\\\n])*'")
COMMENTS = re.compile(LITERAL.pattern + r'''|//[^\n]*|/\*.*?\*/|(?P<incomplete>["']|/\*)''', re.S)
TRIGRAPH = re.compile(r"\?\?([=/'()!<>-])")
TRIGRAPH_CHARS = str.maketrans("=/'()!<>-", "#\\^[]|{}~")
HEADER = re.compile(r'[ \t]*#[ \t]*include[ \t]*<(?:stdint|stdbool|stddef)\.h>[ \t]*')
DEFINE = re.compile(r'[ \t]*#[ \t]*define[ \t]+(?=[A-Za-z_])')
UNSAFE_PP = re.compile(r'#|%:|\\|\b(?:_Pragma|__pragma|__has_(?:include(?:_next)?|embed)(?:__)?)\b', re.ASCII)
PP_LIMIT = 128 * 1024
TYPES = ('bool size_t ssize_t uintptr_t intptr_t byte u8 u16 u32 u64 dword ushort uint ulong undefined '
         'undefined1 undefined2 undefined4 undefined8 uint8_t uint16_t uint32_t uint64_t '
         'int8_t int16_t int32_t int64_t').split()


def notes(code):
    return [m for line in code.splitlines() if (m := NOTE.fullmatch(line))]


def declaration_notes(lines, line):
    """Keep contiguous caller observations, including multiple sites for a single prototype."""
    found = []
    while 0 <= line < len(lines) and (note := NOTE.fullmatch(lines[line])):
        found.append(note)
        line -= 1
    return found[::-1]


def _uncomment(match):
    if match.lastgroup == 'incomplete':
        raise ValueError('Незакрытая строка, символьный литерал или комментарий в C.')
    return re.sub(r'[^\n]', ' ', match[0]) if match[0].startswith('/') else match[0]


def _local_source(code):
    # C splices physical lines before recognizing comments or directives.
    # Keep one output line per input line so later declarations retain their coordinates.
    code = code.replace('\r\n', '\n').replace('\r', '\n')
    code = TRIGRAPH.sub(lambda m: m[1].translate(TRIGRAPH_CHARS), code)
    if re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x85\u2028\u2029]', code):
        raise ValueError('Недопустимый управляющий символ в локальном C.')
    physical = []
    continuations = {}
    parts = []
    for line in code.split('\n'):
        end = line.rstrip(' \t')
        if end.endswith('\\'):
            parts.append(end[:-1])
            continue
        if parts:
            continuations[len(physical)] = list(map(len, parts))
        physical.append(''.join(parts) + line)
        physical.extend([''] * len(parts))
        parts.clear()
    if parts:
        raise ValueError('Незавершённое продолжение строки C.')
    source = '\n'.join(physical)
    lines = COMMENTS.sub(_uncomment, source).split('\n')
    has_macros = False
    for i, line in enumerate(lines):
        if HEADER.fullmatch(line):
            lines[i] = ''  # These headers are represented by parser typedefs.
            continue
        define = DEFINE.match(line)
        has_macros |= bool(define)
        # Inspect actual tokens. Forbid token pasting, alternative directive
        # spellings and _Pragma, including within a macro replacement list.
        tokens = LITERAL.sub('""', line[define.end():] if define else line)
        if UNSAFE_PP.search(tokens):
            raise ValueError('В локальном C допустимы только #define без # и ## и стандартные typedef-заголовки.')
    if has_macros:
        # Restore just the validated line splices. cpp can then preserve original
        # token coordinates even in a declaration that crosses a physical line.
        for start, widths in continuations.items():
            joined = lines[start]
            if not joined:  # removed standard header
                continue
            offset = 0
            for i, width in enumerate(widths):
                lines[start + i] = joined[offset:offset + width] + '\\'
                offset += width
            lines[start + len(widths)] = joined[offset:]
    return '\n'.join(lines), has_macros


@lru_cache(maxsize=256)
def _expand_macros(source):
    raw = source.encode('utf-8')
    if len(raw) > PP_LIMIT:
        raise ValueError('Локальные макросы превышают лимит размера C-фрагмента.')
    # prlimit bounds the preprocessor and its children, including growth before
    # the first output byte. The runner also bounds wall time and combined output.
    argv = ['prlimit', '--cpu=2', '--as=134217728', '--core=0', f'--fsize={PP_LIMIT}', '--',
            'cpp', '-E', '-std=c11', '-nostdinc', '-undef', '-x', 'c', '-']
    try:
        expanded = command(argv, cwd=None, stdin=raw, timeout=4, max_bytes=PP_LIMIT,
                           env={'PATH': os.defpath, 'LC_ALL': 'C'}).decode('utf-8')
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError(f'Не удалось раскрыть локальные #define. Нужны cpp и prlimit, '
                         f'предел вывода {PP_LIMIT} байт ({exc}).') from exc
    for line in expanded.splitlines():
        if line.lstrip().startswith('#') and not re.fullmatch(
                r'# [0-9]+ "<(?:stdin|built-in|command[ -]line)>"(?: [1-4])*', line):
            raise ValueError('Препроцессор вернул постороннюю директиву.')
    return expanded


def parse_fragment(code, types):
    source, has_macros = _local_source(code)
    if has_macros:
        source = _expand_macros(source)
    source = re.sub(r'\bU?INT(?:8|16|32|64)_C\([ \t]*(0[xX][0-9a-fA-F]+|[0-9]+)[ \t]*\)', r'(\1)', source)
    aliases = set(TYPES) | set(types)
    prefix = ' '.join('typedef int ' + t + ';' for t in sorted(aliases)) + '\n'
    # Accept both complete definitions and excerpts containing statements.
    for head, tail in [('', ''), ('void atlas_fragment(void) {\n', '\n}')]:
        try:
            tree = c_parser.CParser().parse(prefix + head + source + tail)
            # cpp's own line markers point directly into the original C.
            return tree.ext[len(aliases):], 0 if has_macros else 1 + head.count('\n')
        except c_parser.ParseError as exc:
            last = exc
        except RecursionError as exc:
            raise ValueError('Слишком большая вложенность локального C.') from exc
    raise ValueError(f'Проверь синтаксис локального C-фрагмента ({last}).')


def direct_call(ref, target, evidence_dir):
    if evidence_dir is None:
        return False
    m = parse_ref(ref)
    path = evidence_dir / m[1]
    if not path.is_file():
        return False
    lines = path.read_text().splitlines()[int(m[2])-1:int(m[3] or m[2])]
    for line in lines:
        match = re.fullmatch(r'0x[0-9a-f]+:\s+[0-9a-f]+\s+(?:blx?|jl|jal|callq?|bsr)(?:[._]\w+)*'
                             r'\s+(?:[a-z][a-z0-9]*,\s*)?(?:0x|FUN_(?:ram_)?)([0-9a-f]+)', line, re.I)
        if match and int(match[1], 16) == target:
            return True
    return False


def logic_issues(code, refs, types=(), evidence_dir=None):
    if not code.strip() and not refs:
        return []
    try:
        roots, offset = parse_fragment(code, types)
    except ValueError as exc:
        return [str(exc)]
    ranges = intervals(refs)
    lines = code.splitlines()
    errors = []
    observed = False
    known = set()

    def visit(node):
        nonlocal observed
        if isinstance(node, c_ast.FuncDef):
            known.add(node.decl.name)
            outer = known.copy()
            visit(node.body)
            known.intersection_update(outer)
            return
        if isinstance(node, c_ast.Compound):
            outer = known.copy()
            for item in node.block_items or []:
                visit(item)
            known.intersection_update(outer)
            return
        if isinstance(node, c_ast.Decl):
            pointer = isinstance(node.type, c_ast.PtrDecl) and isinstance(node.type.type, c_ast.FuncDecl)
            if pointer or isinstance(node.type, c_ast.FuncDecl):
                i = node.coord.line - offset - 2
                observations = declaration_notes(lines, i)
                if not observations or any(not covered(n['ref'], ranges) or not re.search(r'[^\W\d_]', n['behavior'])
                                           for n in observations):
                    errors.append(f'{node.name}: перед объявлением нужна строка // наблюдаемое действие | ASM-ссылка из proofs.')
                elif not pointer:
                    named = re.fullmatch(r'(?:FUN_(?:ram_)?|func_0x)([0-9a-fA-F]+)', node.name)
                    if named and not any(int(named[1], 16) == int(re.fullmatch(ASM, n['ref'])[1], 16)
                                         or direct_call(n['ref'], int(named[1], 16), evidence_dir)
                                         for n in observations):
                        errors.append(f'{node.name}: нужен ASM цели или инструкция прямого вызова этой цели.')
                known.add(node.name)
            observed |= node.init is not None
        if isinstance(node, c_ast.FuncCall):
            name = node.name
            if isinstance(name, c_ast.UnaryOp) and name.op == '*':
                name = name.expr
            if isinstance(node.name, c_ast.ID) and node.name.name == '__builtin_trap':
                if node.args is not None:
                    errors.append('__builtin_trap принимает ноль аргументов.')
            elif not isinstance(name, c_ast.ID):
                errors.append('Дай косвенному вызову имя через объявление указателя и укажи ASM места вызова.')
            elif name.name not in known:
                errors.append(f'{name.name}: помести объявление с комментарием и ASM выше первого вызова.')
        if isinstance(node, (c_ast.Assignment, c_ast.FuncCall, c_ast.Return, c_ast.Switch,
                             c_ast.If, c_ast.While, c_ast.For, c_ast.DoWhile, c_ast.Goto)):
            observed = True
        if isinstance(node, c_ast.UnaryOp) and node.op in ('++', '--', 'p++', 'p--'):
            observed = True
        for _, child in node.children():
            visit(child)

    try:
        for root in roots:
            visit(root)
    except RecursionError:
        return ['Слишком большая вложенность локального C.']
    if refs and not observed:
        errors.append('По приведённому ASM запиши локальное чтение, условие, запись или возврат в logic.')
    if observed and not refs:
        errors.append('Добавь в proofs строки ASM для фрагмента logic.')
    if not errors and '@state' in code:
        # Reject misspelled field annotations while the author can still fix them.
        from .symbols import display
        try:
            display(code, types, 'logic', {})
        except ValueError as exc:
            errors.append(str(exc))
    return list(dict.fromkeys(errors))


def section_issues(name, entry, evidence_dir=None, *, reading_hints=None):
    units = entry['findings'] if name == 'other' else [entry]
    keyed = [(unit.get('id', name), unit) for unit in units]
    keyed.extend((name + '.mechanism.' + unit['id'], unit) for unit in entry.get('mechanisms', []))
    types = [s['name'] for s in entry['structs']]
    issues = {}
    for key, unit in keyed:
        refs = {r for p in unit['proofs'] for r in p['evidence'] if '.asm#' in r}
        errors = logic_issues(unit['logic'], refs, types, evidence_dir)
        if not errors and reading_hints is not None and unit['logic'] and not unit.get('primary_mechanism'):
            from .symbols import display
            display(unit['logic'], types, key, {}, hints=reading_hints)
        if errors:
            issues[key] = dict(errors=errors, asm=sorted(refs)[:4])
    return issues
