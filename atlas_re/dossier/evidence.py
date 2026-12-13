"""Stable function-file citations for C; strict instruction line anchors for ASM."""
import copy
import re

REF = re.compile(r'^(m\d+_fn_[0-9a-f]+\.(?:c|asm))(?:#L([1-9][0-9]*)(?:-L([1-9][0-9]*))?)?$')


def parse_ref(value):
    m = REF.fullmatch(value)
    if not m or (m[1].endswith('.asm') and not m[2]):
        raise ValueError('ASM needs #L anchors; C may cite its function file: ' + value)
    # Line 1 is the metadata header in every ASM export.
    if m[1].endswith('.asm') and int(m[3] or m[2]) < 2:
        raise ValueError('ASM anchor must include an instruction: ' + value)
    return m


def intervals(refs):
    result = {}
    for ref in refs:
        if '.asm#' in ref:
            m = parse_ref(ref)
            result.setdefault(m[1], []).append((int(m[2]), int(m[3] or m[2])))
    return result


def covered(ref, ranges):
    m = parse_ref(ref)
    if not m[1].endswith('.asm'):
        return False
    start, stop = int(m[2]), int(m[3] or m[2])
    if start > stop:
        return False
    for lo, hi in sorted(ranges.get(m[1], [])):
        if lo > start:
            break
        start = max(start, hi + 1)
        if start > stop:
            return True
    return False


def check_ref(value, export):
    m = parse_ref(value)
    entry = export['evidence'].get(m[1])
    if entry is None:
        raise ValueError('evidence absent from frozen export: ' + m[1])
    if m[1].endswith('.asm'):
        lo, hi = int(m[2]), int(m[3] or m[2])
        if not 1 <= lo <= hi <= entry['lines']:
            raise ValueError('ASM anchor outside evidence: ' + value)
    return m[1]


def cited_files(value, references=False):
    if isinstance(value, dict):
        return set().union(*(cited_files(v, k == 'evidence') for k, v in value.items()))
    if isinstance(value, list):
        return set().union(*(cited_files(v, references) for v in value))
    if isinstance(value, str):
        pattern = r'\b(m\d+_fn_[0-9a-f]+\.(?:c|asm))\b' if references else r'evidence/(m\d+_fn_[0-9a-f]+\.(?:c|asm))\b'
        return set(re.findall(pattern, value))
    return set()


def normalize_after_freeze(value, export):
    """Never pretend an old C line number refers to the same statement after type edits.

    Resolve C to the complete current function file. ASM anchors remain unchanged and checked.
    Rename references only when the old name was actually observed in this run.
    """
    if isinstance(value, str):
        return re.sub(r'(m\d+_fn_[0-9a-f]+\.c)#L\d+(?:-L\d+)?', r'\1', value)
    if isinstance(value, list):
        return [normalize_after_freeze(v, export) for v in value]
    if isinstance(value, dict):
        out = {k: normalize_after_freeze(v, export) for k, v in value.items()}
        if isinstance(out.get('evidence'), list) and 'interpretation' not in out:
            refs = out['evidence']
            files = export['evidence']
            companions = []
            for ref in refs:
                match = REF.fullmatch(ref)
                if match is None or not match[1].endswith('.asm') or not match[2]:
                    continue
                asm = files.get(match[1])
                c_name = match[1][:-4] + '.c'
                c = files.get(c_name)
                if (asm and c and c.get('decompiled') is True
                        and all(asm[key] == c[key] for key in ('module', 'address'))
                        and c_name not in refs and c_name not in companions):
                    companions.append(c_name)
            out['evidence'] = companions + refs
        if {'module', 'address', 'function'} <= out.keys():
            m = export['modules'].get(out['module'], {})
            a = int(out['address'], 0)
            f = next((f for f in m.get('functions', {}).values()
                      if any(lo <= a < hi for lo, hi in f['ranges'])), None)
            if f and out['function'] in f.get('aliases', []):
                out['function'] = f['name']
        for role in ('readers', 'writers'):
            if role in out:
                renamed = []
                for name in out[role]:
                    matches = [(mid, entry, f) for mid, m in export['modules'].items()
                               for entry, f in m['functions'].items()
                               if name == f['name'] or name in f.get('aliases', [])]
                    if len(matches) == 1:
                        mid, entry, f = matches[0]
                        # Qualify a renamed alias if the final name collides.
                        same_name = sum(other['name'] == f['name'] for m in export['modules'].values()
                                        for other in m['functions'].values())
                        name = f['name'] if same_name == 1 else f'{mid}:{entry}'
                    renamed.append(name)
                out[role] = renamed
        return out
    return copy.deepcopy(value)


def format_unmapped_operands(reports, export, evidence_dir, *, unresolved=None):
    """Mark numbers observed in cited code as literals in report prose.

    A literal does not assert mapped storage. Module scope, proof identities,
    pseudocode and explicit offsets retain their existing validation rules.
    """
    from ..common import sha

    token = re.compile(r'(?<![\w:])(?<!literal\()(?<!offset\()(?:(m\d+):)?(0x[0-9a-fA-F]+)\b')
    operand = re.compile(r'(?:\b0x|\b_?DAT_ram_)([0-9a-fA-F]+)\b')
    regions = {mid: m['regions'] for mid, m in export['modules'].items()}
    cache = {}

    def format_unit(unit_id, unit):
        values = {}
        for p in unit.get('proofs', []):
            for ref in p['evidence']:
                match = parse_ref(ref)
                name = match[1]
                meta = export['evidence'].get(name)
                if not meta or meta['module'] != p['module']:
                    continue
                if name not in cache:
                    path = evidence_dir / name
                    cache[name] = (path.read_text().splitlines() if path.is_file()
                                   and sha(path) == meta['sha256'] else [])
                lines = cache[name]
                if name.endswith('.asm'):
                    lo, hi = int(match[2]), int(match[3] or match[2])
                    lines = [line.partition(':')[2] for line in lines[max(lo-1, 1):hi]]
                values.setdefault(p['module'], set()).update(int(h, 16) for line in lines for h in operand.findall(line))

        def annotate(m):
            module, raw = m.groups()
            value = int(raw, 16)
            modules = [module] if module else regions
            hits = [mid for mid in modules if any(r['start'] <= value < r['end'] for r in regions.get(mid, ()))]
            if not hits and any(value in values.get(mid, ()) for mid in modules):
                return (module + ' ' if module else '') + f'literal({raw})'
            if unresolved is not None and len(hits) != 1:
                unresolved.setdefault(unit_id, set()).add(m[0])
            return m[0]

        fields = ['scope', 'why_nonobvious', 'summary', 'unknowns']
        if 'example' in unit:
            fields += ['title', 'inputs', 'state', 'guard', 'effects', 'ordering']
            only_addresses = lambda m: annotate(m) if m[1] else m[0]
            unit['widths'] = token.sub(only_addresses, unit['widths'])
            for key, text in unit['example'].items():
                unit['example'][key] = token.sub(only_addresses, text)
            for key, text in unit['consumer'].items():
                unit['consumer'][key] = token.sub(annotate, text)
        for field in fields:
            if isinstance(unit.get(field), str):
                unit[field] = token.sub(annotate, unit[field])
            elif isinstance(unit.get(field), list):
                unit[field] = [token.sub(annotate, text) for text in unit[field]]
        for h in unit.get('hypotheses', []):
            for key in ('interpretation', 'check'):
                h[key] = token.sub(annotate, h[key])
        for p in unit.get('proofs', []):
            p['claim'] = token.sub(annotate, p['claim'])

    for name, section in reports.items():
        format_unit(name, section)
        for finding in section.get('findings', []):
            format_unit(name + '.' + finding['id'], finding)
        for unit in section.get('mechanisms', []):
            format_unit(name + '.mechanism.' + unit['id'], unit)
    return reports


def address_issues(work, reports):
    """Diagnose prose while the author can still open instructions and adjust anchors."""
    from ..common import read_json, sha

    path = work / 'load-map.json'
    if not path.is_file():
        return {}
    mapped = read_json(path)
    modules = {mid: {'regions': [dict(start=r['va'], end=r['va'] + r['memory_size'])
                                for r in m['regions']]} for mid, m in mapped.items()}
    files = {}
    folder = work / 'evidence'
    for name in cited_files(reports):
        # cited_files may include links from prose. Only recognized evidence names
        # can enter the provisional manifest.
        if not REF.fullmatch(name) or not (folder / name).is_file():
            continue
        mid = name.split('_', 1)[0]
        files[name] = dict(module=mid, sha256=sha(folder / name))
    issues = {}
    format_unmapped_operands(copy.deepcopy(reports), dict(modules=modules, evidence=files), folder,
                             unresolved=issues)
    return {key: sorted(tokens) for key, tokens in issues.items()}


def live_citation_issues(entry, folder):
    """Cheap pre-freeze checks on actual writer files, not a second authority on provenance.

    C line numbers and symbol names can change. Function identity uses module/PC;
    at freeze the complete regenerated export is still independently validated.
    """
    if not folder.is_dir():
        return {}  # old/non-Ghidra backend; final export validation remains mandatory
    files = {}
    def listing(name):
        if name not in files:
            path = folder / name
            if not path.is_file():
                files[name] = (0, set())
            else:
                rows = path.read_text(encoding='utf-8').splitlines()
                pcs = {int(m[1], 16) for row in rows if (m := re.match(r'^0x([0-9a-fA-F]+):', row))} if name.endswith('.asm') else set()
                files[name] = (len(rows), pcs)
        return files[name]

    issues = {}
    def walk(v, key):
        if isinstance(v, list):
            for i, item in enumerate(v):
                walk(item, f'{key}[{i}]')
        elif isinstance(v, dict):
            for ref in v.get('evidence', []):
                m = parse_ref(ref); name = m[1]; n, pcs = listing(name)
                mid, start = name.split('_fn_'); start = int(start.split('.')[0], 16)
                error = None
                if not n:
                    error = 'Файл не получен через function.'
                elif name.endswith('.asm') and not 1 <= int(m[2]) <= int(m[3] or m[2]) <= n:
                    error = f'В ASM {n} строк вместе с заголовком; перечитай диапазон, не обрезай ссылку вслепую.'
                elif 'module' in v and mid != v['module']:
                    error = f'Ссылка относится к {mid}, а не {v["module"]}.'
                elif name.endswith('.asm') and 'address' in v and v.get('origin') != 'data':
                    pc = int(v['address'], 0)
                    if pc != start and pc not in pcs:
                        error = f'{v["address"]} не вход и не PC в {name}; разбей межфункциональный пруф на локальные шаги.'
                if error:
                    issues.setdefault(key, []).append(f'{ref}: {error}')
            for field, child in v.items():
                if field != 'evidence':
                    walk(child, f'{key}.{field}' if key else field)
    walk(entry, '')
    return issues
