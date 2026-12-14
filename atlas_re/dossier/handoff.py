"""Deterministic handoff for reviewed chapters, static catalogs, replays and diagnostics."""
from collections import Counter
import re
from ..common import SUBSYSTEMS, read_json, sha
from .mechanisms import primary_in_chapter
from ..observations import observations
from ..representation import origins, targets

SCHEMA_VERSION = 3


def asm_scope(index):
    """Unmarked code still requires interpretation by a reviewer."""
    scope = index['coverage'].get('code_scope', {})
    mapped = [mid for mid, module in index['modules'].items() if module['asm_files']]
    other = [mid for mid in mapped if scope.get(mid) != 'boot_loader']
    return dict(loader_only=bool(mapped) and not other, asm_outside_known_loaders=other)


def _replay(record):
    return dict(evidence='replay/evidence.json', program='replay/run.py',
                verification='pinned_release_regression', requires=record['requires'])


def _index(status, source_sha, sections, coverage, hashes):
    mode = ('blocked' if status.startswith('BLOCKED:') else 'replay_only' if status == 'REPLAY_ONLY'
            else 'static' if status == 'STATIC_ONLY' else 'reviewed')
    return dict(schema_version=SCHEMA_VERSION, mode=mode, source_sha256=source_sha,
                dossier_status=status, coverage=coverage, modules={}, sections=sections, observations=[],
                constants=None if mode == 'replay_only' else 'constants.yaml',
                structs=None if mode == 'replay_only' else 'structs.h',
                unknowns=None if mode == 'replay_only' else 'unknowns.md', sha256=hashes)


def replay_index(root, record):
    paths = ('README.md', 'replay/evidence.json', 'replay/run.py')
    coverage = dict(opaque=[], mapped=[], unselected=[], unresolved_packages=[], unplaced=[])
    return dict(_index('REPLAY_ONLY', record['source_sha256'], [], coverage, {p: sha(root/p) for p in paths}),
                local_replay=_replay(record))


def _modules(manifest):
    """Keep enough geometry for a simulator to translate a byte without parsing Markdown."""
    catalog = manifest['evidence']
    assemblies = Counter(i['module'] for name, i in catalog.items() if name.endswith('.asm'))
    decompiled = Counter(i['module'] for i in catalog.values() if i.get('decompiled') is True)
    modules = {}
    for mid, module in manifest['modules'].items():
        spans = [dict(va=r['start'], size=r['end']-r['start'], file_offset=r['file_offset'])
                 for r in module['backed']]
        # Multiple VAs may project the same source interval.
        covered = cursor = 0
        for r in sorted(spans, key=lambda span: span['file_offset']):
            start = r['file_offset']
            end = start + r['size']
            covered += max(0, end-max(cursor, start))
            cursor = max(cursor, end)
        layout = (manifest.get('load_map') or {}).get(mid, {})
        modules[mid] = dict(sha256=module['sha256'], file_size=module['size'], mapped_file_bytes=covered,
                            language=module['language'], endian=module['endian'], base=module['base'],
                            load_status=module['load_status'], entry_points=layout.get('entry_points', []),
                            backed=spans, functions=len(module['functions']), asm_files=assemblies[mid],
                            decompiled_functions=decompiled[mid])
    return modules


def simulator_index(root, *, evidence_hashes=None):
    readme = (root/'README.md').read_text(encoding='utf-8')
    status = re.search(r'^\*\*Статус:\*\* (.+)$',readme,re.M)[1]
    sections = []
    def add(key, status, scope, text, path):
        block = re.search(r'^```c\n(.*?)^```$',text,re.S|re.M)
        refs = sorted(set(re.findall(r'(m\d+_fn_[0-9a-f]+\.asm#L\d+(?:-L\d+)?)\b',text)))
        proofs = []
        for line in text.rsplit(' Пруфы\n', 1)[-1].splitlines():
            cells = re.split(r'(?<!\\)\|', line)
            if len(cells) != 5:
                continue
            origin = re.fullmatch(r'`(m\d+):(0x[0-9a-fA-F]+)` `([^`]+)`', cells[2].strip())
            if origin:
                evidence = list(dict.fromkeys(re.findall(r'(m\d+_fn_[0-9a-f]+\.asm#L\d+(?:-L\d+)?)\b', cells[3])))
                proofs.append(dict(claim=cells[1].strip().replace('\\|','|'), module=origin[1], address=origin[2],
                                   function=origin[3], asm=['evidence/'+ref for ref in evidence]))
        logic = block[1].strip() if block and any(p['asm'] for p in proofs) and status in ('verified','inferred','hypothesis') else None
        # not_found describes the requested higher-level policy, not the absence of local code.
        observed = block[1].strip() if block and proofs and status in ('not_found','hardware_asic') else None
        sections.append(dict(id=key,status=status,scope=scope,document=path,logic=logic,
                             observed_fragment=observed,
                             asm=['evidence/'+ref for ref in refs], proofs=proofs, behavioral_test='not_run_by_atlas'))
        primary = primary_in_chapter(text)
        if primary:
            sections[-1]['primary_mechanism'] = key + '.mechanism.' + primary
    if not status.startswith('BLOCKED:') and status != 'STATIC_ONLY':
        from .reading import source_pages
        pages = source_pages(root)
        for name in SUBSYSTEMS:
            path = f'subsystems/{name}.md'
            text = pages[path] if pages else (root/path).read_text(encoding='utf-8')
            tag,_,scope=text.splitlines()[0].removeprefix('**Статус:** ').partition(' — ')
            add(name,tag,scope,text,path)
        other = pages['other.md'] if pages else (root/'other.md').read_text(encoding='utf-8')
        scope = other.splitlines()[0].partition(' — ')[2]
        for m in re.finditer(r'^## ([^\n]+) \(`(\w+)`\)\n(.*?)(?=^## |\Z)',other,re.S|re.M):
            tag=re.search(r'\*\*Статус:\*\* (\w+)',m[3])[1]
            add('other.'+m[2],tag,scope,m[3],'other.md')
    files = sorted([*root.glob('*.md'), *root.glob('*.yaml'), root/'structs.h', *root.glob('mechanisms.json'),
                    *root.glob('reading.json'),
                    *root.glob('provenance.json'), *root.glob('experiments.json'), *root.glob('catalog/*'),
                    *root.glob('traces.json'), *root.glob('replay/*'),
                    *(root/'subsystems').glob('*.md'), *(root/'evidence').glob('*')])
    # validate() has already hashed every listing while checking it against its owner and map.
    hashes = (evidence_hashes or {}).copy()
    for path in files:
        relative = path.relative_to(root).as_posix()
        if relative not in hashes:
            hashes[relative] = sha(path)
    def ids(label):
        row = re.search('^'+re.escape(label)+r'([m0-9, ]+)\.$',readme,re.M)
        return re.findall(r'\bm\d+\b',row[1]) if row else []
    opaque = re.search(r'^- Высокоэнтропийный payload: ([m0-9, ]+)\.',readme,re.M)
    coverage = dict(opaque=re.findall(r'\bm\d+\b',opaque[1]) if opaque else [],mapped=re.findall(r'^\| (m\d+): ISA /',readme,re.M),
                    unselected=ids('Не выбраны для анализа: '),
                    unresolved_packages=ids('Частично раскрытые контейнеры — ') or ids('Не установлено представление контроллерного кода: '),
                    unplaced=[dict(parent=m, file_offset=int(o), size=int(n)) for m,o,n in
                              re.findall(r'^- (m\d+): offset=(\d+), size=(\d+)\.$',readme,re.M)])
    handoff = _index(status, re.search(r'\| SHA-256 \| `([0-9a-f]{64})`', readme)[1], sections, coverage, hashes)
    unsubmitted = re.search(r'^Разделы без представленного результата — ([a-z_, ]+)\.$', readme, re.M)
    if unsubmitted:
        coverage['unsubmitted_sections'] = unsubmitted[1].split(', ')
    if (root / 'provenance.json').is_file():
        handoff['provenance'] = 'provenance.json'
        provenance = read_json(root / 'provenance.json')
        handoff['modules'] = _modules(provenance)
        from ..analysis.linked_calls import archived_peers
        for mid, peer in archived_peers(root, provenance):
            handoff['modules'][mid]['peer'] = peer
        coverage['mapped'] = list(handoff['modules'])
        coverage['functions'] = provenance['counts']
        coverage['decompiled_functions'] = sum(info.get('decompiled') is True for info in provenance['evidence'].values())
        if provenance.get('static_data_version') == 1:
            modules = list(provenance['modules'].values())
            coverage['static_data'] = dict(objects=sum(len(m['data_objects']) for m in modules),
                                           archived_bytes=sum(m['static_data']['size'] for m in modules),
                                           unbacked_spans=sum(len(m['static_data']['gaps']) for m in modules))
        if provenance.get('artifact_coverage_version') in (1, 2):
            artifacts = provenance['artifacts']
            coverage['artifacts'] = artifacts
            coverage['targets'] = targets(artifacts, with_offsets=provenance['artifact_coverage_version'] >= 2)
            coverage.update(origins(artifacts, coverage['mapped']))
            handoff['observations'] = [item for record in artifacts for item in observations(record)]
            coverage['unidentified'] = [r['id'] for r in artifacts if r['status'] == 'unidentified']
            coverage['extraction_issues'] = {r['id']: r['extraction_issues'] for r in artifacts if r.get('extraction_issues')}
            coverage['unplaced'] = [dict(parent=r['id'], file_offset=s['offset'], size=s['size'],
                                         **({'artifact': s['artifact']} if 'artifact' in s else {}))
                                    for r in artifacts for s in r.get('unplaced', [])]
    if (root / 'mechanisms.json').is_file():
        records = read_json(root / 'mechanisms.json')['mechanisms']
        handoff['mechanisms'] = 'mechanisms.json'
        handoff['mechanism_ids'] = [row['claim_id'] for row in records]
        for section in sections:
            if section['id'] in SUBSYSTEMS:
                section['mechanism_ids'] = [row['claim_id'] for row in records if row['subsystem'] == section['id']]
    if (root / 'replay').is_dir():
        handoff['local_replay'] = _replay(read_json(root/'replay/evidence.json'))
    if (root/'experiments.json').is_file() and (root/'provenance.json').is_file():
        from ..simulation.experiments import experiment_index
        handoff['experiments'] = experiment_index(root, provenance)
    return handoff
