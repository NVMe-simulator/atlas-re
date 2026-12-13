"""Run a registered local experiment and locate its actual bytes in a validated archive."""
from ..dossier.artifacts import location
from ..common import read_json
from ..dossier.lookup import Archive
from ..model import require
from .replay_bundle import checked_revision, collect_member, execute, recipe_for


def _member_offset(artifacts, mid, record):
    """Trace only direct, contiguous member slices. A transport transform breaks this relation."""
    offset = 0
    for _ in range(len(artifacts)):
        item = artifacts[mid]
        if (item['sha256'], item['name']) == (record['member_sha256'], record['member']):
            return offset
        loc = item.get('location') or location(item['method'], item['offset'])
        if loc['kind'] != 'parent_file_extent':
            return None
        offset += loc['parent_file_offset']
        mid = item['parent']
    return None


def _mapped_spans(records, areas, record):
    """Same coordinate rule for the live load map and the frozen file-backed ranges."""
    artifacts = {r['id']: r for r in records}
    for mid, areas_for_module in areas.items():
        offset = _member_offset(artifacts, mid, record)
        if offset is None:
            continue
        for name, span in record['evidence'].items():
            size = span['size']
            for file_offset, start, length in areas_for_module:
                delta = span['member_offset'] - offset - file_offset
                if not 0 <= delta <= length-size:
                    continue
                va = start + delta
                if span.get('va', va) == va:
                    yield name, span, mid, va


def read_replay_data(recipe, records, load_map, read_memory):
    """Archive mapped constants and instruction bytes even when no listing covers them."""
    record = collect_member(recipe, records)
    areas = {mid: [(r['file_offset'], r['va'], r['file_size']) for r in bank['regions']]
             for mid, bank in load_map.items()}
    for name, span, mid, va in _mapped_spans(records, areas, record):
        response = read_memory(module=mid, address=hex(va), size=span['size'])
        require(response['bytes'] == span['hex'], 'replay bytes differ from loaded memory: ' + name)


def evidence_links(archive, record):
    """Do not infer a function, VA or model scope from a filename or a coincident byte sequence."""
    results = {name: dict(member_offset=span['member_offset'], size=span['size'], matches=[])
               for name, span in record['evidence'].items()}
    areas = {mid: [(r['file_offset'], r['start'], r['end']-r['start']) for r in bank['backed']]
             for mid, bank in archive.manifest.get('modules', {}).items()}
    for name, span, mid, va in _mapped_spans(archive.manifest.get('artifacts', []), areas, record):
        size = span['size']
        lookup = archive.lookup(mid, va, size)
        for fragment in lookup['fragments']:
            at = int(fragment['address'], 16)-va
            value = fragment['bytes']
            require(span['hex'][2*at:2*at+len(value)] == value,
                    'replay bytes differ from archived data: '+name)
        matches = results[name]['matches']
        matches.append(dict(module=mid, va=va, archived_bytes=size-sum(g['size'] for g in lookup['unavailable']),
                            functions=lookup['functions'],
                            mechanisms_citing_these_functions=lookup['mechanisms_citing_these_functions']))
    return results


def replay_dossier(folder):
    archive = Archive(folder)
    index = read_json(archive.root/'simulator.json')
    if index.get('experiments'):
        from .experiments import read_specs, run_experiments
        specs = read_specs(archive.root/'experiments.json')
        tests = run_experiments(archive, specs)
        if index['experiments'].get('recording'):
            from .recording import compare_recording
            tests = compare_recording(archive, tests)
        if not index.get('local_replay'):
            return tests
    require(index.get('local_replay'), 'no registered behavior test for this dossier')
    recipe = recipe_for(index['source_sha256'])
    require(recipe, 'no registered model for this release')
    record = read_json(archive.root/'replay/evidence.json')
    record, revision = checked_revision(archive.root/'replay', recipe, record)
    result = execute(recipe, record)
    report = dict(status='REPLAYED', source_sha256=index['source_sha256'], mode=index['mode'],
                  dossier_status=index['dossier_status'], model=recipe['model'], revision=revision, validation=archive.verification,
                  scope=recipe['scope'], conditions=recipe['conditions'], effect=recipe['effect'],
                  example_ru=recipe['example_ru'], evidence=evidence_links(archive, record), local_behavior_test=result)
    if index.get('experiments'):
        report['instruction_tests'] = tests
        if report['instruction_tests']['status'] != 'PASSED':
            report['status'] = report['instruction_tests']['status']
    return report
