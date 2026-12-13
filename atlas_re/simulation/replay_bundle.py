"""Package bounded, previously tested simulator operations for exact, pinned releases.

Independent of discovery and review: never upgrades a map or a chapter verdict.
Detached validation checks content without importing Unicorn or executing dossier code.
"""
from copy import deepcopy
from pathlib import Path
import re
import shutil

from ..common import canonical, digest, read_json, write_json
from ..model import require


MODELS = Path(__file__).resolve().parents[1]/'replays'
LINK = '[Воспроизведение на инструкциях контроллера](replay/evidence.json)'
REPLAY_NOTE = (f'\n## Локальный тест для симулятора\n\n{LINK}. Из корня Atlas выполните '
               '`./run.py replay DIR`, заменив `DIR` путём к этой папке. В образе Atlas из проверенной '
               'папки доступен и прямой запуск `python -I replay/run.py`. Там же приведены модель и матрица входов. '
               'Этот тест охватывает отдельные переходы данного выпуска. Он не меняет выводы независимого ревью '
               'и не проверяет время NAND.\n')


def recipe_for(source_sha):
    return read_json(MODELS / 'recipes.json').get(source_sha)


def collect(recipe, member):
    require(digest(member) == recipe['member_sha256'], 'replay member SHA-256 mismatch')
    result = deepcopy(recipe)
    for span in result['evidence'].values():
        start = span['member_offset']
        span['hex'] = member[start:start+span['size']].hex()
    check_record(recipe, result)
    return result


def check_record(recipe, record):
    require(isinstance(record, dict) and isinstance(record.get('evidence'), dict)
            and record['evidence'].keys() == recipe['evidence'].keys(), 'invalid replay evidence spans')
    layout = deepcopy(record)
    chunks = []
    for key, span in recipe['evidence'].items():
        item = layout['evidence'][key]
        require(isinstance(item, dict) and isinstance(item.get('hex'), str) and len(item['hex']) == span['size']*2,
                'invalid replay span')
        raw = bytes.fromhex(item.pop('hex'))
        require(len(raw) == span['size'], 'replay span length mismatch')
        chunks.append(raw)
    require(canonical(layout) == canonical(recipe) and digest(b''.join(chunks)) == recipe['evidence_sha256'],
            'replay coordinates, identity or bytes differ from pinned evidence')


def collect_member(recipe, records):
    matches = [r for r in records if r['name'] == recipe['member'] and r['sha256'] == recipe['member_sha256']]
    require(len(matches) == 1, 'pinned replay member missing or ambiguous')
    return collect(recipe, Path(matches[0]['path']).read_bytes())


def stage_replay(root, source_sha, records):
    recipe = recipe_for(source_sha)
    if recipe is None:
        return False
    record = collect_member(recipe, records)
    folder = root / 'replay'
    folder.mkdir()
    write_json(folder / 'evidence.json', record)
    shutil.copyfile(MODELS / (recipe['program']+'.py'), folder / 'run.py')
    with (root / 'README.md').open('a', encoding='utf-8') as out:
        out.write(_note(recipe))
    return True


def _intro(recipe):
    source_sha = recipe['source_sha256']
    return (
        f"# {recipe['model']}\n\n**Статус:** REPLAY_ONLY\n\n"
        f"Вход: `{recipe['source_file']}`, SHA-256 `{source_sha}`. "
        f"Вложение: `{recipe['member']}`, SHA-256 `{recipe['member_sha256']}`.\n\n"
        "Только измеренные локальные операции. Это не обзор подсистем, не отчёт Ghidra "
        "и не новое независимое ревью. FTL, GC, вытеснение кэша и арбитраж NAND этим тестом не проверены.\n"
    )


def _note(recipe):
    # Bare hex in a replay example is an input value, e.g. an IRQ mask.
    # Preserve module-qualified addresses and keep the evidence JSON intact.
    example = re.sub(r'(?<![\w:])0x[0-9a-fA-F]+\b', r'literal(\g<0>)', recipe['example_ru'])
    return REPLAY_NOTE + f"\nСреда: {recipe['requires']}.\n\n{example}\n"


def checked_revision(folder, recipe, record):
    """Match the exact installed release or an explicitly pinned earlier publication.

    A historical driver is never imported. Only the effect description may
    have been revised. All coordinates, lengths, bytes and conditions must
    still satisfy the current recipe.
    """
    archived = digest((folder/'run.py').read_bytes())
    installed = digest((MODELS/(recipe['program']+'.py')).read_bytes())
    revisions = MODELS/'revisions.json'
    previous = read_json(revisions).get(digest(canonical(record))) if revisions.is_file() else None
    if previous is not None and previous == archived:
        current = dict(record, effect=recipe['effect'])
        status = 'updated'
    else:
        require(archived == installed, 'replay program differs from pinned model')
        current = record
        status = 'current'
    check_record(recipe, current)
    return current, dict(status=status, archived_sha256=archived, installed_sha256=installed)


def check_bundle(root, source_sha, artifacts):
    folder = root / 'replay'
    recipe = recipe_for(source_sha)
    require(recipe and {p.name for p in folder.iterdir()} == {'run.py','evidence.json'}, 'unknown replay bundle')
    require(len([a for a in artifacts if a['name'] == recipe['member'] and a['sha256'] == recipe['member_sha256']]) == 1,
            'replay not bound to a dossier member')
    checked_revision(folder, recipe, read_json(folder/'evidence.json'))


def validate_replay_only(root):
    from ..dossier.handoff import replay_index

    folder = root/'replay'
    require(not folder.is_symlink() and folder.is_dir() and
            {p.name for p in folder.iterdir()} == {'run.py','evidence.json'}, 'invalid standalone replay directory')
    for path in (root/'README.md', root/'simulator.json', folder/'run.py', folder/'evidence.json'):
        require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 2<<20,
                'invalid standalone replay file: '+path.name)
    record=read_json(folder/'evidence.json')
    require(isinstance(record,dict) and isinstance(record.get('source_sha256'),str),'invalid standalone replay record')
    recipe=recipe_for(record['source_sha256'])
    require(recipe is not None, 'unknown standalone replay identity')
    require((root/'README.md').read_text(encoding='utf-8') == _intro(recipe)+_note(recipe),
            'standalone README differs from registered replay')
    checked_revision(folder, recipe, record)
    require(canonical(read_json(root/'simulator.json')) == canonical(replay_index(root,record)),
            'standalone simulator index differs from replay')
    return dict(ok=True, verification='pinned_replay_integrity', input_hash_checked=False,
                checked_module_binaries=0, behavioral_equivalence='not_tested')


def execute(recipe, record):
    """Run only the installed implementation for this hash, never import code from a dossier."""
    from importlib import import_module
    check_record(recipe, record)
    if recipe['program'] == 'mx500':
        import pyghidra
        pyghidra.start()
    program = import_module('atlas_re.replays.' + recipe['program'])
    return program.replay(record)


def export_replay(source, out, base_dossier=None, *, test=False):
    """Fast path for known releases. Publish only to a new directory, without a live worker."""
    from tempfile import TemporaryDirectory
    from ..common import sha
    from ..triage import Extractor
    from ..flow import save_source
    from ..dossier.handoff import replay_index, simulator_index
    from ..validator import validate

    out = Path(out).absolute()
    require(not out.exists() and not out.is_symlink(), 'output already exists')
    if base_dossier:
        base_dossier = Path(base_dossier).resolve()
        require(not out.resolve().is_relative_to(base_dossier), 'output inside base dossier')
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix='.atlas-replay-', dir=out.parent) as tmp:
        work = Path(tmp)
        cab = save_source(str(source), work / 'input')
        source_sha = sha(cab)
        recipe = recipe_for(source_sha)
        require(recipe, 'no bounded replay registered for this input; use normal prepare')
        extractor = Extractor(work / 'extracted', {})
        extractor.extract(cab)
        records = extractor.records
        target = work / 'result'
        if base_dossier:
            validate(base_dossier)
            manifest = read_json(base_dossier / 'provenance.json')
            require(manifest['source_sha256'] == source_sha and manifest['modules'] and not (base_dossier/'replay').exists(),
                    'base dossier is blocked, already augmented, or belongs to a different source')
            shutil.copytree(base_dossier, target)
        else:
            target.mkdir()
            (target/'README.md').write_text(_intro(recipe),encoding='utf-8')
        stage_replay(target, source_sha, records)
        check_bundle(target, source_sha, records)
        index = simulator_index(target) if base_dossier else replay_index(target, recipe)
        write_json(target / 'simulator.json', index)
        validation = validate(target)
        validation['input_hash_checked'] = True
        comparison = execute(recipe, read_json(target/'replay/evidence.json')) if test else None
        require(not out.exists() and not out.is_symlink(), 'output already exists')
        target.rename(out)
    result = dict(out=str(out), validation=validation, command='python -I replay/run.py')
    if comparison is not None:
        result['local_behavior_test'] = comparison
    return result
