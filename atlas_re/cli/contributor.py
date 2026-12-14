"""Contributor checks and local handoff to the team's results checkout."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from .launcher import _image, docker_command
from ..common import read_json, sha


def _dossier_files(folder):
    files = set()
    for path in folder.rglob('*'):
        if path.is_symlink() or path.name.startswith('.') or not (path.is_dir() or path.is_file()):
            raise ValueError('unexpected dossier entry: ' + str(path))
        if path.is_file():
            files.add(path.relative_to(folder).as_posix())
    return files


def copy_result(folder, repo):
    """Validate a snapshot, then install it once. Git remains under user control."""
    if folder.is_symlink() or not (folder/'simulator.json').is_file():
        raise ValueError('expected one complete Atlas dossier with simulator.json')
    folder = folder.resolve(strict=True)
    if folder.name.startswith('.') or not folder.name.isprintable():
        raise ValueError('name the dossier after its model and release, e.g. crucial_mx500_m3cr023')
    repo = repo.resolve()
    checkout = Path(__file__).resolve().parents[2]
    if (not (repo/'.git').exists() or repo.is_relative_to(checkout) or (repo/'atlas_re/run.py').is_file()
            or repo.is_relative_to(folder) or folder.is_relative_to(repo)):
        raise ValueError('expected a separate checkout of NVMe-simulator/atlas-results at ' + str(repo))
    parent = repo/'devices'
    dest = parent/folder.name
    if parent.is_symlink() or dest.is_symlink():
        raise ValueError('refusing a redirected destination: ' + str(dest))
    files = _dossier_files(folder)
    index = read_json(folder/'simulator.json')
    if (not isinstance(index, dict) or not isinstance(index.get('sha256'), dict)
            or files != set(index['sha256']) | {'simulator.json'}):
        raise ValueError('dossier files differ from simulator.json')
    index_hash = sha(folder/'simulator.json')
    with tempfile.TemporaryDirectory(prefix='.atlas-copy-', dir=repo) as tmp:
        staged = Path(tmp)/folder.name
        shutil.copytree(folder, staged, symlinks=True)
        # Use the same validation command for native installs and the Docker fallback.
        # The container sees only the read-only staged dossier, never the Git checkout.
        cmd = [sys.executable, *(['-S'] if sys.flags.no_site else []),
               '-m', 'atlas_re.run', 'validate', str(staged)]
        proc = subprocess.run(cmd, cwd=checkout, stdout=subprocess.PIPE, text=True)
        if proc.returncode:
            raise ValueError('result failed validation: ' + proc.stdout.strip())
        result = json.loads(proc.stdout)
        if (not result.get('ok') or read_json(staged/'simulator.json') != index
                or sha(staged/'simulator.json') != index_hash):
            raise ValueError('dossier changed during validation')
        parent.mkdir(exist_ok=True)
        if parent.is_symlink() or dest.is_symlink():
            raise ValueError('result destination changed during validation')
        # A teammate may repeat the command after an agent has prepared the same copy.
        copied = not dest.exists()
        if copied:
            staged.rename(dest)
        else:
            expected = {**index['sha256'], 'simulator.json': index_hash}
            if _dossier_files(dest) != files or any(sha(dest/name) != value for name, value in expected.items()):
                raise ValueError('refusing to overwrite a different result: ' + str(dest))
    return dict(result, results=str(dest), copied=copied, source_sha256=index['source_sha256'], mode=index['mode'])


def refresh_dossier(folder, out, *, names=None, unpack=False):
    """Rebuild the presentation from a verified snapshot, without opening the source image."""
    from ..common import canonical, write_json
    from ..dossier.catalog import PACK, store_catalog
    from ..dossier.handoff import simulator_index
    from ..model import require
    from ..validator import validate
    from .launcher import _move_result

    require(not folder.is_symlink() and (folder/'simulator.json').is_file(), 'expected an Atlas dossier')
    require(not out.exists() and not out.is_symlink() and not out.resolve().is_relative_to(folder.resolve()),
            'choose a new output directory outside the dossier')
    files = _dossier_files(folder)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.atlas-refresh-', dir=out.parent) as tmp:
        target = Path(tmp)/'snapshot'
        shutil.copytree(folder, target, symlinks=True)
        require(_dossier_files(target) == files, 'dossier changed while copying')
        validate(target)
        before = read_json(target/'simulator.json')
        require(files == set(before['sha256']) | {'simulator.json'}, 'dossier files differ from simulator.json')
        require(not names or before['mode'] == 'reviewed', 'symbol names require a reviewed dossier')
        if before['mode'] == 'reviewed':
            from ..dossier.reading import stage_reading
            labels = read_json(names) if names else None
            require(not names or isinstance(labels, dict), 'expected a JSON object with symbol names')
            stage_reading(target, labels)
        if before['mode'] != 'replay_only':
            store_catalog(target, unpack=unpack)
            after = simulator_index(target)
            # Presentation and storage may change, all simulator inputs must survive.
            def semantic(index):
                return canonical({k: v for k, v in index.items() if k != 'sha256'})
            require(semantic(before) == semantic(after), 'refresh changed the machine-readable analysis')
            write_json(target/'simulator.json', after)
        result = validate(target)
        _move_result(target, out)
    return dict(out=str(out), index=str(out/'simulator.json'), validation=result, mode=before['mode'],
                source_sha256=before['source_sha256'], operations=len(before.get('mechanism_ids', [])),
                packed=(out/PACK).is_file())


def _snapshot(root, target):
    """Include parser edits, fixtures and harness files. Leave local runs and imports behind."""
    from scripts.sync import generate
    ignore = shutil.ignore_patterns('__pycache__', '*.pyc', '*.cab', '*.iso', '.atlas-re')

    def exclude(path, names):
        skipped = ignore(path, names)
        if Path(path) == root/'tests':
            skipped.add('evidence')
        return skipped

    for name in ('atlas_re', 'scripts', 'tests', 'examples'):
        shutil.copytree(root/name, target/name, symlinks=True, ignore=exclude)
    profiles = set(generate())
    for name in sorted(profiles | {'run.py', 'SKILL.md', 'PROMPT_REVERSER.md', 'PROMPT_SKEPTIC.md'}):
        if (root/name).is_file() and not (target/name).exists():
            (target/name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root/name, target/name, follow_symlinks=False)


def _steps(args):
    if not args.example:
        yield 'profiles', ['scripts/sync.py', '--check']
        yield 'unit', ['-m', 'unittest', 'discover', '-s', 'tests', '-p', args.quick or 'test*.py']
    if not args.quick:
        yield 'decoder_example', ['tests/contributor_smoke.py']
        if not args.example:
            yield 'ghidra', ['tests/ghidra_smoke.py']
            yield 'discovery', ['tests/discovery_smoke.py']


def check_checkout(args, *, isolated):
    root = Path(__file__).resolve().parents[2]
    if not (root/'tests/contributor_smoke.py').is_file():
        raise ValueError('check requires a source checkout, use ./run.py check there')
    if args.quick is not None and (not args.quick.startswith('test') or '/' in args.quick
                                  or not any(p.is_file() and p.suffix == '.py'
                                             for p in (root/'tests').rglob(args.quick))):
        raise ValueError('expected a matching test filename, e.g. --quick "test_smi*.py"')
    if isolated:
        image = _image(root)
        with tempfile.TemporaryDirectory(prefix='atlas-check-') as name:
            _snapshot(root, Path(name))
            selection = ['--example'] if args.example else (['--quick', args.quick] if args.quick else [])
            return subprocess.call([*docker_command(), '-v', f'{name}:/repo:ro', image,
                                    'python', 'run.py', 'check', *selection])

    done = []
    env = dict(os.environ, ATLAS_NATIVE='1', PYTHONDONTWRITEBYTECODE='1', PYTHONPATH=str(root))
    for label, command in _steps(args):
        print(f'[Atlas] {label}', file=sys.stderr, flush=True)
        proc = subprocess.run([sys.executable, *command], cwd=root, env=env, stdout=sys.stderr)
        if proc.returncode:
            print(json.dumps(dict(status='ERROR', failed=label, passed=done)))
            return 1
        done.append(label)
    print(json.dumps(dict(status='OK', passed=done)))
    return 0
