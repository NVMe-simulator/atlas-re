#!/usr/bin/env python3
"""Check staged Git blobs and optionally every commit since a base revision.

This is a release hygiene check, not an assurance that arbitrary text is public.
Errors name only the path and the rule; never print the matched content.
"""
import argparse
from hashlib import sha256
import json
from pathlib import PurePosixPath
import re
import subprocess
import sys

# Only reproducible synthetic ARM fixtures belong in the public tree.
BINARY = {
    'examples/fixture.elf': 'b3ae58c580b60d377479c9ce743fe8dd4e301df22b2700bde682e73d3dbb2b7a',
    'tests/fixtures/discovery.elf': '3d5ed02fbdb10fafbd9761a0de22dd0c26abe3749b4d7e65cf67916a6e0cfb85',
}

FORBIDDEN = {'.atlas-re','.atlas-re-runs','.venv','.ruff_cache','__pycache__','node_modules','.pytest_cache'}
BLOCKED_EXTENSIONS = {'.iso','.cab','.enc','.fluf','.zip','.7z','.tgz','.tar','.gz','.gpr','.log','.pem','.key','.p12'}
SECRETS = re.compile(rb'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\b(?:github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{36,}|AKIA[A-Z0-9]{16}|sk-proj-[A-Za-z0-9_-]{40,})\b')
MAX_BYTES = 2 << 20


def has_firmware_span(value):
    """Replay exports and research results embed member bytes alongside offsets."""
    if isinstance(value, dict):
        if 'member_offset' in value and isinstance(value.get('hex'), str) and value['hex']:
            return True
        return any(has_firmware_span(v) for v in value.values())
    if isinstance(value, list):
        return any(has_firmware_span(v) for v in value)
    return False


def private_path(path):
    p = PurePosixPath(path)
    return (p.suffix.lower() in BLOCKED_EXTENSIONS or p.name.startswith('.env') or
            p.name in ('session.json','settings.local.json','id_rsa','id_ed25519') or
            bool(set(p.parts) & FORBIDDEN) or p.parts[0] in ('private','inputs','downloads','devices','releases','atlas-results') or
            p.parts[:2] == ('tests', 'evidence') or any(s.endswith('.rep') for s in p.parts))


def check(path, data):
    p = PurePosixPath(path)
    if p.name == 'simulator.json' and path != 'examples/device_fixture/simulator.json':
        return 'put the complete device dossier in atlas-results'
    if private_path(path):
        return 'local input, credential, or working state'
    if path in BINARY:
        return None if sha256(data).hexdigest() == BINARY[path] else 'fixture or evidence hash changed'
    if p.suffix.lower() in ('.elf','.bin','.exe','.dll','.so','.whl') or b'\0' in data:
        return 'unreviewed binary'
    try:
        data.decode('utf-8')
    except UnicodeError:
        return 'not UTF-8 text or a pinned binary'
    if p.suffix.lower() == '.json':
        try:
            if has_firmware_span(json.loads(data)):
                return 'embedded firmware bytes in JSON'
        except (ValueError, RecursionError):
            return 'invalid or excessively nested JSON'
    if path == '.codex/config.toml':
        import tomllib
        try:
            config = tomllib.loads(data.decode('utf-8'))
        except tomllib.TOMLDecodeError:
            return 'invalid Codex profile'
        if any('tools' in server for server in config.get('mcp_servers', {}).values()):
            return 'local Codex tool approvals'
    if SECRETS.search(data):
        return 'credential pattern'
    if re.search(rb'^(?:<<<<<<< |>>>>>>> )',data,re.M):
        return 'unresolved merge marker'
    return None


def git_output(*args):
    return subprocess.check_output(['git', *args])


def entries(commits):
    # A renamed blob must be checked under each name. Include all parents of merges.
    for rev in commits:
        for line in git_output('ls-tree', '--full-tree', '-rz', rev).split(b'\0')[:-1]:
            meta, path = line.split(b'\t', 1)
            mode, _, oid = meta.split()
            yield rev[:12], path, mode, oid
    for line in git_output('ls-files', '--full-name', '--stage', '-z', '--', ':/').split(b'\0')[:-1]:
        meta, path = line.split(b'\t', 1)
        mode, oid, stage = meta.split()
        yield 'index', path, mode if stage == b'0' else None, oid


def check_blob(git, path, mode, oid):
    if mode not in (b'100644', b'100755'):
        return 'unmerged or non-regular file'
    if private_path(path):
        return 'local input, credential, or working state'
    git.stdin.write(oid+b'\n')
    git.stdin.flush()
    actual, typ, size = git.stdout.readline().split()
    if actual != oid or typ != b'blob':
        raise ValueError('invalid Git object')
    size = int(size)
    if size > MAX_BYTES:
        reason = 'blob exceeds release size limit'
        for i in range(0, size, 65536):
            git.stdout.read(min(65536, size-i))
    else:
        reason = check(path, git.stdout.read(size))
    if git.stdout.read(1) != b'\n':
        raise ValueError('truncated Git response')
    return reason


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--since', metavar='BASE', help='also inspect all commits in BASE..HEAD')
    args = parser.parse_args()
    commits = []
    if args.since is not None:
        try:
            base = git_output('rev-parse', '--verify', '--end-of-options', args.since+'^{commit}').decode().strip()
            commits = git_output('rev-list', '--reverse', base+'..HEAD').decode().splitlines()
        except subprocess.CalledProcessError:
            parser.error('cannot resolve history, check BASE and fetch any missing commits')
    seen = set()
    staged = issues = 0
    with subprocess.Popen(['git', 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as git:
        for location, raw, mode, oid in entries(commits):
            staged += location == 'index'
            key = raw, mode, oid
            if key in seen:
                continue
            seen.add(key)
            path = raw.decode(errors='surrogateescape')
            reason = check_blob(git, path, mode, oid)
            if reason:
                issues += 1
                print(f'{location} {path!r}: {reason}', file=sys.stderr)
        git.stdin.close()
    if git.returncode:
        raise ValueError('cannot read Git blobs')
    print(f'{staged} staged paths, {len(commits)} commits, {issues} publication issues')
    return int(bool(issues))


if __name__ == '__main__':
    sys.exit(main())
