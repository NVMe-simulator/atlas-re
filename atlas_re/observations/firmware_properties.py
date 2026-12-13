"""Read the update program's restricted firmware.properties format as data."""
from pathlib import PurePosixPath
import re

from ..common import digest
from ..model import require

DESCRIPTION = ('Поле observations содержит объявления firmware.properties из программы обновления. '
               'Единицы capacity, соответствие образу и фактическую ёмкость нужно проверять отдельно.')
_LIMIT = 8192
_TOKEN = r'[A-Za-z0-9][A-Za-z0-9._+-]{0,63}'
_ASSIGNMENTS = {'drive_model', 'firmware_type', 'capacity'}


def _parse(raw):
    """Only parse complete, unambiguous declarations. Do not follow references."""
    if not 0 < len(raw) <= _LIMIT or re.search(rb'[^\r\n -~]', raw):
        return
    lines = raw.decode('ascii').splitlines()
    if not lines or lines[0] != 'pkg_ver=2':
        return
    versions = {}
    current = None
    for line in lines[1:]:
        if m := re.fullmatch(r'\[('+_TOKEN+r')\]', line):
            if m[1] in versions:
                return
            current = versions[m[1]] = {}
            continue
        key, sep, value = line.partition('=')
        if current is None or not sep or key not in _ASSIGNMENTS or key in current:
            return
        if key == 'capacity':
            if not re.fullmatch(r'[1-9][0-9]{0,8}(?:,[1-9][0-9]{0,8}){0,31}', value):
                return
            value = list(map(int, value.split(',')))
            if len(set(value)) != len(value):
                return
        elif not re.fullmatch(_TOKEN, value):
            return
        current[key] = value
    if 0 < len(versions) <= 32 and all(v.keys() == _ASSIGNMENTS for v in versions.values()):
        return [dict(section=key, **values) for key, values in versions.items()]


def matches(name, data):
    return PurePosixPath(name.replace('\\', '/')).name.lower() == 'firmware.properties' and bool(_parse(data))


def applies(record):
    return (record.get('role') == 'package_metadata' and record.get('parent') is not None
            and PurePosixPath(record['name'].replace('\\', '/')).name.lower() == 'firmware.properties'
            and record['size'] <= _LIMIT)


def find_tables(data, record):
    if _parse(data):
        return data.decode('ascii')


def observations(record):
    text = record['firmware_properties']
    require(isinstance(text, str) and text.isascii() and len(text) == record['size'], 'invalid firmware properties')
    raw = text.encode('ascii')
    versions = _parse(raw)
    require(versions and digest(raw) == record['sha256'], 'firmware properties differ from package member')
    return [dict(kind='firmware_properties', status='observed', scope='updater_declaration',
                 artifact=record['id'], artifact_sha256=record['sha256'], size=record['size'],
                 pkg_ver=2, profiles=versions)]


def linux_settings(name, data):
    """Tiny Core CPIO members. Names alone cannot exclude a binary from triage."""
    if not 0 < len(data) <= _LIMIT or re.search(rb'[^\t\r\n -~]', data):
        return False
    path = PurePosixPath(name)
    lines = data.splitlines()
    if path.as_posix() in ('opt/.filetool.lst', 'opt/.xfiletool.lst'):
        return all(re.fullmatch(rb'[A-Za-z0-9_./+-]+', line) for line in lines)
    if path.as_posix() == 'opt/tcemirror':
        return len(lines) == 1 and bool(re.fullmatch(rb'https?://[A-Za-z0-9_./:-]+', lines[0]))
    if path.as_posix() == 'root/.Xdefaults':
        return all(re.fullmatch(rb'[A-Za-z0-9_.*-]+:[ \t]*[ -~]+', line) for line in lines)
    if path.parent.as_posix() == 'tmp' and re.fullmatch(r'[0-9]+-tc\.rules', path.name):
        return all(re.fullmatch(rb'(?:KERNEL==|ACTION==|LABEL=)"[\t -~]+"', line) for line in lines)
    return False
