"""Capture the named banks of one release as a reproducible, uncompressed input."""
import os
from pathlib import Path
import stat
from urllib.parse import urlsplit
from zipfile import ZipFile, ZipInfo

from ..common import MAX_FILE_BYTES


def local_banks(source):
    name = str(source)
    if urlsplit(name).scheme in ('http', 'https'):
        return None
    path = Path(name)
    if path.is_dir():
        if path.is_symlink():
            raise ValueError('expected a bank directory, not a symlink')
        return path.resolve()


def separate_output(source, out):
    if out is not None and (folder := local_banks(source)) and Path(out).resolve().is_relative_to(folder):
        raise ValueError('choose an output outside the bank directory')


def _members(folder, limit):
    members = []
    total = 22  # ZIP end record
    for path in folder.iterdir():
        name = path.name
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or name.startswith('.') or '\\' in name
                or any(ord(c) < 32 or ord(c) == 127 for c in name) or not info.st_size):
            raise ValueError('expected a flat directory of nonempty bank files without hidden files or links')
        # Local and central headers, each with a copy of the encoded name.
        total += 76 + len(name.encode('utf-8'))*2 + info.st_size
        if total > limit or len(members) >= 4095:
            raise ValueError('bank directory exceeds extraction budget')
        members.append((name, info.st_size, info.st_mtime_ns, info.st_dev, info.st_ino))
    if not members:
        raise ValueError('empty bank directory')
    return sorted(members)


def snapshot(folder, destination, limit=MAX_FILE_BYTES):
    """Keep offsets, member hashes and peer selection identical across checkouts."""
    members = _members(folder, limit)
    target = destination/'atlas-banks.zip'
    with ZipFile(target, 'x', allowZip64=False) as archive:
        for name, size, _, dev, ino in members:
            header = ZipInfo(name)
            header.create_system = 3
            header.external_attr = (stat.S_IFREG | 0o644) << 16
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
            with os.fdopen(os.open(folder/name, flags), 'rb') as src, archive.open(header, 'w') as dst:
                info = os.fstat(src.fileno())
                if (dev, ino) != (info.st_dev, info.st_ino) or not stat.S_ISREG(info.st_mode):
                    raise ValueError('bank file replaced during capture')
                remaining = size
                while remaining:
                    data = src.read(min(remaining, 1 << 20))
                    if not data:
                        raise ValueError('bank file truncated during capture')
                    dst.write(data)
                    remaining -= len(data)
                if src.read(1):
                    raise ValueError('bank file grew during capture')
    if target.stat().st_size > limit or _members(folder, limit) != members:
        raise ValueError('bank directory changed during capture')
    return target
