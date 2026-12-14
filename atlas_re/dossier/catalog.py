"""Lossless storage for listings without Markdown links. Referenced files stay in evidence/."""
import gzip
import io
import json
import re
import zlib

from ..common import canonical, read_json, write_json
from ..model import require


PACK = 'catalog/listings.json.gz'
# Keep the optional browser and CLI readers within a predictable memory budget.
LIMIT = 64 * 1024 * 1024


def read_catalog(root):
    path = root / PACK
    if not path.exists():
        return None
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= LIMIT, 'invalid catalog archive')
    try:
        stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw = stream.decompress(path.read_bytes(), LIMIT + 1)
        require(len(raw) <= LIMIT and stream.eof and not stream.unused_data,
                'truncated, oversized or concatenated catalog archive')
        files = json.loads(raw)
    except (zlib.error, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError('invalid compressed catalog') from exc
    require(isinstance(files, dict) and files and
            all(re.fullmatch(r'm[0-9]+_fn_(?:0|[1-9a-f][0-9a-f]*)\.(?:asm|c)', name) and isinstance(text, str)
                for name, text in files.items()) and canonical(files) == raw, 'invalid catalog listing set')
    return files


def store_catalog(root, *, unpack=False, minimum=2):
    """Only modify a private publication snapshot, never the input dossier."""
    path = root / PACK
    manifest = root / 'provenance.json'
    if unpack:
        packed = read_catalog(root)
        if packed:
            for name, text in packed.items():
                with (path.parent / name).open('xb') as f:
                    f.write(text.encode('utf-8'))
            path.unlink()
            write_json(manifest, read_json(manifest))
        return
    if path.exists():
        return
    files = [p for p in (root / 'catalog').glob('*') if p.suffix in ('.asm', '.c')]
    if len(files) < minimum or sum(p.stat().st_size for p in files) > LIMIT:
        return
    raw = canonical({p.name: p.read_bytes().decode('utf-8') for p in files})
    if len(raw) > LIMIT:
        return
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode='wb', mtime=0, compresslevel=9) as f:
        f.write(raw)
    if len(buf.getbuffer()) > LIMIT:
        return
    path.write_bytes(buf.getvalue())
    for p in files:
        p.unlink()
    # Leave provenance as ordinary JSON for direct use by the simulator and viewer.
    # Keep key order so unpacking restores the original pretty-printed manifest.
    manifest.write_text(json.dumps(read_json(manifest), ensure_ascii=False, separators=(',', ':')) + '\n',
                        encoding='utf-8')
