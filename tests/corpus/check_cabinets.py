"""Check Atlas's stored Cabinet maps against 7-Zip, including every member and physical block."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from atlas_re.containers.cabinet import stored_cabinet


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def independent_blocks(raw):
    """Corpus-specific oracle for a single folder, no reserve fields or compression."""
    check(raw[:4] == b'MSCF' and raw[26:28] == b'\x01\x00' and raw[30:32] == b'\0\0',
          'expected a single unreserved folder')
    pos, count, compression = struct.unpack_from('<IHH', raw, 36)
    check(compression == 0, 'compression not in this cohort')
    blocks = {}
    for _ in range(count):
        saved, n, unpacked = struct.unpack_from('<IHH', raw, pos)
        check(n == unpacked and n > 0, 'not a direct extent')
        body = raw[pos+4:pos+8+n]
        # Independent bytewise fold with a reversed partial word.
        end = len(body) & ~3
        lanes = [0]*4
        for i, byte in enumerate(body[:end]+body[end:][::-1]):
            lanes[i % 4] ^= byte
        check(saved and int.from_bytes(bytes(lanes), 'little') == saved, 'invalid block checksum')
        blocks[pos+8] = n
        pos += 8+n
    check(pos == len(raw), 'unexpected trailing bytes')
    return blocks


def verify(file, binary):
    raw = file.read_bytes()
    parsed = stored_cabinet(raw)
    check(parsed, 'unrecognized Cabinet '+file.name)
    blocks = independent_blocks(raw)
    check(len(blocks) == parsed.blocks == parsed.checksums, 'checked count mismatch')
    listing = subprocess.check_output([binary, 'l', '-slt', '-ba', '--', str(file)]).decode()
    files = [r[7:] for r in listing.splitlines() if r.startswith('Path = ')]
    check(sorted(files) == sorted(m.name for m in parsed.members), 'archive member mismatch')
    bank = []
    observed = []
    for member in parsed.members:
        expected = subprocess.check_output([binary, 'x', '-so', '-spd', '--', str(file), member.name])
        check(expected == member.read(raw), '7-Zip output mismatch')
        cursor = 0
        for seg in member.segments:
            phys, n = seg['parent_file_offset'], seg['size']
            check(seg['file_offset'] == cursor and n > 0 and expected[cursor:cursor+n] == raw[phys:phys+n],
                  'incorrect segment')
            observed.append((phys, n))
            cursor += n
        check(cursor == member.size == len(expected), 'different member length')
        bank.append([sha(expected), member.segments])
    data = iter(sorted(observed))
    for pos, n in blocks.items():
        while n:
            start, length = next(data)
            check(start == pos and 0 < length <= n, 'CAB header or gap included in a member')
            pos += length
            n -= length
    check(next(data, None) is None, 'additional segment')
    fingerprint = sha(json.dumps(bank, sort_keys=True, separators=(',', ':')).encode())
    return dict(blocks=len(blocks), members=len(bank), segments=len(observed), map_sha256=fingerprint)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('corpus', type=Path, nargs='+')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    binary = shutil.which('7zz') or shutil.which('7z')
    check(binary, '7-Zip is required for the independent check')
    files = {}
    for folder in args.corpus:
        check(folder.is_dir(), 'expected an input folder')
        for path in sorted(folder.glob('*.cab')):
            if path.is_file() and not path.is_symlink():
                files[sha(path.read_bytes())] = path
    check(files, 'no .cab inputs')
    cases = {}
    total = Counter()
    for key, path in sorted(files.items()):
        row = verify(path, binary)
        cases[key] = row
        total.update({k: v for k, v in row.items() if isinstance(v, int)})
    result = dict(suite='stored_cabinets', cases=cases, unique=len(cases), **total)
    args.output.parent.mkdir(exist_ok=True, parents=True)
    with args.output.open('x') as out:
        json.dump(result, out, indent=2)
        out.write('\n')
    print(len(cases), dict(total))


if __name__ == '__main__':
    main()
