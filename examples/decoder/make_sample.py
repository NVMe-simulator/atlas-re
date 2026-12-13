"""Wrap the project's synthetic ARM fixture. Never use a vendor image here."""
import argparse
import hashlib
from pathlib import Path
import struct


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('out', type=Path)
    p.add_argument('--revision', type=int, choices=(1, 2), help='write the family example instead of the pinned one')
    args = p.parse_args()
    payload = (Path(__file__).resolve().parents[1]/'fixture.elf').read_bytes()
    with args.out.open('xb') as f:
        if args.revision:
            f.write(struct.pack('<8sII32s', b'LABIMAGE', args.revision, len(payload), hashlib.sha256(payload).digest()))
            f.write(payload[::-1])
        else:
            f.write(b'ATLAS-DEMO\x01' + len(payload).to_bytes(4, 'little') + bytes(x ^ 0x55 for x in payload))
