"""SMI directory signatures. A valid header never substitutes for checking each stored bank."""
import struct

from ..common import IntegrityError, canonical, digest
from ..model import require


CONTAINERS = frozenset({'smi_css', 'smi_cl4', 'smi_rsa3_stored', 'sha384_directory'})


def _css(start, cl4):
    segments = [dict(offset=start, size=0x80)]
    if cl4:
        # The 20 bytes stored at +0x2c0 were not signed. The signed message
        # has 20 bytes of FF here, including on the second member of a pair.
        segments.extend([dict(offset=start+0x284, size=0x3c), dict(fill=255, size=20),
                         dict(offset=start+0x2d4, size=0x12c)])
    else:
        segments.append(dict(offset=start+0x284, size=0x17c))
    return dict(algorithm='RSA-PKCS1v15-SHA256', scope='embedded_key', segments=segments,
                key_offset=start+0x80, key_size=0x104, signature_offset=start+0x184, signature_size=256)


def _rsa3(start):
    return dict(algorithm='RSA-PKCS1v15-SHA384', scope='embedded_key', offset=start, size=0x4fc,
                key_offset=start+0x4fc, key_size=0x184, signature_offset=start+0x680, signature_size=384)


def _profiles(container, size, mirrored):
    if container == 'smi_cl4':
        require(size in (0x134000, 0x274000), 'invalid CL4 signature container')
        return [_css(start, True) for start in range(0, size, 0x140000)]
    if container == 'smi_css':
        require(size >= 0x400, 'truncated CSS signature')
        return [_css(0, False)]
    require(size >= (0x18800 if mirrored else 0x800), 'truncated SM2268XT signature')
    return [_rsa3(0), _rsa3(size-0x18000)] if mirrored else [_rsa3(0)]


def check_coordinates(record):
    rows = record['signed_ranges']
    container = record['container']
    if table := record.get('transport_metadata', {}).get('smi_table'):
        container = 'smi_css' if table != 'sm2508' else 'smi_paired_arm'
    mirrored = container == 'smi_rsa3_stored' or (container == 'sha384_directory' and len(rows) == 2)
    profiles = _profiles(container, record['size'], mirrored)
    require(len(profiles) == len(rows), 'wrong SMI signature count')
    for row, profile in zip(rows, profiles):
        require(isinstance(row, dict) and row.keys() == profile.keys() | {'span_sha256', 'key_record_sha256'}
                and canonical({k: row[k] for k in profile}) == canonical(profile),
                'invalid SMI signature coordinates')


def _message(data, row):
    if 'segments' not in row:
        return data[row['offset']:row['offset']+row['size']]
    return b''.join(data[s['offset']:s['offset']+s['size']] if 'offset' in s else bytes([s['fill']])*s['size']
                    for s in row['segments'])


def verify_directory(data, record):
    """Reconstruct the table from the signed header, including any unmatched reference values."""
    from ..decoders.envelopes import CL4
    from ..decoders.smi_stored import parse
    from .package_layout import digest_directory

    container = record['container']
    if container == 'sha384_directory':
        rows = digest_directory(data)
    else:
        layout = CL4.parse(data) if container == 'smi_cl4' else parse(data)
        require(layout and layout.container == container, 'SMI directory type differs from source')
        rows = [bank.directory_entry(data) for bank in layout.banks]
    saved = [{k: v for k, v in entry.items() if k != 'artifact'} for entry in record.get('directory', ())]
    require(rows and saved == rows, 'SMI directory differs from input')
    return smi_ranges(data, container)


def smi_ranges(data, container):
    if container not in CONTAINERS:
        return []
    mirrored = container == 'smi_rsa3_stored'
    if container == 'sha384_directory':
        if data[0xf4:0x100] != b'SM2268XTHEAD':
            return []
        mirrored = data[0x20:0x24] == b'RSA3'
        if (not mirrored and data[0x30:0x34] == bytes(4) and data[0x78:0x80] == bytes(8)
                and data[0x4fc:0x800] == b'\xff'*0x304):
            return []  # Observed unsigned variant with empty identity and erased key and signature.
    return _verify(data, _profiles(container, len(data), mirrored))


def signed_header(data, *, css):
    """Single directory header. The caller must also verify all of its payload digests."""
    return _verify(data, [_css(0, False) if css else _rsa3(0)])


def _verify(data, profiles):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    for row in profiles:
        width, key, sig = row['signature_size'], row['key_offset'], row['signature_offset']
        if 'segments' in row:
            start = row['segments'][0]['offset']
            if data[start+28:start+40] != struct.pack('<3I', 64, 64, 1):
                raise IntegrityError('invalid CSS public key dimensions')
        raw = data[key:sig]
        n, e = int.from_bytes(raw[:width], 'little'), int.from_bytes(raw[width:], 'little')
        if n.bit_length() != width*8 or not n%2 or e != 65537:
            raise IntegrityError('invalid SMI public key')
        public = rsa.RSAPublicNumbers(e, n).public_key()
        message = _message(data, row)
        alg = hashes.SHA256() if width == 256 else hashes.SHA384()
        try:
            public.verify(data[sig:sig+width][::-1], message, padding.PKCS1v15(), alg)
        except InvalidSignature as exc:
            raise IntegrityError(f'SMI header signature mismatch at {sig:#x}') from exc
        row.update(key_record_sha256=digest(raw), span_sha256=digest(message))
    return profiles
