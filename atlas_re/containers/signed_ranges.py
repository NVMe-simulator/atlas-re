"""Signed byte ranges checked with keys supplied by the same, untrusted package."""
import hashlib
import re
import struct

from ..common import IntegrityError
from ..model import require
from . import smi_signatures


# Signatures are at fixed byte offsets in the transport, never CPU addresses.
_SIZES = {
    'phison_code_blocks': {'RSA-PSS-SHA512': 512, 'RSA-PKCS1v15-SHA512': 512, 'RSA-PKCS1v15-SHA256': 256,
                           'ML-DSA-87': 4627},
    'fluf002': {'RSA-PSS-SHA384': 384, 'RSA-PKCS1v15-SHA256': 256},
    'hynix_eksschep': {'RSA-PSS-SHA256': 256},
}


def _row(data, start, end, signature, width, key, key_size, algorithm):
    return dict(algorithm=algorithm, scope='embedded_key', offset=start, size=end-start,
                signature_offset=signature, signature_size=width, key_offset=key, key_size=key_size,
                key_record_sha256=hashlib.sha256(memoryview(data)[key:key+key_size]).hexdigest(),
                span_sha256=hashlib.sha256(memoryview(data)[start:end]).hexdigest())


def check_rows(record):
    rows = record['signed_ranges']
    types = _SIZES.get(record.get('container'))
    smi = (record.get('container') in smi_signatures.CONTAINERS
           or 'smi_table' in record.get('transport_metadata', {}))
    require((types or smi) and isinstance(rows, list) and 1 <= len(rows) <= 128, 'invalid signature container')
    if smi:
        smi_signatures.check_coordinates(record)
    seen = set()
    for r in rows:
        require(isinstance(r, dict) and all(isinstance(r.get(k), str) and re.fullmatch('[a-f0-9]{64}', r[k])
                                           for k in ('span_sha256', 'key_record_sha256')), 'invalid signature hash')
        if smi:
            continue
        fields = {'algorithm', 'scope', 'offset', 'size', 'signature_offset',
                  'signature_size', 'key_offset', 'key_size', 'key_record_sha256', 'span_sha256'}
        if r.get('algorithm') == 'ML-DSA-87':
            fields.add('signature_context')
            require(r.get('signature_context') == 'PHISON' and r.get('key_size') == 2592,
                    'invalid ML-DSA public key size or context')
        require(r.keys() == fields
                and r['scope'] == 'embedded_key' and isinstance(r['algorithm'], str)
                and types.get(r['algorithm']) == r['signature_size'], 'invalid signature fields')
        for prefix in ('', 'signature_', 'key_'):
            start, size = r[prefix+'offset'], r[prefix+'size']
            require(type(start) is int and type(size) is int and 0 <= start < start+size <= record['size'],
                    'signature range outside artifact')
        require(r['offset']+r['size'] <= r['signature_offset'] and r['signature_offset'] not in seen,
                'signature overlaps signed range or used twice')
        if r['algorithm'] == 'ML-DSA-87':
            require(r['offset'] == 0 and r['key_offset']+0xdf8 == r['size'] == r['signature_offset']
                    and r['key_offset']+0x2ff8 == record['size'], 'inconsistent P502 signature coordinates')
        seen.add(r['signature_offset'])


def fluf_ranges(data, metadata):
    """Call only after both signature checks in fluf_bot_metadata."""
    if not metadata or 'signed_prefix_bytes' not in metadata:
        return []
    key = metadata['embedded_key_record_offset']
    length = metadata['embedded_key_record_bytes']
    algorithm = metadata['signature_algorithm']
    width = _SIZES['fluf002'][algorithm]
    return [_row(data, start, end, at, width, key, length, algorithm)
            for start, end, at in ((0, key, metadata['prefix_signature_offset']),
                                   (key, key+length, metadata['record_signature_offset']))]


def hynix_ranges(data, layout):
    """Call only after the group checks in hynix_sections."""
    if 'outer_suffix_offset' not in layout['verification']:
        return []
    key = layout['verification']['outer_suffix_offset']+4
    groups = layout['header_offsets'][1:]
    return [_row(data, start, stop-812, stop-812, 256, key, 260, 'RSA-PSS-SHA256')
            for start, stop in zip(groups, [*groups[1:], key-4])]


def _verify(data, start, end, sig, key, width, *, pss):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    order = 'little' if width == 512 else 'big'
    modulus = int.from_bytes(data[key:key+width], order)
    exponent = int.from_bytes(data[key+width:key+width+4], order)
    if modulus.bit_length() != width*8 or not modulus % 2 or exponent != 65537:
        raise IntegrityError('invalid Phison public key')
    if width == 512 and pow(2, 8192, modulus) != int.from_bytes(data[key+1036:key+1548], 'little'):
        raise IntegrityError('invalid Phison modulus precomputation')
    public = rsa.RSAPublicNumbers(exponent, modulus).public_key()
    digest = hashes.SHA512() if width == 512 else hashes.SHA256()
    scheme = padding.PSS(mgf=padding.MGF1(digest), salt_length=64) if pss else padding.PKCS1v15()
    try:
        public.verify(bytes(data[sig:sig+width])[::-1], memoryview(data)[start:end], scheme, digest)
    except InvalidSignature as exc:
        raise IntegrityError(f'Phison signature mismatch at {sig:#x}') from exc
    algorithm = ('RSA-PSS-' if pss else 'RSA-PKCS1v15-') + digest.name.upper()
    return _row(data, start, end, sig, width, key, width+4, algorithm)


def _p502(data, pos):
    """The signature covers the image, the public key and the padded context field."""
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
    except ImportError as exc:
        raise ValueError('ML-DSA verification requires cryptography >= 47') from exc
    key = pos+8
    at = pos+0xe00
    context = bytes(data[pos+0xc04:pos+0xc0a])
    if (pos+0x3000 != len(data) or data[pos:pos+4] != b'P502'
            or struct.unpack_from('<I', data, pos+0xc00)[0] != 6 or context != b'PHISON'
            or any(data[pos+0xa28:pos+0xc00]) or any(data[pos+0xc0a:at]) or any(data[at+4627:])):
        raise IntegrityError('invalid P502 signature layout')
    try:
        public = MLDSA87PublicKey.from_public_bytes(bytes(data[key:key+2592]))
        public.verify(bytes(data[at:at+4627]), bytes(data[:at]), context)
    except UnsupportedAlgorithm as exc:
        raise ValueError('ML-DSA is unavailable in this cryptography backend') from exc
    except (ValueError, InvalidSignature) as exc:
        raise IntegrityError('P502 ML-DSA-87 signature mismatch') from exc
    return dict(_row(data, 0, at, at, 4627, key, 2592, 'ML-DSA-87'), signature_context=context.decode('ascii'))


def phison_ranges(data, layout):
    results = []
    for span in layout['regions']:
        if span['kind'] != 'trailer':
            continue
        pos = span['offset']
        if (data[16:20] == b'P502' and pos == 512*struct.unpack_from('<I', data, 152)[0]
                and (span['size'] == 0x3000 or data[pos+0xc00:pos+0xc04] == (6).to_bytes(4, 'little'))):
            results.append(_p502(data, pos))
            continue
        if span['size'] == 1536 and layout['controller'] in ('PS5019', 'PS5021'):
            if data[pos+256:pos+260] == b'\x00\x01\x00\x01' or (data[pos] & 128 and data[pos+255] & 1):
                results.append(_verify(data, 0, pos, pos+1024, pos, 256, pss=False))
            continue
        tag = bytes(data[pos:pos+4])
        if span['size'] != 2560:
            continue
        magic = re.fullmatch(rb'[MRP][0-9A-F]{3}', tag)
        exponent = data[pos+516:pos+520] == b'\x01\x00\x01\x00'
        if not exponent and not (magic and data[pos+4] & 1 and data[pos+515] & 128):
            continue  # An unrecognized trailer supplies no signature evidence.
        if not magic:
            raise IntegrityError('damaged Phison key record tag')
        if tag == b'P000' or tag[:1] == b'M':
            start = 0
            require(data[16:17] == b'M' and (tag == b'P000' or tag == data[16:20]),
                    'wrong Phison outer trailer tag')
        else:
            owners = [p for p in layout['header_offsets'] if p < pos and data[p+16:p+20] == tag
                      and data[p+43] == 1 and p + 512*struct.unpack_from('<I', data, p+152)[0] == pos]
            require(len(owners) == 1, 'missing Phison signature boundary')
            start = owners[0]
        end = pos if tag[:1] == b'M' else pos+2048
        results.append(_verify(data, start, end, pos+2048, pos+4, 512, pss=tag[:1] != b'R'))
    return results
