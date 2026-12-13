"""Transport metadata in SanDisk FLUF 002 images with an EBVer 4 BOT header."""
import hashlib
import re


_FIELD_FORMATS = {
    b"ProductId": rb"[A-Za-z0-9._-]{1,64}",
    b"VcsId": rb"0x[0-9A-Fa-f]{8}",
    b"ROMver": rb"[A-Za-z0-9._-]{8}",
    b"FlashVer": rb"[A-Za-z0-9._-]{8}",
}


# total trailer length, key record length, offset of the image signature,
# length of the public RSA modulus, PKCS#1 DER key prefix
_PROFILES = (
    (0x1c00, 0x480, 0xe80, 384, bytes.fromhex('3082018a0282018100')),
    (0x2400, 0x200, 0x700, 256, bytes.fromhex('3082010a0282010100')),
)


def _records(data, at):
    if data[at:at+2] != b'\x30\x82':
        return
    size = 4+int.from_bytes(data[at+2:at+4], 'big')
    for tail, length, sig, width, magic in _PROFILES:
        if at+tail > len(data) or not width+18 <= size <= length or any(data[at+size:at+length]):
            continue
        record = bytes(data[at:at+size])
        key = record.find(magic)
        if key < 0 or key+width+14 > size or record.count(magic) != 1:
            continue
        yield tail, length, sig, width, record[key:key+width+14]


def fluf_size(data, at):
    """Only propose boundaries at complete, sector-aligned public key records."""
    for key in range(at+1024, min(len(data)-0x1c00+1, at+(16 << 20)), 512):
        if data.startswith(b'\x30\x82', key):
            for tail, *_ in _records(data, key):
                return key+tail-at


def _signed_ranges(data):
    """Require both signatures. Unknown tails remain unresolved."""
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    for tail, *_ in _PROFILES:
        cert = len(data)-tail
        if cert < 1024 or cert%512:
            continue
        for size, length, sig, width, der in _records(data, cert):
            if size != tail:
                continue
            try:
                key = serialization.load_der_public_key(der)
                if (not isinstance(key, rsa.RSAPublicKey) or key.key_size != width*8
                        or key.public_numbers().e != 65537):
                    continue
                if width == 384:
                    alg = hashes.SHA384()
                    scheme = padding.PSS(mgf=padding.MGF1(alg), salt_length=48)
                    name = 'RSA-PSS-SHA384'
                else:
                    alg = hashes.SHA256()
                    scheme = padding.PKCS1v15()
                    name = 'RSA-PKCS1v15-SHA256'
                for start, end, at in [(0, cert, cert+sig), (cert, cert+length, cert+length)]:
                    key.verify(bytes(data[at:at+width]), memoryview(data)[start:end], scheme, alg)
            except (ValueError, InvalidSignature, UnsupportedAlgorithm):
                continue
            return dict(signed_prefix_bytes=cert, embedded_key_record_offset=cert,
                        embedded_key_record_bytes=length, record_signature_offset=cert+length,
                        prefix_signature_offset=cert+sig, public_key_sha256=hashlib.sha256(der).hexdigest(),
                        signature_algorithm=name,
                        signature_check=f'Two {name} ranges verified with embedded key. Origin unverified.')
    return {}


def fluf_bot_metadata(data):
    """Read the two-sector variant with matching text and fixed-width revisions.

    The returned extent covers the transport headers. The chip address and the
    representation of bytes following this extent are unspecified.
    """
    if (len(data) < 0x400 or not data.startswith(b"FLUF Format 002\nCreated ")
            or data[0x1e2] != 0x1a or data[0x2ed:0x2f0] != b"\xff\x1a\x03"
            or any(data[0x300:0x400])):
        return None

    descriptor = bytes(data[0x200:0x2ed]).rstrip(b" ")
    if not descriptor.startswith(b"EBVer 4\nBOT Rev: 3\n"):
        return None
    values = {}
    for line in descriptor.split(b"\n"):
        name, _, value = line.partition(b": ")
        if name in _FIELD_FORMATS:
            if name in values or not re.fullmatch(_FIELD_FORMATS[name], value):
                return None
            values[name] = value
    if values.keys() != _FIELD_FORMATS.keys():
        return None
    if data[0x2f0:0x300] != values[b"ROMver"] + values[b"FlashVer"]:
        return None

    return {
        **_signed_ranges(data),
        "header_size": 0x400,
        "eb_version": 4,
        "bot_revision": 3,
        "product_id": values[b"ProductId"].decode("ascii"),
        "vcs_id": values[b"VcsId"].decode("ascii"),
        "rom_version": values[b"ROMver"].decode("ascii"),
        "flash_version": values[b"FlashVer"].decode("ascii"),
    }
