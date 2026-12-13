"""Generate complete directory signatures for artificial SMI headers with ephemeral keys."""
from functools import lru_cache
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


@lru_cache
def key(width, variant=0):
    return rsa.generate_private_key(public_exponent=65537, key_size=8*width)


def _sign(data, at, body, width, alg, variant=0):
    secret = key(width, variant)
    public = secret.public_key().public_numbers()
    sig = at+width+4
    data[at:sig] = public.n.to_bytes(width, 'little')+struct.pack('<I', public.e)
    data[sig:sig+width] = secret.sign(bytes(body), padding.PKCS1v15(), alg)[::-1]


def css(data, *, cl4=False):
    struct.pack_into('<3I', data, 28, 64, 64, 1)
    message = data[:128]+data[0x284:0x400]
    if cl4:
        message[188:208] = b'\xff'*20
    _sign(data, 128, message, 256, hashes.SHA256())
    return data


def rsa3(data, start=0):
    _sign(data, start+0x4fc, data[start:start+0x4fc], 384, hashes.SHA384(), int(bool(start)))
    return data
