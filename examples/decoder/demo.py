"""Contributor example. Only recognizes the bundled synthetic fixture."""
from atlas_re.decoders.api import Decoder, Member


def decode(data, member, work):
    magic = b'ATLAS-DEMO\x01'
    if not data.startswith(magic):
        raise ValueError('not the example transport')
    start = len(magic) + 4
    size = int.from_bytes(data[len(magic):start], 'little')
    if size != member.size or size != len(data)-start:
        raise ValueError('invalid example payload size')
    return bytes(x ^ 0x55 for x in data[start:])


DEMO = Decoder('demo', {
    'd283a193be58382f8f7097cb3fee17a1c1372eb449f20bee3d686beeeed0cfe1':
        Member('fixture.elf', 4104, 'b3ae58c580b60d377479c9ce743fe8dd4e301df22b2700bde682e73d3dbb2b7a'),
}, decode)
