"""An experimental comparison for a proposed logical SK hynix sector image.

No matching or mismatching tag changes which bytes Atlas places or trusts.
The SHA-256 covers the complete sequence of little-endian 32-bit tag words.
"""
from binascii import crc_hqx
import hashlib
import re
import struct

from ..common import digest
from ..model import require


ALGORITHM = 'crc16_1021_init_ffff'


def compare_sector_tags(data, section):
    """Test a full padded image, or zero-pad the last sector of the declared size."""
    if section is None or section.method != 'hynix_sectors' or section.tags is None:
        return None
    d = section.descriptor
    if d['tag_max'] > 65535:
        return None
    count, size = d['sector_count'], d['declared_length']
    if (not count or not 0 <= 512*count-size < 512 or len(section.tags) != count*4
            or digest(section.tags) != d['tags_sha256']):
        raise ValueError('bad SK hynix sector geometry or missing tags')
    row = dict(status='hypothesis', algorithm=ALGORITHM, sector_count=count, declared_length=size,
               tags_sha256=d['tags_sha256'])
    if len(data) not in (size, 512*count):
        return dict(row, result='size_mismatch')
    predicted = hashlib.sha256()
    matches = 0
    mismatches = []
    for i, (tag,) in enumerate(struct.iter_unpack('<I', section.tags)):
        sector = bytes(data[i*512:(i+1)*512]).ljust(512, b'\0')
        check = crc_hqx(sector, 0xffff)
        predicted.update(struct.pack('<I', check))
        if check == tag:
            matches += 1
        elif len(mismatches) < 8:
            mismatches.append(i)
    return dict(row, result='match' if matches == count else 'mismatch', matching_sectors=matches,
                first_mismatches=mismatches, zero_bytes_added=512*count-len(data),
                predicted_tags_sha256=predicted.hexdigest())


def verify_comparison(row, artifact, entry):
    """Structural check when neither the proposed image nor the firmware is present."""
    n = entry['sector_count']
    expected = dict(status='hypothesis', algorithm=ALGORITHM, sector_count=n, declared_length=entry['declared_length'],
                    tags_sha256=entry['tags_sha256'])
    require(isinstance(row, dict) and all(row.get(k) == v and type(row[k]) is type(v) for k,v in expected.items()),
            'candidate comparison disagrees with sector table')
    size = artifact['size']
    if size not in (entry['declared_length'], n*512):
        require(row == dict(expected, result='size_mismatch'), 'wrong sector comparison length')
        return
    matches, bad, prediction = row.get('matching_sectors'), row.get('first_mismatches'), row.get('predicted_tags_sha256')
    require(row.keys() == expected.keys() | {'result', 'matching_sectors', 'first_mismatches',
            'zero_bytes_added', 'predicted_tags_sha256'} and type(matches) is int and 0 <= matches <= n
            and type(row['zero_bytes_added']) is int and row['zero_bytes_added'] == n*512-size
            and isinstance(bad, list) and len(bad) == min(8, n-matches)
            and all(type(i) is int and 0 <= i < n for i in bad) and bad == sorted(set(bad))
            and isinstance(prediction, str) and re.fullmatch('[a-f0-9]{64}', prediction)
            and (prediction == row['tags_sha256']) == (matches == n)
            and row['result'] == ('match' if matches == n else 'mismatch'), 'invalid candidate tag comparison')
