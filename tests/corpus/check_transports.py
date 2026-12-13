"""Verify non-code facts from four original packages and test exact member extraction.

Run offline on the same directory used by corpus12.py. This gate intentionally has
no requirement about whether code opens. A new decoder can improve that separately.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from corpus12 import HERE, check, pinned_cases, save, sha


ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
# Coordinates refer to the uncompressed member in vendors.json.
EXPECTED = {
    '35003104.cab': ('phison_code_blocks', 23, 0x15d600, 0x9d400,
                      '9d26b78f26b2aeff25ec17e2347ad0faaba24d08c3d210a67cc69ab82120c20b'),
    '26501102.cab': ('phison_code_blocks', 14, 0x1b000, 3894*512,
                      '277dd1a7ced7c96c20c89e5c528a251ef09fc26154bbaa82a49a5ab9c4662aae'),
    'Lenovo-SKhynix-BC501_PLP-512GB-NVMe-80020C00.cab': ('hynix_eksschep', 14, 0x619ec, 185*512,
                      '79978d2131b430e8f71b47c23a7f57849a1543c18652aa1df926890df7e5195d'),
    '76012105.cab': ('fluf002', 1, 0x400, 0x2c5000,
                      'bfa10157b61ff09e99725bcdff8b3dd31c774b12c36f95bc08832a726a08c3ae'),
}
PROFILES = {
    'PS5025': ([0x264a00], [8250000, 4000000, 3000000, 25000, 3500], [(2000,3000), (5000,35000)]),
    'PS5027': ([0x15400, 0x17600, 0x202600, 0x204600, 0x21d400, 0x21f600, 0x40a600, 0x40c600],
               [8900000, 2300000, 1800000, 49000, 1800], [(2000,2000), (25000,25000)]),
}
PARAMETERS = {
    'PS5025': ([0x274a00], 12, 8, '177f62579198b9b9274c712940b169c47390d40c01f47ded386a5ce5b7db3a97'),
    'PS5027': ([0xc00, 0x208c00], 39, 16, 'c554dcedee857e178ee0b422de82fca6e97762c4f8fe9b3e4a2b904aa2fb54b5'),
}


def _step(byte):
    value = 0
    for bit in range(8):
        hi = (value >> 31) ^ (byte >> bit & 1)
        value = (value << 1) & 0xffffffff
        if hi:
            value ^= 0x04c11db7
    return value


_REVERSE = [int(f'{b:08b}'[::-1], 2) for b in range(256)]
_TABLE = [_step(b) for b in range(256)]


def register_crc(data):
    """Direct left-shift register, independent of zlib and the Atlas reader."""
    reg = 0
    for b in data:
        reg = _TABLE[_REVERSE[reg >> 24] ^ b] ^ ((reg << 8) & 0xffffffff)
    return reg


def check_hynix_crc(raw, start, stop, field):
    state = 0xffffffff
    for byte in memoryview(raw)[start:stop]:
        state = _TABLE[_REVERSE[state >> 24 ^ byte]] ^ ((state << 8) & 0xffffffff)
    check(state == int.from_bytes(raw[field:field+4], 'little'), 'SK hynix CRC mismatch')
    return dict(offset=start, size=stop-start, field=field, crc32=f'{state:08x}')


def hynix_checks(raw, record):
    """Reconstruct BC501 intervals using only counts stored in the original file."""

    def extent(header):
        count, n = struct.unpack_from('<II', raw, header+12)
        base = header+44+4*count
        return base, base+n

    start, stop = extent(0)
    check((start, stop) == (52, len(raw)), 'BC501 outer counters differ')
    crc = [check_hynix_crc(raw, 12, start, 8), check_hynix_crc(raw, start, stop, 20)]
    for relative in struct.unpack_from('<2I', raw, 44):
        group = start+relative
        first, end = extent(group)
        check(raw[group:group+8] == b'PKSSCHEP', 'BC501 group signature')
        crc.append(check_hynix_crc(raw, first, end, group+20))
    meta = record['transport_metadata']
    check((meta['package_crc_count'], meta['group_crc_count']) == (2,2), 'BC501 CRC totals differ')
    return crc


def phison_checks(raw, record):
    counts = dict(header_crc_count=0, descriptor_crc_count=0, member_crc_count=0, payload_crc_count=0)
    view = memoryview(raw)
    for start in record['header_offsets']:
        h = bytearray(raw[start:start+512])
        if h[16:17] != b'P':
            continue
        if h[16:20] == b'P00A' and h[148:150] == b'CZ':
            h[251:256] = bytes(5)
        if not h[43]:
            expected, = struct.unpack_from('<I', h, 44)
            h[44:48] = bytes(4)
            check(register_crc(h) == expected, 'wrong outer Phison header CRC')
            counts['header_crc_count'] += 1
        expected, = struct.unpack_from('<I', h, 156)
        h[156:160] = bytes(4)
        check(register_crc(h[128:]) == expected, 'wrong Phison descriptor CRC')
        counts['descriptor_crc_count'] += 1
        if h[144] == ord('p'):
            size = struct.unpack_from('<I', h, 152)[0]*512
            ref, = struct.unpack_from('<I', h, 252)
            if register_crc(view[start+512:start+size]) == ref:
                counts['payload_crc_count'] += 1
    for row in record['directory']:
        if row['member'] == 'GB':
            check('phison_crc32' not in row, 'unverified CRC claimed for GB')
            continue
        pos, sectors, expected = struct.unpack_from('<III', raw, row['table_offset']+16)
        start = row['header_offset'] + pos * 512
        check((start, sectors*512) == (row['offset'], row['size']) and row['phison_crc32'] == f'{expected:08x}'
              and register_crc(view[start:start+sectors*512]) == expected, 'Phison child CRC or range changed')
        counts['member_crc_count'] += 1
    check(all(record['transport_metadata'].get(k) == v for k,v in counts.items()), 'Phison CRC totals differ')
    expected = {'PS5025': (8, 12, 11, 7), 'PS5027': (16, 16, 14, 12)}
    check(tuple(counts.values()) == expected[record['transport_metadata']['controller']], 'missing Phison check')
    return counts


def parameters(raw, controller, obs):
    sites, count, stride, pin = PARAMETERS[controller]
    check((obs['scope'], obs['status']) == ('file_order', 'observed'), 'unexpected config interpretation')
    check(obs['stride'] == stride and obs['file_offsets'] == sites and len(obs['pairs']) == count
          and obs['size'] == count*stride and obs['span_sha256'] == pin, 'parameter table identity changed')
    for pos in sites:
        table = raw[pos:pos+stride*count]
        check(sha256(table).hexdigest() == pin and raw[pos+len(table):pos+len(table)+stride] == bytes(stride),
              'wrong config span or terminator')
        for i, pair in enumerate(obs['pairs']):
            words = (pair['key'], pair['value']) if stride == 8 else (16, 0, pair['value'], pair['key'])
            check(struct.pack('<'+'I'*len(words), *words) == table[i*stride:(i+1)*stride],
                  'wrong parameter order or values')
    return dict(offsets=sites, count=count, stride=stride, table_sha256=pin, scope=obs['scope'])


def power(raw, controller, obs):
    sites, powers, latencies = PROFILES[controller]
    check(obs['status'] == 'hypothesis' and obs['scope'] == 'package_defaults', 'unsafe power scope')
    check(obs['file_offsets'] == sites and obs['size'] == 160, 'profile locations changed')
    check([s['max_power_uw'] for s in obs['states']] == powers and
          [(s['entry_latency_us'], s['exit_latency_us']) for s in obs['states'][3:]] == latencies,
          'power or latency units changed')
    for site in sites:
        check(sha256(raw[site:site+160]).hexdigest() == obs['span_sha256'], 'descriptor bytes differ')
        for i, state in enumerate(obs['states']):
            start = site + i*32
            value = int.from_bytes(raw[start:start+2], 'little')
            flags = raw[start+3]
            check(state['id'] == i and state['operational'] == (flags & 2 == 0) and
                  powers[i] == value * (100 if flags & 1 else 10000), 'invalid state or maximum power')
            check(struct.unpack_from('<II',raw,start+4) == (latencies[i-3] if i >= 3 else (0,0)),
                  'latencies disagree with file')
    return dict(controller=controller, table_sha256=obs['span_sha256'], offsets=sites, max_power_uw=powers,
                ps3_ps4_entry_exit_us=latencies, status=obs['status'], scope=obs['scope'])


def extents(raw, record):
    if record['container'] == 'hynix_eksschep':
        check(record['transport_metadata']['sector_count'] == 1128, 'expected BC501_PLP sector count')
        for entry in record['directory']:
            h = entry['offset']
            count = entry['sector_count']
            check(entry['section_group'] == int.from_bytes(raw[h+36:h+40], 'little'), 'section group changed')
            check(entry['declared_length'] + entry['padding_bytes'] == count*512, 'sector rounding mismatch')
            check(sha256(raw[h+48+count*512:h+48+count*516]).hexdigest() == entry['tags_sha256'],
                  'sector tag digest differs')
            if entry['member'] == 'FTL_COD':
                check((entry['section_group'], entry['declared_length'], entry['transport_address']) ==
                      (3, 94212, 0x40400000), 'FTL_COD transport coordinates differ')
            yield h+48, count*512
    else:
        for part in record['transport_regions']:
            if part['kind'] == 'payload':
                yield part['offset'], part['size']


def read_member(source, case):
    check(sha(source) == case['sha256'], 'wrong outer file')
    # The independent archive reader is used only after the outer file is pinned.
    raw = subprocess.check_output(['7z','x','-so','--',str(source.resolve()),case['member']])
    check(sha256(raw).hexdigest() == case['member_sha256'], 'wrong inner file')
    cli = [sys.executable, str(ROOT/'run.py')]
    args = [str(source), '--sha256', case['sha256']]
    inspection = json.loads(subprocess.check_output([*cli, 'inspect', *args]))
    records = {r['id']: r for r in inspection['artifacts']}
    parent, = [r for r in records.values() if r['sha256'] == case['member_sha256']]
    return raw, inspection, records, parent


def check_section_reader(raw, fmt, rows, parent):
    """Test the contributor API on every occurrence, even identical data at different offsets."""
    from atlas_re.decoders import Registry, SectionFormat
    from atlas_re.triage import Extractor

    visited = []

    def observe(data, section):
        off = section.offset
        check(section.parent_sha256 == parent['sha256'] and section.metadata == parent['transport_metadata']
              and data == raw[off:off+len(data)], 'section context differs from source')
        entry = section.descriptor
        if fmt == 'hynix_eksschep':
            start = entry['tags_offset']
            check(entry['data_offset'] == off and section.tags == raw[start:start+len(data)//128]
                  and sha256(section.tags).hexdigest() == entry['tags_sha256'], 'wrong sector tags')
        else:
            check(entry['offset'] == off and entry['size'] == len(data), 'wrong payload descriptor')
        visited.append((off, len(data)))

    with tempfile.TemporaryDirectory() as name:
        image = Path(name)/'update.bin'
        image.write_bytes(raw)
        registry = Registry(formats=(SectionFormat('observe', (fmt,), observe),))
        Extractor(Path(name)/'work', {}, decoders=registry).run(image)
    check(sorted(visited) == sorted(rows), 'not all transport sections reached the reader')
    return len(visited)


def check_signatures(raw, record):
    """Rebuild the public keys independently and check pinned byte ranges with openssl."""
    fmt = record['container']
    pss = True
    if fmt == 'phison_code_blocks':
        end = {'PS5025': 0x27be00, 'PS5027': 0x413e00}[record['transport_metadata']['controller']]
        key_at = end - 2048 + 4
        check(raw[key_at+512:key_at+516] == b'\x01\x00\x01\x00', 'Phison public exponent')
        # DER RSAPublicKey with a positive 4096-bit modulus and exponent 65537.
        der = (bytes.fromhex('3082020a0282020100') + raw[key_at:key_at+512][::-1] +
               bytes.fromhex('0203010001'))
        ranges, width, bits = [(0, end, end)], 512, 512
    elif fmt == 'fluf002' and len(raw) == 0x1fc000:
        key_at = 0x1f9c00
        at = raw.index(bytes.fromhex('3082010a0282010100'), key_at, key_at+0x200)
        der = raw[at:at+270]
        ranges, width, bits = [(0, key_at, key_at+0x700), (key_at, key_at+0x200, key_at+0x200)], 256, 256
        pss = False
    elif fmt == 'fluf002':
        key_at = {0x2c7000:0x2c5400, 0x2c2000:0x2c0400}[len(raw)]
        at = raw.index(bytes.fromhex('3082018a0282018100'), key_at, key_at+0x480)
        der = raw[at:at+398]
        ranges, width, bits = [(0, key_at, key_at+0xe80), (key_at, key_at+0x480, key_at+0x480)], 384, 384
    else:
        return []
    records = record['signed_ranges']
    check(len(records) == len(ranges), 'signature count changed')
    with tempfile.TemporaryDirectory() as name:
        public = Path(name)/'public.der'
        sig = Path(name)/'signature'
        public.write_bytes(der)
        for r, (start, end, at) in zip(records, ranges):
            check((r['offset'], r['size'], r['signature_offset'], r['signature_size'], r['key_offset']) ==
                  (start, end-start, at, width, key_at) and r['span_sha256'] == sha256(raw[start:end]).hexdigest()
                  and r['algorithm'] == (f'RSA-PSS-SHA{bits}' if pss else 'RSA-PKCS1v15-SHA256'),
                  'signed extent differs')
            signature = raw[at:at+width]
            sig.write_bytes(signature[::-1] if fmt == 'phison_code_blocks' else signature)
            options = ['-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:'+str(bits//8)] if pss else []
            subprocess.run(['openssl', 'dgst', '-sha'+str(bits), '-keyform', 'DER', '-verify', str(public),
                            '-signature', str(sig), *options],
                           input=raw[start:end], stdout=subprocess.PIPE, check=True)
    return records


def verify(source, case):
    fmt, n, chosen, size, pin = EXPECTED[case['file']]
    cli = [sys.executable, str(ROOT/'run.py')]
    args = [str(source), '--sha256', case['sha256']]
    raw, inspection, records, parent = read_member(source, case)
    check(parent['container'] == fmt, 'wrong container')
    locations = [(r, r['location']) for r in records.values() if r['parent'] == parent['id']]
    locations.extend((records[a['artifact']], a['location']) for a in parent.get('member_aliases', []))
    by_offset = {loc['parent_file_offset']: r for r,loc in locations if 'parent_file_offset' in loc}
    rows = list(extents(raw, parent))
    check(len(rows) == n and (chosen,size) in rows, 'expected payload extents missing')
    for off, length in rows:
        rec = by_offset[off]
        check(rec['size'] == length and sha256(raw[off:off+length]).hexdigest() == rec['sha256'],
              f'{off:#x} stored bytes differ from reported member')
    view = by_offset[chosen]
    check(view['sha256'] == pin, 'selected extent identity changed')
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp)/'selected.bin'
        result = json.loads(subprocess.check_output([*cli,'extract',*args,'--member',pin,'--out',str(target)]))
        check(result['sha256'] == pin and target.read_bytes() == raw[chosen:chosen+size], 'extracted bytes differ')
    info = dict(file=case['file'], source_sha256=case['sha256'], member_sha256=case['member_sha256'],
                container=fmt, checked_extents=n, distinct_extents=len({by_offset[o]['sha256'] for o,_ in rows}),
                section_reader_visits=check_section_reader(raw, fmt, rows, parent),
                extracted=dict(offset=chosen, size=size, sha256=pin, profile=view['profile']))
    release, = [r for r in inspection['releases'] if r['member'] == parent['id']]
    xml_name = records[release['manifest']]['name']
    manifest = subprocess.check_output(['7z','x','-so','--',str(source.resolve()),xml_name])
    version = Path(case['file']).stem.split('-')[-1]
    check(sha256(manifest).hexdigest() == release['manifest_sha256'] and
          release['version'] == version and release['protocol'] == 'org.nvmexpress' and
          release['content_sha256'] == case['member_sha256'] and
          f'<release version="{version}"'.encode() in manifest and
          f'filename="{case["member"]}" target="content">{case["member_sha256"]}</checksum>'.encode() in manifest,
          'release label differs from archived manifest')
    info['release'] = {key:release[key] for key in ('version','protocol','manifest_sha256','component_id')}
    if verified := check_signatures(raw, parent):
        info['signed_ranges'] = verified
    if fmt == 'phison_code_blocks':
        info['crc_checks'] = phison_checks(raw, parent)
        obs, = [o for o in inspection['observations'] if o['kind']=='nvme_power_states' and o['artifact']==parent['id']]
        info['power'] = power(raw, parent['transport_metadata']['controller'], obs)
        params, = [o for o in inspection['observations'] if o['kind']=='phison_parameters' and o['artifact']==parent['id']]
        info['parameters'] = parameters(raw, parent['transport_metadata']['controller'], params)
    if fmt == 'fluf002':
        meta = parent['transport_metadata']
        check(meta['header_size'] == chosen and meta['signed_prefix_bytes'] == chosen+size and
              len(raw) == chosen+size+0x1c00 and meta['flash_version'] == '76012105', 'FLUF boundary mismatch')
        info['signed_prefix_bytes'] = meta['signed_prefix_bytes']
    if fmt == 'hynix_eksschep':
        info['crc_checks'] = hynix_checks(raw, parent)
        info['sections'] = [{k: row[k] for k in ('member','section_group','transport_address','declared_length',
                                                  'data_offset','sector_count','tags_sha256')}
                            for row in parent['directory']]
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('corpus', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    rows = []
    for case in pinned_cases():
        if case['file'] in EXPECTED:
            rows.append(verify(args.corpus/case['file'], case))
            print(case['file'], 'OK', file=sys.stderr, flush=True)
    check(len(rows) == len(EXPECTED), 'missing manifest entry')
    save(args.output, dict(scope='stored bytes and configuration only', cases=rows))


if __name__ == '__main__':
    main()
