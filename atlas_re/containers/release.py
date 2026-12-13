"""Bind a package's AppStream labels to exact archive members. No authenticity claim."""
from collections import defaultdict
from pathlib import Path
import re
from xml.etree import ElementTree

from ..model import require
from .archives import MEMBER_FAMILY

_LIMIT = 128 << 10
_TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+_:-]{0,159}')
_LABEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9 .,()/+_&:-]{0,191}')
_GUID = re.compile(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}')


def _valid(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _value(root, query):
    return ' '.join((root.findtext(query) or '').split())


def declarations(raw):
    """Read data fields only. Never follow URLs, file paths or external entities."""
    if len(raw) > _LIMIT:
        return
    try:
        text = raw.decode('utf-8-sig')
        if '\0' in text or '<!DOCTYPE' in text or '<!ENTITY' in text:
            return
        component = ElementTree.fromstring(text)
    except (UnicodeError, ElementTree.ParseError, ValueError):
        return
    if component.tag != 'component' or component.get('type') != 'firmware':
        return
    identifier = _value(component, 'id')
    name = _value(component, 'name')
    if not (_valid(identifier, _TOKEN) and _valid(name, _LABEL)):
        return
    common = dict(component_id=identifier, name=name)
    summary = _value(component, 'summary')
    if _valid(summary, _LABEL):
        common['summary'] = summary
    protocol = _value(component, 'custom/value[@key="LVFS::UpdateProtocol"]')
    if _valid(protocol, _TOKEN):
        common['protocol'] = protocol
    guids = {item.text.strip().lower() for item in component.findall('provides/firmware[@type="flashed"]')
             if item.text}
    if 0 < len(guids) <= 64 and all(_valid(key, _GUID) for key in guids):
        common['device_guids'] = sorted(guids)
    for release in component.findall('releases/release')[:64]:
        version = release.get('version')
        if not _valid(version, _TOKEN):
            continue
        sums = defaultdict(set)
        for tag in release.findall('checksum[@type="sha256"][@target="content"]'):
            sums[tag.get('filename')].add((tag.text or '').strip().lower())
        for part in release.findall('artifacts/artifact[@type="source"]'):
            for tag in part.findall('checksum[@type="sha256"]'):
                sums[_value(part, 'filename')].add((tag.text or '').strip().lower())
        for filename, values in sums.items():
            if not filename or len(values) != 1:
                continue
            checksum, = values
            if re.fullmatch('[0-9a-f]{64}', checksum):
                yield filename, dict(**common, version=version, content_sha256=checksum)


def bindings(records):
    """A name, digest and archive parent must all agree. Keep different capacities separate."""
    siblings = defaultdict(list)
    manifests = []
    for r in records:
        if r['method'] not in MEMBER_FAMILY:
            continue
        if r['role'] == 'unknown':
            siblings[r['parent'], r['name']].append(r)
        elif (r['role'] == 'package_metadata' and r['size'] <= _LIMIT and
              r['name'].lower().endswith('.metainfo.xml')):
            manifests.append(r)
    results = defaultdict(list)
    for xml in manifests:
        for name, info in declarations(Path(xml['path']).read_bytes()):
            members = siblings[xml['parent'], name]
            if len(members) != 1 or members[0]['sha256'] != info['content_sha256']:
                continue
            row = dict(manifest=xml['id'], manifest_sha256=xml['sha256'], **info)
            claims = results[members[0]['id']]
            if len(claims) < 16 and row not in claims:
                claims.append(row)
    return dict(results)


def releases(records):
    return [dict(member=r['id'], **claim) for r in records for claim in r.get('releases', [])]


def verify_claims(record, records):
    fields = {'manifest', 'manifest_sha256', 'component_id', 'name', 'version', 'content_sha256'}
    claims = record['releases']
    require(record['role'] == 'unknown' and record['method'] in MEMBER_FAMILY and
            isinstance(claims, list) and 1 <= len(claims) <= 16, 'invalid release member')
    for claim in claims:
        require(isinstance(claim, dict) and fields <= claim.keys() <= fields|{'summary','protocol','device_guids'}
                and isinstance(claim['manifest'], str), 'invalid release fields')
        xml = records.get(claim['manifest'])
        require(xml and xml['parent'] == record['parent'] and xml['role'] == 'package_metadata'
                and xml['method'] == record['method'] and xml['name'].lower().endswith('.metainfo.xml')
                and xml['size'] <= _LIMIT and xml['sha256'] == claim['manifest_sha256']
                and claim['content_sha256'] == record['sha256'], 'release manifest or payload mismatch')
        require(all(_valid(claim[k], _TOKEN) for k in ('component_id','version','protocol') if k in claim)
                and all(_valid(claim[k], _LABEL) for k in ('name','summary') if k in claim),
                'invalid release label')
        if 'device_guids' in claim:
            guids = claim['device_guids']
            require(isinstance(guids, list) and 1 <= len(guids) <= 64 and all(_valid(g, _GUID) for g in guids)
                    and guids == sorted(set(guids)), 'invalid device identifiers')
