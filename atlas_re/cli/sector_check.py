"""Evaluate the SK hynix CRC hypothesis on complete or partial local sector images."""
from pathlib import Path

from ..common import digest
from ..decoders.api import Section
from ..decoders.sector_tags import compare_sector_tags
from ..dossier.lookup import Archive
from ..model import require


def check_sectors(folder, member, candidate, start_sector=None):
    archive = Archive(folder)
    records = {r['id']: r for r in archive.manifest.get('artifacts', [])}
    choices = [r for r in records.values() if r['method'] == 'hynix_sectors'
               and member in (r['id'], r['sha256'])]
    require(len(choices) == 1, 'select one hynix_sectors artifact by ID or unique SHA-256')
    bank = choices[0]
    parent = records[bank['parent']]
    rows = [e for e in parent['directory'] if e.get('artifact') == bank['id']]
    require(len(rows) == 1, 'missing or ambiguous sector directory entry')
    row = rows[0]
    stored = [s for s in parent.get('transport_headers', []) if s['field'] == 'sector_tags'
              and s['offset'] == row['tags_offset'] and s['sha256'] == row['tags_sha256']]
    require(len(stored) == 1, 'sector tags absent from dossier, rescan the package with a current reader')
    require(row['tag_max'] <= 65535, 'cannot use a CRC-16 hypothesis for these tags')
    total = row['sector_count']
    first = start_sector if start_sector is not None else 0
    require(type(first) is int and 0 <= first < total, 'start sector outside section')
    path = Path(candidate)
    require(path.is_file() and not path.is_symlink(), 'expected a local regular file')
    with path.open('rb') as stream:
        data = stream.read((total-first)*512+1)
    count = (len(data)+511)//512
    require(0 < count <= total-first, 'candidate outside section')
    require(start_sector is not None or count == total, 'partial image requires --start-sector N')
    end = first + count
    declared = min(end*512, row['declared_length']) - first*512
    require(len(data) in (count*512, declared), 'only the declared final sector may omit its padding')
    tags = bytes.fromhex(stored[0]['hex'])[first*4:end*4]
    subset = dict(row, sector_count=count, declared_length=declared, tags_sha256=digest(tags))
    section = Section(parent['container'], parent['sha256'], bank['method'], row['data_offset']+512*first,
                      parent['transport_metadata'], subset, tags)
    check = compare_sector_tags(data, section)
    check['first_mismatches'] = [first+i for i in check['first_mismatches']]
    return dict(verification=archive.verification['verification'], source_sha256=archive.manifest['source_sha256'],
                artifact=bank['id'], artifact_sha256=bank['sha256'], member=row['member'],
                section_group=row['section_group'], section_sectors=total, start_sector=first,
                complete_section=first == 0 and end == total, candidate_sha256=digest(data),
                tags_parent=parent['id'], tags_offset=row['tags_offset']+first*4,
                **check)
