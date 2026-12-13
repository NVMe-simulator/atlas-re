"""Split a frozen review into disjoint scopes. Only the lead can record decisions."""
import re

from ..common import SUBSYSTEMS, canonical, digest, read_json, write_json
from ..model import claims, require, validate_review_entry, validate_verdict
from .recheck import complete_review
from .state import current

DEFAULT_LIMIT = 12
_MISSING = object()


def _hash(value):
    return digest(canonical(value))


def _read(work, checksum):
    require(isinstance(checksum, str) and re.fullmatch('[a-f0-9]{64}', checksum), 'invalid review receipt')
    path = work / 'review-pages' / (checksum + '.json')
    require(path.is_file() and not path.is_symlink(), 'missing review receipt')
    value = read_json(path)
    require(_hash(value) == checksum, 'review receipt changed')
    return value


def _store(work, value):
    checksum = _hash(value)
    path = work / 'review-pages' / (checksum + '.json')
    if path.exists() or path.is_symlink():
        _read(work, checksum)
    else:
        write_json(path, value)
    return checksum


def _groups(draft, required, limit):
    """Keep related operations in author order and include the whole chapter as context."""
    require(type(limit) is int and limit > 0, 'review limit must be positive')
    wanted = set(required)
    groups = []
    for name in (*SUBSYSTEMS, 'other'):
        if name not in draft:
            continue
        keys = [key for key in claims({name: draft[name]}) if key in wanted]
        for start in range(0, len(keys), limit):
            groups.append((name, sorted(keys[start:start+limit])))
    require(sorted(key for _, keys in groups for key in keys) == sorted(required), 'invalid review scope')
    return groups


def _check_result(value, scope, units, export):
    require(isinstance(value, dict) and set(value) == {
        'draft_sha256', 'export_sha256', 'review_scope_sha256', 'reviews'
    }, 'expected a scoped verdict with three SHA-256 digests and reviews')
    require(all(value[k] == scope[k] for k in ('draft_sha256', 'export_sha256'))
            and value['review_scope_sha256'] == _hash(scope), 'different review page or frozen snapshot')
    rows = value['reviews']
    require(isinstance(rows, list) and all(isinstance(r, dict) and isinstance(r.get('id'), str) for r in rows)
            and sorted(r['id'] for r in rows) == scope['required_ids'], 'missing, extra or duplicate page reviews')
    for row in rows:
        try:
            validate_review_entry(row, export, units[row['id']])
        except ValueError as exc:
            raise ValueError(f"{row['id']}: {exc}") from exc
    return rows


def review_page(pointer, limit=None, *, result=_MISSING):
    """Replay hash-bound receipts, accept at most one page and expose the next scope."""
    work, meta = current(pointer)
    require(meta['phase'] == 'FROZEN', 'review pages require FROZEN')
    if result is _MISSING:
        result = None
    else:
        require(isinstance(result, dict), 'page verdict must be an object')
    draft = read_json(work / 'draft-frozen.json')
    export = read_json(work / 'ghidra-export.json')
    hashes = dict(draft_sha256=_hash(draft), export_sha256=_hash(export))
    require(all(meta[k] == v for k, v in hashes.items()), 'frozen snapshot changed')
    units = claims(draft)
    path = work / 'review-scope.json'
    verdict = work / 'verdict.json'
    state = meta.get('review_pages')
    if state is None:
        require(result is None, 'call review-page before record-review')
        state = dict(limit=DEFAULT_LIMIT if limit is None else limit, receipts=[],
                     original_scope=meta.get('review_scope_sha256'))
        if state['original_scope']:
            original = read_json(path)
            require(_hash(original) == state['original_scope'], 'different revision scope')
            _store(work, original)
        meta['review_pages'] = state
    require(limit is None or limit == state['limit'], 'cannot change the page size during a review')
    original = _read(work, state['original_scope']) if state['original_scope'] else None
    if original is not None:
        require(all(original[k] == v for k, v in hashes.items()), 'different revision snapshot')
    required = original['required_ids'] if original is not None else list(units)
    groups = _groups(draft, required, state['limit'])
    receipts = state['receipts']
    require(len(receipts) <= len(groups), 'invalid page count')
    if result is not None and receipts and _hash(result) == receipts[-1]:
        result = None  # The writer may have lost the response after an atomic commit.
    if result is not None:
        require(len(receipts) < len(groups), 'review already complete')
        require(_hash(read_json(path)) == meta['review_scope_sha256'], 'active scope changed, run review-page')
    reviews = []
    for index, (name, keys) in enumerate(groups):
        scope = dict(hashes, required_ids=keys, sections={name: draft[name]})
        if index < len(receipts):
            reviews.extend(_check_result(_read(work, receipts[index]), scope, units, export))
        elif result is not None:
            require(_hash(scope) == meta['review_scope_sha256'], 'active scope changed, run review-page')
            reviews.extend(_check_result(result, scope, units, export))
            receipts.append(_store(work, result))
            result = None
        else:
            # Commit progress first. A retry regenerates the exact same scope if writing it failed.
            state.update(total=len(groups), required=len(required), reviewed=len(reviews))
            meta['review_scope_sha256'] = _store(work, scope)
            write_json(work / 'meta.json', meta)
            write_json(path, scope)
            return dict(status='REVIEW_PAGE', page=index+1, pages=len(groups), section=name,
                        reviewed=len(reviews), required=len(required), required_ids=keys,
                        review_scope=str(path), export=str(work / 'ghidra-export.json'),
                        evidence=str(work / 'evidence'), review_scope_sha256=meta['review_scope_sha256'])

    # Persist even the final receipt so an interrupted merge can be repeated.
    state.update(total=len(groups), required=len(required), reviewed=len(reviews))
    write_json(work / 'meta.json', meta)
    # Restore a targeted revision's scope before applying the existing carry-forward checks.
    order = {key: i for i, key in enumerate(units)}
    merged = dict(hashes, reviews=sorted(reviews, key=lambda row: order[row['id']]))
    meta.pop('review_scope_sha256', None)
    if original is not None:
        merged['review_scope_sha256'] = meta['review_scope_sha256'] = state['original_scope']
        write_json(path, original)
    else:
        path.unlink(missing_ok=True)
    state['verdict_sha256'] = _hash(merged)
    full = complete_review(work, meta, draft, export, merged)
    validate_verdict(draft, full, export)
    write_json(verdict, merged)
    write_json(work / 'meta.json', meta)
    return dict(status='REVIEW_COMPLETE', pages=len(groups), reviewed=len(reviews),
                carried=len(full['reviews'])-len(reviews), review=str(verdict))
