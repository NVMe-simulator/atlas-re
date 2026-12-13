"""Advisory wall-clock and section progress for the lead's next pass."""
from datetime import datetime, timedelta, timezone

from ..common import SUBSYSTEMS, canonical, digest, read_json


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def start_clock(minutes):
    start = utc_now()
    try:
        deadline = start + timedelta(minutes=minutes)
    except OverflowError as exc:
        raise ValueError('session deadline exceeds the supported date range') from exc
    return dict(budget_minutes=minutes, started_at_utc=start.isoformat(), deadline_utc=deadline.isoformat())


def finish_clock(meta):
    if meta.get('session_clock'):
        meta['session_clock']['finished_at_utc'] = utc_now().isoformat()


def clock_status(meta):
    clock = meta.get('session_clock')
    if clock is None:
        return None  # Older runs have no measured start.
    start = datetime.fromisoformat(clock['started_at_utc'])
    end = datetime.fromisoformat(clock['finished_at_utc']) if 'finished_at_utc' in clock else utc_now()
    elapsed = max(0, int((end - start).total_seconds()))
    duration = clock['budget_minutes'] * 60
    remaining = max(0, duration - elapsed)
    review = duration // 6
    return dict(clock, advisory=True, elapsed_seconds=elapsed, remaining_seconds=remaining,
                review_reserve_seconds=review, analysis_remaining_seconds=max(0, remaining - review))


def clear_section_checks(meta, names):
    checks = meta.get('section_checks', {})
    stale = checks.keys() & names
    for name in stale:
        del checks[name]
    return bool(stale)


def section_progress(work, meta):
    frozen = meta['phase'] in ('FROZEN', 'REVISING')
    path = work / ('draft-frozen.json' if frozen else 'draft.json')
    try:
        draft = read_json(path) if path.is_file() else {}
        if not isinstance(draft, dict):
            raise ValueError('draft must be a JSON object')
    except ValueError as exc:
        # A broken editable draft still has to be recoverable through pass --begin.
        draft = {}
        error = str(exc)
    else:
        error = None
    names = list(SUBSYSTEMS)
    if meta.get('bounded_passes') or meta.get('full_survey') or 'other' in draft:
        names.append('other')
    checks = meta.get('section_checks', {})
    if frozen:
        matching = digest(canonical(draft)) == meta.get('draft_sha256')
        complete = [name for name in names if matching and name in draft and
                    name not in meta.get('unsubmitted_sections', [])]
    else:
        complete = [name for name in names if name in draft and
                    checks.get(name, {}).get('draft_sha256') == digest(canonical(draft[name]))]
    remaining = [name for name in names if name not in complete]
    limited = [name for name in complete if checks.get(name, {}).get('status') == 'PASS_LIMITED']
    if frozen and 'frozen_limited_sections' in meta:
        limited = [name for name in complete if name in meta['frozen_limited_sections']]
    unsubmitted = meta.get('unsubmitted_sections', ()) if frozen else ()
    result = dict(completed_sections=complete, remaining_sections=remaining,
                  unchecked_drafts=[name for name in remaining if name in draft and name not in unsubmitted],
                  limited_sections=limited)
    if error:
        result['draft_error'] = error
    return result


def navigation(work, meta):
    result = dict(session_clock=clock_status(meta))
    if meta['phase'] in ('READY', 'FROZEN', 'REVISING'):
        result['progress'] = section_progress(work, meta)
    return result
