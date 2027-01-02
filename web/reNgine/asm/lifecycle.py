"""Vulnerability lifecycle register (the "cahier").

One row per logical vulnerability: test (template_id) + host + port. Everything
that happens to it is written once in its journal (VulnerabilityEvent), and the
row is only a summary computed from that journal by compute_state(). So the
result does not depend on the order in which scans are processed, processing a
scan twice changes nothing, every past cycle stays readable, and rebuilding the
register cannot lose a decision.

What each observation is allowed to say:
  - Seen by a scan or by a recheck: the finding is there (new / open /
    reappeared). True whatever the engine.
  - Not reported by a scan: proves nothing (other engine, service down, one-off
    miss). It never closes a finding, it only triggers a recheck. It is not even
    written when a tool crashed during the scan, or for a test of one address.
  - Recheck, the service answered and the same test finds nothing: fixed.
  - Recheck, nothing answers any more, several times over at least a day: no
    longer exposed. Before that, or if the recheck could not run: unchanged.
  - Recheck, a firewall refused the test or seems to ignore us: unchanged. That
    is not a repair, whoever is not blocked may still reach the flaw.
  - A person confirms the repair: fixed. Offered only when the tool cannot tell
    (see reNgine.asm.recheck.can_be_confirmed).

This is how vulnerability scanners work: Tenable and Qualys close a finding only
when the check ran again on a target that answered.

Dispositions (accepted risk, false positive...) are decided by a person and kept
apart from the state. An accepted risk comes back to the list on its end date.
"""

import logging
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# A service is "no longer exposed" after this many rechecks in a row without any
# answer, the first and the last being at least this far apart. Clicking the
# button several times in a minute is therefore not enough.
GONE_MIN_CHECKS = 3
GONE_MIN_SPAN = timedelta(hours=24)

# Default length of an accepted risk, in days (same default as DefectDojo).
RISK_ACCEPTANCE_DAYS = 180

MAX_RECHECK_INPUTS = 10
UNKNOWN_PORT = '?'


# --------------------------------------------------------------------------
# Identity
# --------------------------------------------------------------------------

def _parse(url):
    url = (url or '').strip()
    # sanitize_url used to turn 'https://host:443' into 'httpss://host'.
    if url.startswith('httpss://'):
        url = 'https://' + url[len('httpss://'):]
    return urlparse(url if '://' in url else 'http://' + url)


def _host_of(vuln):
    """Best stable host for a finding: its subdomain, else the http_url host,
    else the target domain."""
    sub = getattr(vuln, 'subdomain', None)
    if sub is not None and getattr(sub, 'name', None):
        return sub.name.strip().lower()
    if vuln.http_url:
        try:
            host = _parse(vuln.http_url).hostname
            if host:
                return host.strip().lower()
        except ValueError:
            pass
    dom = getattr(vuln, 'target_domain', None)
    if dom is not None and getattr(dom, 'name', None):
        return dom.name.strip().lower()
    return ''


def _port_of(vuln):
    """Port of the affected service, None when the finding has none (DNS...)."""
    if (vuln.type or '').lower() == 'dns' or not vuln.http_url:
        return None
    try:
        parsed = _parse(vuln.http_url)
        return parsed.port or {'http': 80, 'https': 443}.get(parsed.scheme)
    except ValueError:
        return None


def _what_of(vuln):
    """The test, or the finding name when the tool has no test id."""
    return (vuln.template_id or '').strip().lower() or (vuln.name or '').strip().lower()[:200]


def vuln_key(vuln):
    """Stable identity of a vulnerability across scans: test + host + port. NOT
    the URL (its query string is volatile), NOT the CVE (most findings have none)."""
    return f'{_what_of(vuln)}|{_host_of(vuln)}|{_port_of(vuln) or ""}'


def _inputs_for(vuln):
    """Addresses from which the same test finds this again.

    Known since the tool's input is recorded. For older findings only the matched
    URL is left, so every parent path is tried: one of them was the input."""
    if vuln.input_url:
        return [vuln.input_url]
    host, port = _host_of(vuln), _port_of(vuln)
    if (vuln.type or 'http').lower() != 'http':
        return [f'{host}:{port}' if port else host]
    try:
        parsed = _parse(vuln.http_url)
    except ValueError:
        return []
    if not parsed.netloc:
        return []
    base, parts = f'{parsed.scheme}://{parsed.netloc}', [p for p in parsed.path.split('/') if p]
    return [base] + [f'{base}/{"/".join(parts[:i])}' for i in range(1, len(parts) + 1)]


# --------------------------------------------------------------------------
# State computed from the journal
# --------------------------------------------------------------------------

@dataclass
class State:
    status: Optional[str] = None
    first_seen: Optional[datetime] = None
    first_seen_scan_id: Optional[int] = None
    last_seen: Optional[datetime] = None
    last_seen_scan_id: Optional[int] = None
    times_seen: int = 0
    missing: int = 0
    engines: list = field(default_factory=list)
    last_checked: Optional[datetime] = None
    last_result: str = ''
    unreachable: list = field(default_factory=list)
    answered_at: Optional[datetime] = None   # last proof that the service answers us
    silent_since: Optional[datetime] = None  # first check since then without any answer
    fix_verified: bool = False
    decision: object = None          # last decision event still in force
    review_note: str = ''
    transitions: list = field(default_factory=list)  # [(event, new status)]


def compute_state(events):
    """Fold the journal of ONE finding, in the order things happened."""
    from startScan.models import (
        CHECK_ABSENT, CHECK_BLOCKED, CHECK_INCONCLUSIVE, CHECK_PRESENT, CHECK_UNREACHABLE,
        DISPOSITION_REMEDIATE,
        EVENT_CHECK, EVENT_CONFIRMED, EVENT_DECISION, EVENT_DECISION_EXPIRED, EVENT_IMPORTED,
        EVENT_NOT_SEEN, EVENT_SEEN, EVENT_SEEN_ALONE,
        VULN_STATUS_ACTIVE, VULN_STATUS_FIXED, VULN_STATUS_NEW,
        VULN_STATUS_NOT_EXPOSED, VULN_STATUS_OPEN, VULN_STATUS_REAPPEARED,
    )
    s, seen = State(), (EVENT_SEEN, EVENT_SEEN_ALONE)

    def move(event, status):
        if status != s.status:
            s.status = status
            s.transitions.append((event, status))

    for e in sorted(events, key=lambda e: (e.occurred_at, e.id)):
        details = e.details or {}

        if e.kind == EVENT_IMPORTED:
            s.status = details.get('status') or s.status or VULN_STATUS_OPEN
            s.fix_verified = False
            s.times_seen = max(s.times_seen, details.get('times_seen') or 0)
            s.engines += [i for i in details.get('engines') or [] if i not in s.engines]
            s.review_note = details.get('review_note') or s.review_note
            first, last = (_date(details.get(k)) for k in ('first_seen', 'last_seen'))
            if first and (s.first_seen is None or first < s.first_seen):
                s.first_seen, s.first_seen_scan_id = first, details.get('first_seen_scan')
            if last and (s.last_seen is None or last > s.last_seen):
                s.last_seen, s.last_seen_scan_id = last, details.get('last_seen_scan')

        elif e.kind in seen or (e.kind == EVENT_CHECK and e.result == CHECK_PRESENT):
            if s.status is None:
                move(e, VULN_STATUS_NEW)
            elif s.status in (VULN_STATUS_FIXED, VULN_STATUS_NOT_EXPOSED):
                move(e, VULN_STATUS_REAPPEARED)
            else:
                move(e, VULN_STATUS_OPEN)
            if s.first_seen is None or e.occurred_at < s.first_seen:
                s.first_seen, s.first_seen_scan_id = e.occurred_at, e.scan_id
            s.last_seen = e.occurred_at
            if e.kind in seen:
                s.last_seen_scan_id = e.scan_id
            s.times_seen += 1
            s.missing, s.unreachable, s.fix_verified = 0, [], False
            engine = details.get('engine_id')
            if engine is not None and engine not in s.engines:
                s.engines.append(engine)

        elif e.kind == EVENT_NOT_SEEN and s.status is not None:
            s.missing += 1
            if s.status == VULN_STATUS_NEW:
                move(e, VULN_STATUS_OPEN)

        elif e.kind == EVENT_CHECK and s.status is not None:
            if e.result == CHECK_ABSENT:
                move(e, VULN_STATUS_FIXED)
                s.unreachable, s.fix_verified = [], True
            elif e.result == CHECK_UNREACHABLE:
                s.unreachable.append(e.occurred_at)
                if (s.status in VULN_STATUS_ACTIVE
                        and len(s.unreachable) >= GONE_MIN_CHECKS
                        and s.unreachable[-1] - s.unreachable[0] >= GONE_MIN_SPAN):
                    move(e, VULN_STATUS_NOT_EXPOSED)
            elif e.result == CHECK_BLOCKED and not details.get('answered'):
                # Is it gone, or are we ignored? Unknown: counting starts again.
                s.unreachable = []
            elif e.result in (CHECK_BLOCKED, CHECK_INCONCLUSIVE) and details.get('answered'):
                s.unreachable = []
                if s.status == VULN_STATUS_NOT_EXPOSED:
                    # It answers again and the flaw was never disproved.
                    move(e, VULN_STATUS_OPEN)
            if s.status == VULN_STATUS_NEW:
                move(e, VULN_STATUS_OPEN)

        elif e.kind == EVENT_CONFIRMED and s.status is not None:
            move(e, VULN_STATUS_FIXED)
            s.unreachable, s.fix_verified = [], True

        elif e.kind == EVENT_DECISION:
            s.decision = e if details.get('disposition') != DISPOSITION_REMEDIATE else None
            s.review_note = ''

        elif e.kind == EVENT_DECISION_EXPIRED:
            s.decision = None
            s.review_note = details.get('note') or ''

        if e.kind == EVENT_CHECK:
            s.last_checked, s.last_result = e.occurred_at, e.result
        if e.kind in seen or (e.kind == EVENT_CHECK and details.get('answered')):
            s.answered_at, s.silent_since = e.occurred_at, None
        elif e.kind == EVENT_CHECK and details.get('silent') and s.silent_since is None:
            s.silent_since = e.occurred_at
    return s


def _date(value):
    from django.utils.dateparse import parse_datetime
    return parse_datetime(value) if value else None


# --------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------

@contextmanager
def _one_writer(domain_id):
    """One transaction at a time per target, without blocking running scans that
    insert rows pointing to it (hence no_key)."""
    from django.db import transaction
    from targetApp.models import Domain
    with transaction.atomic():
        list(Domain.objects.select_for_update(no_key=True).filter(pk=domain_id).values_list('pk'))
        yield


def _summarize(lc):
    """Recompute the row from its journal and save it."""
    from django.utils import timezone
    from startScan.models import DISPOSITION_REMEDIATE, ScanHistory, VulnerabilityEvent

    s = compute_state(VulnerabilityEvent.objects.filter(lifecycle=lc).select_related('author'))
    scans = set(ScanHistory.objects.filter(
        pk__in=[i for i in (s.first_seen_scan_id, s.last_seen_scan_id) if i]).values_list('pk', flat=True))
    lc.status = s.status or lc.status
    lc.first_seen_date = s.first_seen or lc.first_seen_date
    lc.first_seen_scan_id = s.first_seen_scan_id if s.first_seen_scan_id in scans else None
    lc.last_seen_date = s.last_seen
    lc.last_seen_scan_id = s.last_seen_scan_id if s.last_seen_scan_id in scans else None
    lc.times_seen = s.times_seen
    lc.consecutive_missing = s.missing
    lc.engines_seen = s.engines
    lc.last_checked_at = s.last_checked
    lc.last_check_result = s.last_result
    lc.unreachable_since = s.unreachable[0] if s.unreachable else None
    lc.fix_verified = s.fix_verified
    lc.review_note = s.review_note[:500]
    if s.decision is None:
        lc.disposition = DISPOSITION_REMEDIATE
        lc.disposition_reason = lc.disposition_by = lc.disposition_at = lc.review_date = None
    else:
        details = s.decision.details
        lc.disposition = details['disposition']
        lc.disposition_reason = details.get('reason') or None
        lc.disposition_by = s.decision.author
        lc.disposition_at = s.decision.occurred_at
        lc.review_date = details.get('review_date') or None
    lc.updated_at = timezone.now()
    lc.save()
    lc.refresh_from_db(fields=['review_date'])
    return s


def update_lifecycle(scan_history_id, subscan_id=None):
    """Write what one scan saw, and did not see, into the register.

    With `subscan_id`: what this test of one address saw. It says nothing about the
    rest of the target, and neither does a scan during which a tool crashed, nor one whose
    engine tests no vulnerability: only what was found is written then, never what was not.

    Returns {new, reappeared: [vuln_key], seen, missed: int, scan_history_id}.
    Can be called again for the same scan, or for an old one. Fail-soft: never raises.
    """
    from django.db.models import F
    from reNgine.asm.leads import unanswered_ip
    from reNgine.definitions import SUCCESS_TASK, VULNERABILITY_SCAN
    from startScan.models import (
        ScanHistory, SubScan, Vulnerability, VulnerabilityEvent, VulnerabilityLifecycle,
        EVENT_NOT_SEEN, EVENT_SEEN, EVENT_SEEN_ALONE,
        VULN_STATUS_ACTIVE, VULN_STATUS_NEW, VULN_STATUS_REAPPEARED,
    )
    summary = {'new': [], 'reappeared': [], 'seen': 0, 'missed': 0,
               'scan_history_id': scan_history_id}
    try:
        scan = ScanHistory.objects.select_related('scan_type').filter(pk=scan_history_id).first()
        if scan is None:
            logger.error('ASM lifecycle: scan %s not found', scan_history_id)
            return summary
        subscan = None
        if subscan_id is not None:
            subscan = SubScan.objects.select_related('engine').get(pk=subscan_id, scan_history=scan)
        engine = subscan.engine if subscan else scan.scan_type
        details = {'engine_id': engine.id if engine else None, 'engine': engine.engine_name if engine else None}
        found_here = Vulnerability.objects.filter(scan_history=scan)
        if subscan:
            kind = EVENT_SEEN_ALONE
            details['subscan_id'] = subscan.id
            found_here = found_here.filter(vuln_subscan_ids=subscan)
        else:
            kind = EVENT_SEEN
            # What a test of one address found later is stored with this scan, which did not see it.
            found_here = found_here.exclude(pk__in=Vulnerability.objects.filter(
                scan_history=scan, vuln_subscan_ids__start_scan_date__lte=F('discovered_date')).values('pk'))

        with _one_writer(scan.domain_id):
            expire_due_decisions(domain_id=scan.domain_id)
            found = {}
            for v in found_here.select_related('subdomain', 'target_domain').order_by('id'):
                found.setdefault(vuln_key(v), []).append(v)
            rows = {lc.vuln_key: lc
                    for lc in VulnerabilityLifecycle.objects.filter(domain_id=scan.domain_id)}

            # The database refuses a scan twice, not a test of one address.
            already = set(VulnerabilityEvent.objects.filter(
                scan=scan, kind=EVENT_SEEN_ALONE, details__subscan_id=subscan.id)
                .values_list('lifecycle', flat=True)) if subscan else set()
            events, touched = [], []
            for key, vulns in found.items():
                # Several raw findings can share a key: keep the most urgent one.
                v = min(vulns, key=lambda v: v.priority_tier or 99)
                seen_at = max((x.discovered_date for x in vulns if x.discovered_date),
                              default=scan.start_scan_date)
                if subscan:  # it may have found again what the scan had already recorded
                    seen_at = max(seen_at, subscan.start_scan_date)
                lc = rows.get(key)
                # An old scan processed late must not overwrite a more recent description.
                latest = lc is None or lc.last_seen_date is None or seen_at >= lc.last_seen_date
                if lc is None:
                    lc = _adopt_unknown_port(rows, v) or VulnerabilityLifecycle(
                        domain_id=scan.domain_id, first_seen_date=seen_at)
                if latest:
                    _describe(lc, key, v, vulns)
                lc.save()
                if lc.pk not in already:
                    events.append(VulnerabilityEvent(
                        lifecycle=lc, kind=kind, occurred_at=seen_at, scan=scan, details=details))
                touched.append(lc)
            summary['seen'] = len(touched)

            complete = (subscan is None and scan.scan_status == SUCCESS_TASK
                        and (scan.tasks is None or VULNERABILITY_SCAN in scan.tasks))
            for lc in rows.values() if complete else ():
                if (lc.vuln_key not in found and lc.status in VULN_STATUS_ACTIVE
                        and lc.first_seen_date < scan.start_scan_date
                        # not tested by this scan: nothing to say about it
                        and not unanswered_ip(lc.subdomain_name, scan.domain_id)):
                    events.append(VulnerabilityEvent(
                        lifecycle=lc, kind=EVENT_NOT_SEEN, scan=scan, details=details,
                        occurred_at=scan.start_scan_date))
                    touched.append(lc)
                    summary['missed'] += 1

            # Already written for this scan: ignored (see asm_event_once_per_scan).
            VulnerabilityEvent.objects.bulk_create(events, ignore_conflicts=True)
            for lc in touched:
                for event, status in _summarize(lc).transitions:
                    if event.scan_id != scan.id or (event.details or {}).get('subscan_id') != subscan_id:
                        continue
                    if status == VULN_STATUS_NEW:
                        summary['new'].append(lc.vuln_key)
                    elif status == VULN_STATUS_REAPPEARED:
                        summary['reappeared'].append(lc.vuln_key)

        logger.info('ASM lifecycle scan %s%s: %d seen (%d new, %d reappeared), %d not reported',
                    scan_history_id, f' (test of one address {subscan_id})' if subscan else '', summary['seen'], len(summary['new']),
                    len(summary['reappeared']), summary['missed'])
    except Exception as e:
        logger.exception('ASM lifecycle failed for scan %s: %s', scan_history_id, e)
    return summary


def _adopt_unknown_port(rows, vuln):
    """Row of the old register whose port could not be found: this is its port."""
    return rows.pop(f'{_what_of(vuln)}|{_host_of(vuln)}|{UNKNOWN_PORT}', None)


def _describe(lc, key, v, vulns):
    lc.vuln_key = key
    lc.template_id = ((v.template_id or '')[:300]) or None
    lc.subdomain_name = (_host_of(v)[:300]) or None
    lc.port = _port_of(v)
    lc.name = ((v.name or '')[:2500]) or None
    lc.severity = v.severity
    lc.priority_tier = v.priority_tier
    lc.last_vuln = v
    inputs = list(dict.fromkeys(i for x in vulns for i in _inputs_for(x)))
    lc.recheck_data = {
        'source': v.source or '', 'type': (v.type or '').lower(), 'template': v.template or '',
        'inputs': inputs[:MAX_RECHECK_INPUTS], 'url': v.http_url or '',
    }


def forget_events(events):
    """Remove these lines from the journal and recompute their findings. A finding
    without any line left goes away. Returns [(status before, status after, id)] of
    the findings that changed. Only for asm_forget_scan: a person asks for it."""
    from startScan.models import VulnerabilityEvent, VulnerabilityLifecycle
    changed, by_domain = [], {}
    for e in events:
        by_domain.setdefault(e.lifecycle.domain_id, []).append(e)
    for domain_id, lines in by_domain.items():
        with _one_writer(domain_id):
            VulnerabilityEvent.objects.filter(pk__in=[e.pk for e in lines]).delete()
            for lc in VulnerabilityLifecycle.objects.filter(pk__in={e.lifecycle_id for e in lines}):
                pk, before, after = lc.pk, lc.get_status_display(), 'retirée du registre'
                if lc.events.exists():
                    _summarize(lc)
                    after = lc.get_status_display()
                else:
                    lc.delete()
                if before != after:
                    changed.append((before, after, pk))
    return changed


def record_check(lc, result, started_at, details, scan=None, author=None):
    """Write the result of a recheck. `started_at` matters: a finding detected
    after the recheck began must not be closed by it."""
    from startScan.models import EVENT_CHECK, VulnerabilityEvent
    with _one_writer(lc.domain_id):
        VulnerabilityEvent.objects.create(
            lifecycle=lc, kind=EVENT_CHECK, result=result, occurred_at=started_at,
            scan=scan, author=author, author_name=author.username if author else '', details=details)
        lc.refresh_from_db()
        lc.check_requested_at = None
        return _summarize(lc)


def confirm_fix(lc, user, note=''):
    """A person has checked on the server that the finding is repaired. The caller
    checks the permission. Returns False if the tool can tell by itself."""
    from django.utils import timezone
    from reNgine.asm.recheck import can_be_confirmed
    from startScan.models import EVENT_CONFIRMED, VulnerabilityEvent
    with _one_writer(lc.domain_id):
        lc.refresh_from_db()  # a scan may have found it again meanwhile
        if not can_be_confirmed(lc):
            return False
        VulnerabilityEvent.objects.create(
            lifecycle=lc, kind=EVENT_CONFIRMED, occurred_at=timezone.now(),
            author=user, author_name=user.username, details={'reason': note})
        _summarize(lc)
        return True


def record_decision(lc, user, disposition, reason='', review_date=None):
    """Write a human decision. The caller checks the permission."""
    from django.utils import timezone
    from startScan.models import EVENT_DECISION, VulnerabilityEvent
    with _one_writer(lc.domain_id):
        VulnerabilityEvent.objects.create(
            lifecycle=lc, kind=EVENT_DECISION, occurred_at=timezone.now(),
            author=user, author_name=user.username,
            details={'disposition': disposition, 'reason': reason,
                     'review_date': review_date.isoformat() if review_date else None})
        lc.refresh_from_db()
        return _summarize(lc)


def expire_due_decisions(**row_filter):
    """Put back in the list the findings whose decision has reached its end date.
    The decision itself stays in the journal. Returns how many came back."""
    from django.utils import timezone
    from startScan.models import (
        DISPOSITION_REMEDIATE, EVENT_DECISION_EXPIRED, VulnerabilityEvent, VulnerabilityLifecycle)
    due = (VulnerabilityLifecycle.objects.filter(**row_filter)
           .exclude(disposition=DISPOSITION_REMEDIATE).filter(review_date__lt=timezone.localdate()))
    done = 0
    for pk, domain_id in list(due.values_list('pk', 'domain_id')):
        with _one_writer(domain_id):
            lc = due.filter(pk=pk).first()  # may have been decided again meanwhile
            if lc is None:
                continue
            VulnerabilityEvent.objects.create(
                lifecycle=lc, kind=EVENT_DECISION_EXPIRED, occurred_at=timezone.now(),
                details={'disposition': lc.disposition, 'note': (
                    f'La décision « {lc.get_disposition_display()} » a pris fin le '
                    f'{lc.review_date:%d/%m/%Y}. À décider de nouveau.')})
            _summarize(lc)
            done += 1
    return done


def rebuild_for_domain(domain_id):
    """Replay a target's finished scans and tests of one address into its register, for
    instance after a failed update. Nothing is deleted: decisions, rechecks and dates
    are kept. Stopped scans are left out."""
    from startScan.models import ScanHistory, SubScan
    from reNgine.definitions import FAILED_TASK, SUCCESS_TASK
    ended = (SUCCESS_TASK, FAILED_TASK)
    runs = [(start, pk, None) for start, pk in ScanHistory.objects.filter(
        domain_id=domain_id, scan_status__in=ended).values_list('start_scan_date', 'id')]
    runs += SubScan.objects.filter(scan_history__domain_id=domain_id, status__in=ended).values_list(
        'start_scan_date', 'scan_history_id', 'id')
    last, n = None, 0
    for _start, scan_id, subscan_id in sorted(runs, key=lambda run: run[0]):
        last, n = update_lifecycle(scan_id, subscan_id), n + 1
    logger.info('ASM lifecycle: %d scans replayed for domain %s', n, domain_id)
    return {'scans_replayed': n, 'last': last, 'domain_id': domain_id}


# --------------------------------------------------------------------------
# Reading
# --------------------------------------------------------------------------

def changes_for_scan(scan_id):
    """What changed because of one scan and of the rechecks it triggered:
    {new, reappeared, fixed, not_exposed: [row]}, most urgent first.

    Read from the journal, so the answer for an old scan never changes. New and
    reappeared findings on which a person has already decided are left out: they
    must not raise an alert. Fail-soft: empty lists on error."""
    from startScan.models import (
        DISPOSITION_REMEDIATE, EVENT_SEEN_ALONE, VULN_STATUS_FIXED, VULN_STATUS_NEW, VULN_STATUS_NOT_EXPOSED,
        VULN_STATUS_REAPPEARED, VulnerabilityEvent, VulnerabilityLifecycle)
    names = {VULN_STATUS_NEW: 'new', VULN_STATUS_REAPPEARED: 'reappeared',
             VULN_STATUS_FIXED: 'fixed', VULN_STATUS_NOT_EXPOSED: 'not_exposed'}
    out = {name: [] for name in names.values()}
    try:
        concerned = VulnerabilityEvent.objects.filter(scan_id=scan_id).values('lifecycle')
        journals = {}
        for event in VulnerabilityEvent.objects.filter(lifecycle__in=concerned):
            journals.setdefault(event.lifecycle_id, []).append(event)
        changed = {}
        for pk, events in journals.items():
            for event, status in compute_state(events).transitions:
                if event.scan_id == scan_id and event.kind != EVENT_SEEN_ALONE and status in names:
                    changed[pk] = names[status]
        for lc in (VulnerabilityLifecycle.objects.filter(pk__in=changed)
                   .select_related('last_vuln').order_by('priority_tier', 'name')):
            kind = changed[lc.pk]
            if kind in ('new', 'reappeared') and lc.disposition != DISPOSITION_REMEDIATE:
                continue
            out[kind].append(lc)
        # The same flaw on a name and on its IP is one change (see twins.py).
        from reNgine.asm.twins import without_twins
        out = {kind: without_twins(rows) for kind, rows in out.items()}
    except Exception as e:
        logger.exception('ASM lifecycle changes_for_scan(%s) failed: %s', scan_id, e)
    return out
