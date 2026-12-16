"""Vulnerability lifecycle register (the "cahier").

Keeps ONE consolidated row per logical vulnerability of a domain, updated at
every scan, so the state (new / open / fixed / reappeared) is a single source
of truth over time instead of a per-scan snapshot.

Design (validated with the operator):
  - Identity of a vuln = template_id + host (subdomain). NOT the full URL (its
    query string is volatile) and NOT the CVE (most findings have none).
  - Coverage rule: only an engine that has ALREADY detected a vuln can change
    its state. An engine that never saw it does not cover it, so its silence is
    ignored (it can never falsely mark the vuln "fixed"). This is what makes the
    register correct with several scan engines of different coverage.
  - Flapping smoothing: a vuln is marked "fixed" only after a covering engine
    misses it for FIX_CONFIRM_SCANS consecutive scans, so a one-off detection
    gap does not create a false "fixed/new" flip-flop.
  - Freshness: last_seen_date records when the state was last confirmed, so the
    UI can show how current the information is.

Defensive and fail-soft: detection/accounting only, never any exploitation.
"""

import logging
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Consecutive misses (by a covering engine) before a vuln is confirmed "fixed".
FIX_CONFIRM_SCANS = 2


def _host_of(vuln):
    """Best stable host for a finding: its subdomain, else the http_url host,
    else the target domain."""
    sub = getattr(vuln, 'subdomain', None)
    if sub is not None and getattr(sub, 'name', None):
        return sub.name.strip().lower()
    url = (vuln.http_url or '').strip()
    if url:
        try:
            host = urlparse(url if '://' in url else 'http://' + url).hostname
            if host:
                return host.strip().lower()
        except Exception:
            pass
    dom = getattr(vuln, 'target_domain', None)
    if dom is not None and getattr(dom, 'name', None):
        return dom.name.strip().lower()
    return ''


def vuln_key(vuln):
    """Stable identity of a vulnerability across scans: template_id + host.

    Falls back to the finding name when the template id is missing (non-nuclei
    source), so every finding still gets a key.
    """
    what = (vuln.template_id or '').strip().lower()
    if not what:
        what = (vuln.name or '').strip().lower()[:200]
    return f'{what}|{_host_of(vuln)}'


def update_lifecycle(scan_history_id):
    """Fold one scan into the domain's lifecycle register.

    Returns a summary dict {new, reappeared, fixed, still_open, ignored_absent}.
    Fail-soft: never raises.
    """
    from django.utils import timezone
    from startScan.models import (
        ScanHistory, Vulnerability, VulnerabilityLifecycle,
        VULN_STATUS_NEW, VULN_STATUS_OPEN, VULN_STATUS_FIXED, VULN_STATUS_REAPPEARED,
    )

    summary = {'new': [], 'reappeared': [], 'fixed': [], 'still_open': 0,
               'ignored_absent': 0, 'scan_history_id': scan_history_id}
    try:
        scan = ScanHistory.objects.filter(pk=scan_history_id).first()
        if scan is None:
            logger.error('ASM lifecycle: scan %s not found', scan_history_id)
            return summary
        domain_id = scan.domain_id
        engine_id = scan.scan_type_id
        now = timezone.now()

        # Build the set of vuln_keys present in this scan (dedupe; keep the
        # highest-priority representative per key).
        present = {}
        vulns = (
            Vulnerability.objects
            .filter(scan_history_id=scan_history_id)
            .select_related('subdomain', 'target_domain')
        )
        for v in vulns:
            k = vuln_key(v)
            cur = present.get(k)
            if cur is None or (v.priority_tier or 99) < (cur.priority_tier or 99):
                present[k] = v
        present_keys = set(present.keys())

        existing = {
            lc.vuln_key: lc
            for lc in VulnerabilityLifecycle.objects.filter(domain_id=domain_id)
        }

        # 1) Vulns present in this scan -> upsert.
        for k, v in present.items():
            lc = existing.get(k)
            if lc is None:
                lc = VulnerabilityLifecycle(
                    domain_id=domain_id, vuln_key=k,
                    first_seen_date=now, first_seen_scan=scan,
                    status=VULN_STATUS_NEW, times_seen=0, engines_seen=[],
                )
                summary['new'].append(k)
            elif lc.status == VULN_STATUS_FIXED:
                lc.status = VULN_STATUS_REAPPEARED
                lc.reappeared_at_scan = scan
                summary['reappeared'].append(k)
            else:
                lc.status = VULN_STATUS_OPEN
                summary['still_open'] += 1

            lc.template_id = ((v.template_id or '')[:300]) or None
            lc.subdomain_name = ((_host_of(v) or '')[:300]) or None
            lc.name = ((v.name or '')[:2500]) or None
            lc.severity = v.severity
            lc.priority_tier = v.priority_tier
            lc.last_vuln = v
            lc.last_seen_date = now
            lc.last_seen_scan = scan
            lc.times_seen = (lc.times_seen or 0) + 1
            lc.consecutive_missing = 0
            engines = list(lc.engines_seen or [])
            if engine_id is not None and engine_id not in engines:
                engines.append(engine_id)
            lc.engines_seen = engines
            lc.updated_at = now
            lc.save()

        # 2) Vulns absent from this scan -> decay + coverage rule + smoothing.
        for k, lc in existing.items():
            if k in present_keys:
                continue
            orig_status = lc.status
            orig_missing = lc.consecutive_missing or 0

            # (a) Decay "new" -> "open": a later scan is running, so the vuln is
            #     no longer brand-new. This is coverage-INDEPENDENT and safe (it
            #     is not a "fixed" claim), so it applies to every engine.
            if lc.status == VULN_STATUS_NEW and lc.first_seen_scan_id != scan.id:
                lc.status = VULN_STATUS_OPEN

            # (b) "Fixed" inference: only a COVERING engine (one that has already
            #     seen this vuln) may count the absence toward "fixed".
            covered = engine_id in (lc.engines_seen or [])
            if covered and lc.status != VULN_STATUS_FIXED:
                lc.consecutive_missing = (lc.consecutive_missing or 0) + 1
                if lc.consecutive_missing >= FIX_CONFIRM_SCANS:
                    lc.status = VULN_STATUS_FIXED
                    lc.fixed_at_scan = scan
                    summary['fixed'].append(k)
            elif not covered:
                summary['ignored_absent'] += 1

            if lc.status != orig_status or (lc.consecutive_missing or 0) != orig_missing:
                lc.updated_at = now
                lc.save()

        logger.info(
            'ASM lifecycle scan %s (domain %s, engine %s): +%d new, %d reappeared, '
            '%d fixed, %d still open, %d ignored (not covered)',
            scan_history_id, domain_id, engine_id, len(summary['new']),
            len(summary['reappeared']), len(summary['fixed']),
            summary['still_open'], summary['ignored_absent'])
        return summary
    except Exception as e:
        logger.error('ASM lifecycle failed for scan %s: %s', scan_history_id, e)
        return summary


def rebuild_for_domain(domain_id):
    """Rebuild a domain's register from scratch by replaying its successful
    scans in chronological order. Useful to retrofit existing history."""
    from startScan.models import ScanHistory, VulnerabilityLifecycle
    from reNgine.definitions import SUCCESS_TASK

    VulnerabilityLifecycle.objects.filter(domain_id=domain_id).delete()
    scans = (
        ScanHistory.objects
        .filter(domain_id=domain_id, scan_status=SUCCESS_TASK)
        .order_by('start_scan_date')
    )
    last = None
    n = 0
    for s in scans:
        last = update_lifecycle(s.id)
        n += 1
    logger.info('ASM lifecycle: rebuilt domain %s from %d scans', domain_id, n)
    return {'scans_replayed': n, 'last': last, 'domain_id': domain_id}


def changes_for_scan(scan_id):
    """Lifecycle-based changes attributable to one scan, via STABLE per-scan
    markers (robust even if the digest is regenerated after later scans):
      new        = rows whose first_seen_scan is this scan,
      reappeared = rows whose reappeared_at_scan is this scan,
      fixed      = rows whose fixed_at_scan is this scan.
    Each value is a list of VulnerabilityLifecycle rows (priority first).
    Fail-soft: returns empty lists on error."""
    from startScan.models import VulnerabilityLifecycle, DISPOSITION_REMEDIATE
    out = {'new': [], 'reappeared': [], 'fixed': []}
    try:
        qs = VulnerabilityLifecycle.objects.select_related('last_vuln')
        # Only vulns still "to remediate" count as actionable changes: a human
        # disposition (accepted / false positive / won't fix) suppresses alerts.
        actionable = qs.filter(disposition=DISPOSITION_REMEDIATE)
        out['new'] = list(
            actionable.filter(first_seen_scan_id=scan_id).order_by('priority_tier', 'name'))
        out['reappeared'] = list(
            actionable.filter(reappeared_at_scan_id=scan_id).order_by('priority_tier', 'name'))
        out['fixed'] = list(
            qs.filter(fixed_at_scan_id=scan_id).order_by('priority_tier', 'name'))
    except Exception as e:
        logger.error('ASM lifecycle changes_for_scan(%s) failed: %s', scan_id, e)
    return out
