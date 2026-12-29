"""Scan-to-scan diff.

At the end of a scan, compare the current scan with the most recent
*successfully completed* scan of the same domain AND the same scan engine
(so a monitoring scan is diffed against the previous monitoring scan, not
against a Full/Fast scan whose coverage differs), and record the deltas
(vulnerabilities, ports, subdomains) into a ScanDiff row.

The very first scan of a domain has no predecessor: we still create a
ScanDiff (with previous_scan=None) as a baseline, but we do NOT flag every
asset as "new" - the real diff starts at the second scan.

A scan during which a tool crashed did not look at everything: what it adds is
real, what it lacks means nothing and is not counted as removed.
"""

import logging

from django.utils import timezone

logger = logging.getLogger(__name__)

# Cap how many items we store in the JSON detail payloads, to keep rows small
# on very large scans. Counters are always exact; only the drill-down lists cap.
MAX_DETAIL_ITEMS = 500

INCOMPLETE = ("Scan incomplet : une étape a échoué, une partie des tests n'a pas été faite. "
              "Une absence ne veut rien dire.")


def is_incomplete(diff):
    from reNgine.definitions import FAILED_TASK
    return diff.current_scan.scan_status == FAILED_TASK


def _subdomain_names(scan):
    from startScan.models import Subdomain
    return set(
        Subdomain.objects
        .filter(scan_history=scan)
        .values_list('name', flat=True)
    )


def _ports_set(scan):
    """Return a set of (ip_address, port_number) for a scan."""
    from startScan.models import Port
    rows = (
        Port.objects
        .filter(ip_address__ip_addresses__scan_history=scan)
        .values_list('ip_address__address', 'number')
        .distinct()
    )
    return {(ip or '', num) for ip, num in rows}


def _vuln_map(scan):
    """Return {(name, http_url): vuln_dict} for a scan's vulnerabilities."""
    from startScan.models import Vulnerability
    out = {}
    vulns = (
        Vulnerability.objects
        .filter(scan_history=scan)
        .prefetch_related('cve_ids')
    )
    for v in vulns:
        key = (v.name or '', v.http_url or '')
        # keep the highest-priority representative if duplicates share a key
        if key in out:
            continue
        out[key] = {
            'name': v.name,
            'severity': v.severity,
            'http_url': v.http_url,
            'priority_tier': v.priority_tier,
            'is_kev': v.is_kev,
            'epss_score': v.epss_score,
            'cves': [c.name for c in v.cve_ids.all() if c.name],
        }
    return out


def build_diff(scan_history_id):
    """Build (or rebuild) the ScanDiff for a given scan.

    Returns the ScanDiff instance, or None if the scan does not exist.
    """
    from startScan.models import ScanHistory, ScanDiff
    from reNgine.definitions import SUCCESS_TASK

    current = ScanHistory.objects.filter(pk=scan_history_id).first()
    if not current:
        logger.error('ScanDiff: scan %s not found', scan_history_id)
        return None

    previous = (
        ScanHistory.objects
        .filter(domain=current.domain, scan_status=SUCCESS_TASK)
        # === ASM fork: compare only against the SAME engine, so a monitoring
        # scan is diffed against the previous monitoring scan (not a Full/Fast
        # one), avoiding noise from differing coverage. ===
        .filter(scan_type=current.scan_type)
        .filter(start_scan_date__lt=current.start_scan_date)
        .exclude(pk=current.pk)
        .order_by('-start_scan_date')
        .first()
    )

    # Avoid duplicate diffs if the report task runs more than once.
    ScanDiff.objects.filter(current_scan=current).delete()

    # --- First scan of this domain: baseline only, no false "added" flood ---
    if previous is None:
        diff = ScanDiff.objects.create(
            domain=current.domain,
            current_scan=current,
            previous_scan=None,
            created_at=timezone.now(),
        )
        logger.info('ScanDiff: baseline created for scan %s (no previous scan)', scan_history_id)
        return diff

    # --- Subdomains ---
    cur_subs = _subdomain_names(current)
    prev_subs = _subdomain_names(previous)
    subs_added = sorted(cur_subs - prev_subs)
    subs_removed = sorted(prev_subs - cur_subs)

    # --- Ports ---
    cur_ports = _ports_set(current)
    prev_ports = _ports_set(previous)
    ports_opened = sorted(cur_ports - prev_ports)
    ports_closed = sorted(prev_ports - cur_ports)

    # --- Vulnerabilities ---
    cur_vulns = _vuln_map(current)
    prev_vulns = _vuln_map(previous)
    cur_keys = set(cur_vulns)
    prev_keys = set(prev_vulns)
    added_keys = cur_keys - prev_keys
    removed_keys = prev_keys - cur_keys
    unchanged_keys = cur_keys & prev_keys
    if current.scan_status != SUCCESS_TASK:
        subs_removed, ports_closed, removed_keys = [], [], set()

    added_detail = [cur_vulns[k] for k in added_keys]
    removed_detail = [prev_vulns[k] for k in removed_keys]

    # Highest-priority (lowest tier number) among newly added vulns.
    new_tiers = [d['priority_tier'] for d in added_detail if d.get('priority_tier')]
    max_new_priority_tier = min(new_tiers) if new_tiers else None

    diff = ScanDiff.objects.create(
        domain=current.domain,
        current_scan=current,
        previous_scan=previous,
        created_at=timezone.now(),
        vulns_added=len(added_keys),
        vulns_removed=len(removed_keys),
        vulns_unchanged=len(unchanged_keys),
        max_new_priority_tier=max_new_priority_tier,
        ports_opened=len(ports_opened),
        ports_closed=len(ports_closed),
        subdomains_added=len(subs_added),
        subdomains_removed=len(subs_removed),
        vulns_added_detail=added_detail[:MAX_DETAIL_ITEMS],
        vulns_removed_detail=removed_detail[:MAX_DETAIL_ITEMS],
        ports_detail={
            'opened': [list(p) for p in ports_opened[:MAX_DETAIL_ITEMS]],
            'closed': [list(p) for p in ports_closed[:MAX_DETAIL_ITEMS]],
        },
        subdomains_detail={
            'added': subs_added[:MAX_DETAIL_ITEMS],
            'removed': subs_removed[:MAX_DETAIL_ITEMS],
        },
    )
    logger.info(
        'ScanDiff for scan %s vs %s: +%d/-%d vulns, +%d/-%d ports, +%d/-%d subdomains',
        current.pk, previous.pk,
        diff.vulns_added, diff.vulns_removed,
        diff.ports_opened, diff.ports_closed,
        diff.subdomains_added, diff.subdomains_removed,
    )
    return diff
