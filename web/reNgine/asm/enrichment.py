"""Orchestrate EPSS/KEV enrichment and triage for a scan's vulnerabilities.

Called at the end of the vulnerability scan (and re-runnable on demand via the
Celery task in reNgine.tasks.asm_enrichment). All network access is batched and
fails soft: if EPSS is unreachable, the last known scores stay in use. The KEV list is
a local copy (see threats.py for the update of both).
"""

import logging

from django.db import transaction
from django.utils import timezone

from reNgine.asm.epss import last_answers, update_scores
from reNgine.asm.kev import kev_lookup
from reNgine.asm.exposure import get_exposure
from reNgine.asm.triage import compute_priority

logger = logging.getLogger(__name__)


def enrich_scan(scan_history_id):
    """Enrich and triage every vulnerability of a given scan.

    Args:
        scan_history_id (int).

    Returns:
        int: number of vulnerabilities updated.
    """
    from startScan.models import Vulnerability

    vulns = list(
        Vulnerability.objects
        .filter(scan_history_id=scan_history_id)
        .prefetch_related('cve_ids')
    )
    if not vulns:
        logger.info('ASM enrichment: no vulnerabilities for scan %s', scan_history_id)
        return 0

    # === ASM fork: backfill structured CVE/CWE ids from the free-text fields
    # (name/description/references) BEFORE enrichment, so EPSS/KEV and triage
    # have identifiers even when the nuclei template stored the CVE only in the
    # references. Re-read afterwards so the prefetch cache sees the new links. ===
    try:
        from reNgine.asm.cve_extract import extract_and_link
        linked = sum(extract_and_link(v)[0] for v in vulns)
        if linked:
            logger.info('ASM enrichment: linked %d CVE(s) from text for scan %s',
                        linked, scan_history_id)
            vulns = list(
                Vulnerability.objects
                .filter(scan_history_id=scan_history_id)
                .prefetch_related('cve_ids')
            )
    except Exception as e:
        logger.warning('ASM CVE extraction step failed for scan %s: %s', scan_history_id, e)
    # === end ASM fork ===

    update_scores([c.name for v in vulns for c in v.cve_ids.all()])
    _apply(vulns)
    logger.info('ASM enrichment: updated %d vulnerabilities for scan %s', len(vulns), scan_history_id)
    return len(vulns)


def _apply(vulns):
    """Write EPSS, KEV and priority on these findings, from what we have at hand."""
    cves = {v.id: [c.name.upper() for c in v.cve_ids.all() if c.name] for v in vulns}
    everything = {c for some in cves.values() for c in some}
    answers, exploited, now = last_answers(everything), kev_lookup(everything), timezone.now()
    for v in vulns:
        # The highest probability among its CVEs; one of them in KEV is enough.
        known = [answers[c] for c in cves[v.id] if c in answers]
        best = max((a for a in known if a.epss is not None), key=lambda a: a.epss, default=None)
        kev = next((exploited[c] for c in cves[v.id] if c in exploited), None)
        # About one of them the site never answered: the score read earlier still counts.
        if len(known) == len(cves[v.id]) or v.epss_score is None or (best and best.epss > v.epss_score):
            v.epss_score, v.epss_percentile = (best.epss, best.percentile) if best else (None, None)
        v.is_kev, v.kev_date_added = bool(kev), kev['date_added'] if kev else None
        v.exposure = v.exposure or get_exposure(v)
        v.priority_tier, v.priority_reason = compute_priority(
            is_kev=v.is_kev, epss_score=v.epss_score, severity=v.severity, exposure=v.exposure)
        v.enrichment_date = now
        v.save(update_fields=['epss_score', 'epss_percentile', 'is_kev', 'kev_date_added', 'exposure',
                              'priority_tier', 'priority_reason', 'enrichment_date'])


def refresh_register():
    """Priority of every finding of the register, after an update of KEV or EPSS.

    The change is written in its journal. Returns [(row, priority before)] for the
    active findings that changed, most urgent first."""
    from startScan.models import EVENT_PRIORITY, VULN_STATUS_ACTIVE, Vulnerability, VulnerabilityEvent, VulnerabilityLifecycle
    rows = list(VulnerabilityLifecycle.objects.filter(last_vuln__isnull=False).select_related('domain'))
    vulns = {v.id: v for v in Vulnerability.objects.filter(pk__in=Vulnerability.objects.filter(
        pk__in=[lc.last_vuln_id for lc in rows], cve_ids__isnull=False).values('pk')).prefetch_related('cve_ids')}
    was_kev = {pk: v.is_kev for pk, v in vulns.items()}
    _apply(vulns.values())
    changed, now = [], timezone.now()
    for lc in rows:
        v = vulns.get(lc.last_vuln_id)
        if v is None or v.priority_tier == lc.priority_tier:
            continue
        before, lc.priority_tier = lc.priority_tier, v.priority_tier
        with transaction.atomic():
            # Only if a scan has not just described this row again.
            if not VulnerabilityLifecycle.objects.filter(pk=lc.pk, last_vuln=v).update(priority_tier=v.priority_tier):
                continue
            if before is None:  # never had one
                continue
            VulnerabilityEvent.objects.create(lifecycle=lc, kind=EVENT_PRIORITY, occurred_at=now, details={
                'from': before, 'to': v.priority_tier, 'why': 'kev' if v.is_kev != was_kev[v.id] else 'epss'})
        if lc.status in VULN_STATUS_ACTIVE:
            changed.append((lc, before))
    return sorted(changed, key=lambda x: x[0].priority_tier)
