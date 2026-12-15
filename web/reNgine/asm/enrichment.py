"""Orchestrate EPSS/KEV enrichment and triage for a scan's vulnerabilities.

Called at the end of the vulnerability scan (and re-runnable on demand via the
Celery task in reNgine.tasks.asm_enrichment). All network access is batched and
fails soft: if EPSS/KEV are unreachable, vulnerabilities are still triaged on the
data available (severity + exposure), just without EPSS/KEV signals.
"""

import logging

from django.utils import timezone

from reNgine.asm.epss import fetch_epss_scores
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

    # Collect every CVE across the scan for a single batched EPSS lookup.
    all_cves = set()
    vuln_cves = {}
    for v in vulns:
        cves = [c.name for c in v.cve_ids.all() if c.name]
        vuln_cves[v.id] = cves
        all_cves.update(cves)

    epss_map = fetch_epss_scores(list(all_cves)) if all_cves else {}
    kev_map = kev_lookup(list(all_cves)) if all_cves else {}

    now = timezone.now()
    updated = 0
    for v in vulns:
        cves = [c.upper() for c in vuln_cves.get(v.id, [])]

        # Best EPSS across the finding's CVEs (highest probability wins).
        best_epss = None
        best_pct = None
        for cve in cves:
            data = epss_map.get(cve)
            if data and data.get('epss') is not None:
                if best_epss is None or data['epss'] > best_epss:
                    best_epss = data['epss']
                    best_pct = data.get('percentile')

        # KEV membership (any CVE in KEV marks the finding).
        kev_hit = next((kev_map[c] for c in cves if c in kev_map), None)

        exposure = get_exposure(v)
        tier, reason = compute_priority(
            is_kev=bool(kev_hit),
            epss_score=best_epss,
            severity=v.severity,
            exposure=exposure,
        )

        v.epss_score = best_epss
        v.epss_percentile = best_pct
        v.is_kev = bool(kev_hit)
        v.kev_date_added = kev_hit['date_added'] if kev_hit else None
        v.exposure = exposure
        v.priority_tier = tier
        v.priority_reason = reason
        v.enrichment_date = now
        v.save(update_fields=[
            'epss_score', 'epss_percentile', 'is_kev', 'kev_date_added',
            'exposure', 'priority_tier', 'priority_reason', 'enrichment_date',
        ])
        updated += 1

    logger.info('ASM enrichment: updated %d vulnerabilities for scan %s', updated, scan_history_id)
    return updated
