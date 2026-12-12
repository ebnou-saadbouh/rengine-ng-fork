"""CISA KEV (Known Exploited Vulnerabilities) catalog cache.

Source: CISA KEV catalog (official JSON feed).
Docs: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
Feed:  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

We mirror the catalog into the local KevCatalog table so enrichment can test
KEV membership with one indexed DB lookup instead of calling CISA per CVE.
refresh_catalog() is meant to be run periodically (Celery beat).

NOTE: www.cisa.gov must be reachable from the environment running reNgine.
In this build session that host is not in the network allowlist, so a live
refresh cannot be tested here; the logic runs in your own deployment.
"""

import logging
from datetime import datetime

import requests
from django.utils import timezone
from reNgine.definitions import CISA_KEV_URL, ASM_HTTP_TIMEOUT

logger = logging.getLogger(__name__)


def _parse_date(value):
    if not value:
        return None
    try:
        return datetime.strptime(value, '%Y-%m-%d').date()
    except (ValueError, TypeError):
        return None


def refresh_catalog():
    """Download the CISA KEV catalog and upsert it into KevCatalog.

    Returns:
        int: number of KEV entries stored, or -1 on failure (logged).
    """
    from startScan.models import KevCatalog  # local import to avoid app-loading issues

    try:
        resp = requests.get(CISA_KEV_URL, timeout=ASM_HTTP_TIMEOUT)
        resp.raise_for_status()
        payload = resp.json()
    except (requests.RequestException, ValueError) as exc:
        logger.error('KEV catalog refresh failed: %s', exc)
        return -1

    vulns = payload.get('vulnerabilities', [])
    count = 0
    for item in vulns:
        cve = (item.get('cveID') or '').upper()
        if not cve:
            continue
        KevCatalog.objects.update_or_create(
            cve_id=cve,
            defaults={
                'vulnerability_name': item.get('vulnerabilityName') or '',
                'vendor_project': item.get('vendorProject') or '',
                'product': item.get('product') or '',
                'date_added': _parse_date(item.get('dateAdded')),
                'due_date': _parse_date(item.get('dueDate')),
                'known_ransomware_use': item.get('knownRansomwareCampaignUse') or '',
                'notes': item.get('notes') or '',
                'fetched_at': timezone.now(),
            },
        )
        count += 1

    logger.info('KEV catalog refreshed: %d entries', count)
    return count


def kev_lookup(cve_ids):
    """Return KEV data for the CVE ids that are in the catalog.

    Args:
        cve_ids (list[str]).

    Returns:
        dict[str, dict]: {cve_id: {'date_added': date|None,
                                   'known_ransomware_use': str}}.
    """
    from startScan.models import KevCatalog

    unique = {c.strip().upper() for c in cve_ids if c and c.strip()}
    if not unique:
        return {}
    rows = KevCatalog.objects.filter(cve_id__in=unique).values(
        'cve_id', 'date_added', 'known_ransomware_use'
    )
    return {
        r['cve_id']: {
            'date_added': r['date_added'],
            'known_ransomware_use': r['known_ransomware_use'],
        }
        for r in rows
    }
