"""CISA KEV (Known Exploited Vulnerabilities): local copy of the official list.

Page: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
Feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

The copy lets a scan look up its CVEs in one query. It is updated by a person, from the
interface (see threats.py), which warns when it gets old.
"""
import logging

import requests
from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_date

from reNgine.definitions import ASM_HTTP_TIMEOUT, CISA_KEV_URL

logger = logging.getLogger(__name__)

FIELDS = {'vulnerability_name': ('vulnerabilityName', 1000), 'vendor_project': ('vendorProject', 500),
          'product': ('product', 500), 'known_ransomware_use': ('knownRansomwareCampaignUse', 50), 'notes': ('notes', None)}


def _date(value):
    try:
        return parse_date(value or '')
    except (TypeError, ValueError):
        return None


def _download():
    """{cve: fields} of the official list, or None if it cannot be trusted."""
    try:
        answer = requests.get(CISA_KEV_URL, timeout=ASM_HTTP_TIMEOUT)
        answer.raise_for_status()
        content = answer.json()
        items = content['vulnerabilities']
        if not items or len(items) != content.get('count', len(items)):
            raise ValueError(f"incomplete list: {len(items)} entries, {content.get('count')} announced")
        return {item['cveID'].upper(): {
            'date_added': _date(item.get('dateAdded')), 'due_date': _date(item.get('dueDate')),
            **{name: (item.get(key) or '')[:size] for name, (key, size) in FIELDS.items()}} for item in items}
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as e:
        logger.error('KEV list not updated: %s', e)
        return None


def refresh_catalog():
    """Make the local copy identical to the official list.

    Returns {'total', 'added'}, or None if the list could not be downloaded: the copy
    we have is then left as it is."""
    from startScan.models import KevCatalog
    official = _download()
    if official is None:
        return None
    now = timezone.now()
    with transaction.atomic():
        ours = {row.cve_id: row for row in KevCatalog.objects.select_for_update()}
        added = [KevCatalog(cve_id=cve, fetched_at=now, **fields) for cve, fields in official.items() if cve not in ours]
        changed = []
        for cve, fields in official.items():
            row = ours.get(cve)
            if row and any(getattr(row, name) != value for name, value in fields.items()):
                for name, value in fields.items():
                    setattr(row, name, value)
                changed.append(row)
        KevCatalog.objects.exclude(cve_id__in=official).delete()  # withdrawn by the CISA
        KevCatalog.objects.bulk_update(changed, ['date_added', 'due_date', *FIELDS], batch_size=500)
        KevCatalog.objects.bulk_create(added, batch_size=500)
        KevCatalog.objects.update(fetched_at=now)
    logger.info('KEV list updated: %d entries, %d new', len(official), len(added))
    return {'total': len(official), 'added': len(added)}


def kev_lookup(cve_ids):
    """{cve: {'date_added', 'known_ransomware_use'}} for the CVEs that are in the list."""
    from startScan.models import KevCatalog
    wanted = {c.strip().upper() for c in cve_ids if c and c.strip()}
    return {row['cve_id']: {'date_added': row['date_added'], 'known_ransomware_use': row['known_ransomware_use']}
            for row in KevCatalog.objects.filter(cve_id__in=wanted).values('cve_id', 'date_added', 'known_ransomware_use')}
