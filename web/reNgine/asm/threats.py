"""KEV list and EPSS scores: how old they are, and their update on demand.

A person starts the update with a button. Nothing is downloaded on its own, so the
interface warns when what we have is too old. After an update the findings already in
the register get their new priority at once, without a new scan: a flaw added to the
KEV list yesterday is urgent today.
"""
from datetime import timedelta

from django.db.models import Max
from django.utils import timezone

from reNgine.asm.enrichment import refresh_register
from reNgine.asm.epss import _clean, update_scores
from reNgine.asm.kev import refresh_catalog

# The CISA sometimes gives three days to fix a flaw it adds (see "dueDate" in its list).
MAX_AGE_DAYS = 3


def cves_of_register(project=None):
    from startScan.models import VULN_STATUS_ACTIVE, Vulnerability, VulnerabilityLifecycle
    rows = VulnerabilityLifecycle.objects.filter(status__in=VULN_STATUS_ACTIVE, last_vuln__isnull=False)
    if project is not None:
        rows = rows.filter(domain__project=project)
    return set(_clean(Vulnerability.objects.filter(pk__in=rows.values('last_vuln')).values_list('cve_ids__name', flat=True)))


def state(project):
    """What the screens say about both sources, for the findings of this project."""
    from startScan.models import EpssScore, KevCatalog
    limit = timezone.now() - timedelta(days=MAX_AGE_DAYS)
    kev_date = KevCatalog.objects.aggregate(x=Max('fetched_at'))['x']
    cves = cves_of_register(project)
    asked = dict(EpssScore.objects.filter(cve_id__in=cves).values_list('cve_id', 'fetched_at'))
    missing, epss_date = len(cves) - len(asked), min(asked.values(), default=None)
    kev_old, epss_old = kev_date is None or kev_date < limit, bool(missing or (epss_date and epss_date < limit))
    return {'kev_count': KevCatalog.objects.count(), 'kev_date': kev_date, 'kev_old': kev_old,
            'epss_date': epss_date, 'epss_old': epss_old, 'missing': missing, 'cves': len(cves),
            'old': kev_old or epss_old}


def update_now():
    """{'kev': {'total', 'added'} or None, 'epss': (asked, answered), 'changed': [(row, before)]}"""
    kev = refresh_catalog()
    epss = update_scores(cves_of_register(), tries=1)
    return {'kev': kev, 'epss': epss, 'changed': refresh_register()}
