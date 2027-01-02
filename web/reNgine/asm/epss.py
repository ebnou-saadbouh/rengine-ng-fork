"""EPSS (Exploit Prediction Scoring System): last known score of every CVE.

Source: FIRST EPSS public API (https://www.first.org/epss/api), which takes several
CVEs at once and gives for each one a probability (0..1) and a percentile (0..1).

Every answer is kept in EpssScore. When the API does not answer, the last known score
stays in use: without it, an outage during a scan lowered the priority of findings.
"""
import logging

import requests
from django.utils import timezone
from django.utils.dateparse import parse_date

from reNgine.definitions import ASM_HTTP_TIMEOUT, EPSS_API_URL, EPSS_BATCH_SIZE

logger = logging.getLogger(__name__)


def _clean(cve_ids):
    return sorted({c.strip().upper() for c in cve_ids if c and c.strip().upper().startswith('CVE-')})


def _ask(chunk, tries):
    """{cve: row of the API}, or None if it did not answer."""
    for _try in range(tries):
        try:
            answer = requests.get(EPSS_API_URL, params={'cve': ','.join(chunk)}, timeout=ASM_HTTP_TIMEOUT)
            answer.raise_for_status()
            return {row['cve'].upper(): row for row in answer.json()['data']}
        except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as e:
            logger.warning('EPSS did not answer for %d CVEs: %s', len(chunk), e)
    return None


def _number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def update_scores(cve_ids, tries=2):
    """Ask the current score of these CVEs and keep it. Returns (asked, answered)."""
    from startScan.models import EpssScore
    wanted = _clean(cve_ids)
    answered = 0
    for i in range(0, len(wanted), EPSS_BATCH_SIZE):
        chunk = wanted[i:i + EPSS_BATCH_SIZE]
        rows = _ask(chunk, tries)
        if rows is None:
            break  # closed or down: do not wait again for each of the next ones
        now = timezone.now()
        for cve in chunk:
            row, known = rows.get(cve) or {}, {'fetched_at': now}
            if (score := _number(row.get('epss'))) is not None:
                known.update(epss=score, percentile=_number(row.get('percentile')),
                             score_date=parse_date(str(row.get('date') or '')) or now.date())
            # No score in the answer: this CVE has none yet, or keeps its last one.
            EpssScore.objects.update_or_create(cve_id=cve, defaults=known)
        answered += len(chunk)
    logger.info('EPSS: %d of %d CVEs answered', answered, len(wanted))
    return len(wanted), answered


def last_answers(cve_ids):
    """{cve: EpssScore}, however old, for the CVEs about which the site answered once."""
    from startScan.models import EpssScore
    return {s.cve_id: s for s in EpssScore.objects.filter(cve_id__in=_clean(cve_ids))}
