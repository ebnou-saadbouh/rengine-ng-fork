"""EPSS (Exploit Prediction Scoring System) lookup.

Source: FIRST EPSS public API.
Docs: https://www.first.org/epss/api
Endpoint: https://api.first.org/data/v1/epss?cve=CVE-2021-44228,CVE-...

The API accepts a comma-separated list of CVE ids and returns, per CVE,
an `epss` probability (0..1) and a `percentile` (0..1). We batch requests
to stay well within URL-length limits and fail gracefully (returning an
empty mapping) so that a FIRST outage never breaks a scan.

NOTE: api.first.org must be reachable from the environment running reNgine.
In this build session that host is not in the network allowlist, so live
calls cannot be tested here; the logic runs in your own deployment.
"""

import logging

import requests
from reNgine.definitions import EPSS_API_URL, EPSS_BATCH_SIZE, ASM_HTTP_TIMEOUT

logger = logging.getLogger(__name__)


def _chunks(items, size):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def fetch_epss_scores(cve_ids):
    """Fetch EPSS scores for a list of CVE ids.

    Args:
        cve_ids (list[str]): e.g. ['CVE-2021-44228', 'CVE-2023-1234'].

    Returns:
        dict[str, dict]: {cve_id: {'epss': float, 'percentile': float}}.
        CVEs the API does not know are simply absent from the mapping.
        Returns {} on any network/parse error (logged, non-fatal).
    """
    results = {}
    # De-duplicate and keep only well-formed CVE ids.
    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip().upper().startswith('CVE-')})
    if not unique:
        return results

    for chunk in _chunks(unique, EPSS_BATCH_SIZE):
        try:
            resp = requests.get(
                EPSS_API_URL,
                params={'cve': ','.join(chunk)},
                timeout=ASM_HTTP_TIMEOUT,
            )
            resp.raise_for_status()
            payload = resp.json()
        except (requests.RequestException, ValueError) as exc:
            logger.warning('EPSS lookup failed for a batch of %d CVEs: %s', len(chunk), exc)
            continue

        for row in payload.get('data', []):
            cve = (row.get('cve') or '').upper()
            if not cve:
                continue
            try:
                results[cve] = {
                    'epss': float(row['epss']) if row.get('epss') is not None else None,
                    'percentile': float(row['percentile']) if row.get('percentile') is not None else None,
                }
            except (TypeError, ValueError):
                logger.debug('Unparseable EPSS row for %s: %r', cve, row)

    logger.info('EPSS: resolved %d/%d CVEs', len(results), len(unique))
    return results
