"""Extract CVE/CWE identifiers from a vulnerability's free text and link them
as structured CveId/CweId rows.

Some nuclei templates put the CVE only in the references/description text and
NOT in the structured classification, so reNgine never creates the CveId rows
that EPSS/KEV enrichment, the CVE/CWE charts and ASM triage all rely on. This
module scans the free-text fields and backfills the missing links.

Defensive and idempotent: it only normalizes identifiers that are already
present in the data. It never invents a CVE and never performs any network or
offensive action.
"""

import logging
import re

logger = logging.getLogger(__name__)

# CVE-YYYY-NNNN (4 to 7 digits in the sequence part). Case-insensitive.
CVE_RE = re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE)
# CWE-NNN.
CWE_RE = re.compile(r'CWE-\d{1,7}', re.IGNORECASE)


def _text_blob(vuln):
    """Join every free-text field where a CVE/CWE may appear."""
    parts = [
        vuln.name or '',
        vuln.description or '',
        vuln.references or '',
        vuln.template_url or '',
        vuln.matcher_name or '',
    ]
    return '\n'.join(parts)


def extract_ids(text):
    """Return (set of CVE names, set of CWE names) found in text, upper-cased."""
    cves = {m.upper() for m in CVE_RE.findall(text or '')}
    cwes = {m.upper() for m in CWE_RE.findall(text or '')}
    return cves, cwes


def extract_and_link(vuln):
    """Find CVE/CWE ids in a vulnerability's text and link them (idempotent).

    Returns (n_cve_added, n_cwe_added): how many NEW links were created.
    Fail-soft: never raises.
    """
    from startScan.models import CveId, CweId
    try:
        cves, cwes = extract_ids(_text_blob(vuln))
        n_cve = n_cwe = 0

        if cves:
            existing = {(c.name or '').upper() for c in vuln.cve_ids.all()}
            for name in cves - existing:
                obj, _ = CveId.objects.get_or_create(name=name)
                vuln.cve_ids.add(obj)
                n_cve += 1

        if cwes:
            existing = {(c.name or '').upper() for c in vuln.cwe_ids.all()}
            for name in cwes - existing:
                obj, _ = CweId.objects.get_or_create(name=name)
                vuln.cwe_ids.add(obj)
                n_cwe += 1

        return n_cve, n_cwe
    except Exception as e:
        logger.warning('CVE extract failed for vuln %s: %s', getattr(vuln, 'id', '?'), e)
        return 0, 0


def backfill(scan_history_id=None):
    """Extract + link CVE/CWE for every vulnerability (optionally of one scan).

    Run once to retrofit existing data. Returns a summary dict. Fail-soft.
    """
    from startScan.models import Vulnerability
    qs = Vulnerability.objects.all()
    if scan_history_id is not None:
        qs = qs.filter(scan_history_id=scan_history_id)
    qs = qs.prefetch_related('cve_ids', 'cwe_ids')

    vulns_touched = cve_links = cwe_links = 0
    for v in qs:
        nc, nw = extract_and_link(v)
        if nc or nw:
            vulns_touched += 1
            cve_links += nc
            cwe_links += nw
    logger.info(
        'CVE backfill: %d vulns touched, +%d CVE links, +%d CWE links (scan=%s)',
        vulns_touched, cve_links, cwe_links, scan_history_id)
    return {
        'vulns_touched': vulns_touched,
        'cve_links': cve_links,
        'cwe_links': cwe_links,
        'scan_history_id': scan_history_id,
    }
