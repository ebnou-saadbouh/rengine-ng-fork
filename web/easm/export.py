"""The register in a fixed format, for another tool of the company (patching, tickets).

Everything that was found is there with its state, not only what waits: the tool that
reads it can also close what is fixed here. « id » never changes, whatever the number of
scans. A new field may be added at any time; if the meaning of one changes, VERSION does."""
from django.urls import reverse
from django.utils import timezone

from easm import data, expositions

VERSION = 1


def _when(value):
    return value.isoformat(timespec='seconds') if value else None


def _finding(lc, base):
    v = lc.last_vuln
    return {
        'id': f'finding-{lc.id}', 'name': lc.name or lc.vuln_key, 'priority': f'P{lc.priority_tier or 3}',
        'severity': {4: 'critical', 3: 'high', 2: 'medium', 1: 'low', 0: 'info'}.get(lc.severity, 'unknown'),
        'host': lc.subdomain_name, 'port': lc.port, 'url': v.http_url if v else None, 'cve': sorted(c.name for c in v.cve_ids.all()) if v else [],
        'kev': bool(v and v.is_kev), 'epss': v.epss_score if v else None, 'cvss': v.cvss_score if v else None,
        'solution': (v.remediation or '').strip() if v else '', 'test': lc.template_id or '', 'state': lc.status,
        'to_handle': lc.status in ('new', 'open', 'reappeared') and lc.disposition == 'remediate',
        'decision': {'choice': lc.disposition, 'reason': lc.disposition_reason or '', 'until': lc.review_date.isoformat() if lc.review_date else None},
        'first_seen': _when(lc.first_seen_date), 'last_seen': _when(lc.last_seen_date), 'last_check': _when(lc.last_checked_at),
        'last_check_result': lc.last_check_result or None, 'fix_verified': bool(lc.fix_verified) if lc.status == 'fixed' else None,
        'link': base + reverse('easm_finding', args=[lc.domain.project.slug, lc.id])}


def _exposure(row, base):
    return {
        'id': f'exposure-{row.id}', 'name': expositions.name(row), 'kind': row.kind, 'problem': row.problem, 'host': row.host, 'port': row.port,
        'hosts': row.facts.get('hosts') or [row.host], 'end': _when(row.end), 'solution': expositions.fix(row), 'state': row.status,
        'to_handle': row.active and row.disposition == 'remediate',
        'decision': {'choice': row.disposition, 'reason': row.reason, 'until': row.review_date.isoformat() if row.review_date else None},
        'first_seen': _when(row.first_seen), 'last_seen': _when(row.last_seen), 'closed_at': _when(row.closed_at),
        'link': base + reverse('easm_exposition', args=[row.domain.project.slug, row.id])}


def build(project, base=''):
    """`base`: https://name-of-the-server, put before each link."""
    findings = (data.findings(project).exclude(data.INFO).select_related('last_vuln', 'domain__project').prefetch_related('last_vuln__cve_ids')
                .order_by('priority_tier', '-severity', 'id'))
    exposures = data.exposures(project).select_related('domain__project').order_by('kind', 'host', 'id')
    return {'format': 'easm-export', 'version': VERSION, 'generated_at': _when(timezone.now()), 'project': project.slug,
            'findings': [_finding(lc, base) for lc in findings], 'exposures': [_exposure(x, base) for x in exposures]}
