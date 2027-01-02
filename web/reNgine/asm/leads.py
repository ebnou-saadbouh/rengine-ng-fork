"""« À examiner »: domains, IPs and ranges of IPs that look linked to the project.

Discovery starts from what is known and looks around it, like the other EASM tools
(learn.microsoft.com/azure/external-attack-surface-management/what-is-discovery: WHOIS,
DNS and certificates). What it finds here is a question, not an asset: nothing is sent
to a name of this list before a person answers « À nous ».

Everything is deduced from what the scans and the WHOIS lookups already stored:
  - a certificate of ours that also names another domain             strong, or weak when shared
  - our name under another extension, in the same certificate         strong
  - a domain that reverse WHOIS gives for our name                   medium
  - an IP that answers for one of our names                          strong
  - a range that the registries give to a name like ours             see networks.py

An address under a domain that a person added needs no answer: the domain was one.
"""
import logging
from collections import defaultdict
from datetime import timedelta
from functools import lru_cache
from ipaddress import ip_address

from django.utils import timezone

logger = logging.getLogger(__name__)

STRONG, MEDIUM, WEAK = 3, 2, 1
# A certificate that names more domains than this is shared between customers of a host.
SHARED_CERTIFICATE = 8


def is_ip(name):
    try:
        return bool(ip_address(name))
    except ValueError:
        return False


@lru_cache(maxsize=1)
def _suffixes():
    import tldextract
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # the list shipped with it: no download


def registered(name):
    """The domain someone registered: www.a.example.co.uk -> example.co.uk"""
    name = (name or '').lower().strip().strip('.').removeprefix('*.')
    if not name or '.' not in name or is_ip(name):
        return ''
    parts = _suffixes()(name)
    if parts.domain and parts.suffix:
        return f'{parts.domain}.{parts.suffix}'
    return '.'.join(name.split('.')[-2:])


def search(project):
    """{name: {'kind', 'reasons': [{'why', 'via', 'strength'}]}}, read from the database."""
    from reNgine.asm import networks
    from reNgine.asm.exposures import current_certificates
    from startScan.models import Subdomain
    from targetApp.models import Domain
    domains = list(Domain.objects.filter(project=project).select_related('domain_info'))
    ours = {d.name.lower() for d in domains}
    roots = {registered(n) for n in ours} - {''}
    out = defaultdict(lambda: {'kind': 'domain', 'reasons': []})

    def add(name, why, via, strength, kind='domain'):
        line = out[name]
        line['kind'] = kind
        if not any(r['why'] == why for r in line['reasons']):
            line['reasons'].append({'why': why, 'via': via, 'strength': strength})

    def foreign(name):
        return bool(name) and name not in roots and name not in ours

    for c in current_certificates(target_domain__project=project):
        names = {registered(n) for n in [*c.names, c.subject]} - {''}
        for name in filter(foreign, names):
            shared = len(names) > SHARED_CERTIFICATE
            add(name, 'shared_certificate' if shared else 'certificate', c.hosts[0], WEAK if shared else STRONG)
    for d in domains:
        info = d.domain_info
        for name in (info.related_tlds.values_list('name', flat=True) if info else ()):
            if foreign(registered(name)):
                add(registered(name), 'extension', d.name, STRONG)
        for name in (info.related_domains.values_list('name', flat=True) if info else ()):
            if foreign(registered(name)):
                add(registered(name), 'whois', d.name, MEDIUM)
    # IPs found behind our names, kept as addresses of their own by the port scan.
    rows = Subdomain.objects.filter(target_domain__project=project).exclude(target_domain__name__in=[n for n in ours if is_ip(n)])
    answered = networks.answered(project.pk)
    for name in rows.filter(name__regex=r'^[0-9.]+$|:').order_by().values_list('name', flat=True).distinct():
        if is_ip(name) and name not in ours and not networks.answer_for(name, answered):  # its range was answered
            owner = (Subdomain.objects.filter(target_domain__project=project, ip_addresses__address=name)
                     .exclude(name=name).order_by('name').values_list('name', flat=True).first())
            add(name, 'address', owner or '', STRONG if owner else MEDIUM, kind='ip')
    for name, reasons in networks.suggest(project).items():
        out[name] = {'kind': 'range', 'reasons': reasons}
    return dict(out)


def sync(project):
    """Bring the list up to date. Returns the new names. An answer is never changed."""
    from startScan.models import LEAD_OURS, LEAD_WAITING, Lead
    from targetApp.models import Domain
    now, new = timezone.now(), []
    found = search(project)
    rows = {r.name: r for r in Lead.objects.filter(project=project)}
    for name, line in found.items():
        strength = max(r['strength'] for r in line['reasons'])
        row = rows.pop(name, None)
        if row is None:
            _row, created = Lead.objects.get_or_create(project=project, name=name, defaults={
                'kind': line['kind'], 'reasons': line['reasons'], 'strength': strength, 'first_seen': now, 'last_seen': now})
            new += [name] if created else []
        elif row.reasons != line['reasons'] or now - row.last_seen > timedelta(hours=1):
            row.reasons, row.strength, row.last_seen = line['reasons'], strength, now
            row.save(update_fields=['reasons', 'strength', 'last_seen'])
    # No longer suggested by anything, and nobody answered: nothing to ask.
    added = set(Domain.objects.filter(project=project).values_list('name', flat=True))
    for row in rows.values():
        if row.answer == LEAD_WAITING and row.name in added:
            row.answer, row.answered_at = LEAD_OURS, now
            row.save(update_fields=['answer', 'answered_at'])
        elif row.answer == LEAD_WAITING:
            row.delete()
    return new


def reply(row, answer, author, note=''):
    """What a person answered. Adding the domain to the inventory is up to the caller."""
    row.answer, row.note = answer, note.strip()
    row.answered_by, row.answered_by_name, row.answered_at = author, author.username, timezone.now()
    row.save()


def refused_names(project_id):
    """Names a person answered « Pas à nous » to: the scans leave them alone. The
    addresses of a range are kept aside by `unanswered_ip`."""
    from startScan.models import LEAD_FOREIGN, Lead
    return list(Lead.objects.filter(project_id=project_id, answer=LEAD_FOREIGN).exclude(kind='range').values_list('name', flat=True))


def unanswered_ip(host, domain_id, chosen=None):
    """True for an IP that the scan found by itself and that nobody said is ours: the
    server is tested by its name only, never by its bare address, which may belong to a
    provider and serve other companies.

    `chosen`: id of the address a person asked to test, which is an answer in itself."""
    host = (host or '').strip('[]').lower()
    if not is_ip(host):
        return False
    from easm.models import APPROVED, AssetNote
    from reNgine.asm.networks import answer_for, answered
    from startScan.models import LEAD_OURS, LEAD_WAITING, Lead, Subdomain
    from targetApp.models import Domain
    project = Domain.objects.filter(pk=domain_id).values_list('project_id', flat=True).first()
    # What was said of this address counts more than what was said of its range.
    said = Lead.objects.filter(project_id=project, name=host).exclude(answer=LEAD_WAITING).first() or answer_for(host, answered(project))
    return not (
        Domain.objects.filter(project_id=project, name=host).exists()
        or (said and said.answer == LEAD_OURS)
        or AssetNote.objects.filter(project_id=project, name=host, state=APPROVED).exists()
        or (chosen and Subdomain.objects.filter(pk=chosen, name=host).exists()))
