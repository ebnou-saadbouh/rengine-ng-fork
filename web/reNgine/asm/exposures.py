"""Register of the exposures: what is open to the Internet or about to expire.

They are not vulnerabilities and have no priority P1 to P4. Each one waits for a
decision of a person: close it, or say that it is intended.

sync() compares the register with what the scans stored, without sending anything:
  - service: a port made for the inside of a company, found open (AssetPort);
  - certificate: expired, about to expire, self-signed, or made for another name;
  - domain: registration over, or over soon (WHOIS);
  - email, abandoned: what the DNS says of our names (see names.py).
Since an end date gets closer without any scan, sync() also runs when a page opens.

Like the vulnerabilities, nothing is closed because it was not seen: a port must have
been looked at again, a certificate replaced, a domain renewed. An observation older
than the closing date is never used to open it again.

Examples of the same lists elsewhere: "expired SSL certificates" and "expiring domains"
in Microsoft Defender EASM (learn.microsoft.com, understanding-dashboards).
"""
import logging
import ssl
import socket
from collections import defaultdict
from datetime import timedelta

from django.utils import timezone

from reNgine.asm.names import EMAIL

logger = logging.getLogger(__name__)

DAY = timedelta(days=1)
CERTIFICATE_DAYS, DOMAIN_DAYS = 30, 60  # an end closer than this waits for an action
INTENDED_DAYS = 180  # « C'est voulu » is asked again after this, like an accepted risk

REMOTE, DATABASE, FILES, INSIDE = 'Administration à distance', 'Base de données', 'Partage de fichiers', 'Réseau interne'
# Services made for the inside of a company: rarely a good idea on the Internet.
SENSITIVE = {
    22: REMOTE, 23: REMOTE, 3389: REMOTE, 5900: REMOTE, 5985: REMOTE, 5986: REMOTE, 2375: REMOTE, 6443: REMOTE, 10250: REMOTE,
    1433: DATABASE, 1521: DATABASE, 3306: DATABASE, 5432: DATABASE, 5984: DATABASE, 6379: DATABASE, 9042: DATABASE,
    9200: DATABASE, 11211: DATABASE, 27017: DATABASE,
    21: FILES, 445: FILES, 873: FILES, 2049: FILES, 111: INSIDE, 135: INSIDE, 161: INSIDE, 389: INSIDE}


# ------------------------------------------------- what the scans say right now
# Each function gives [{'kind', 'key', 'host', 'port', 'problem', 'facts', 'end', 'since', 'seen'}]

def _is_ip(name):
    return ':' in name or name.replace('.', '').isdigit()


def _services(domain, rows):
    """One line per port and group of addresses that share a server."""
    from startScan.models import AssetPort, Subdomain
    alive = Subdomain.objects.filter(target_domain=domain).order_by().values('name')
    ports = list(AssetPort.objects.filter(asset__domain=domain, asset__name__in=alive, closed_at=None, number__in=SENSITIVE)
                 .select_related('asset').order_by('first_seen', 'asset__name'))
    groups = []  # [port number, {names}, [AssetPort]]
    for port in ports:
        same = [g for g in groups if g[0] == port.number and (port.asset.name in g[1] or port.ip in {p.ip for p in g[2]})]
        merged = [port.number, {port.asset.name}, [port]]
        for group in same:
            merged[1] |= group[1]
            merged[2] = group[2] + merged[2]
            groups.remove(group)
        groups.append(merged)
    known = defaultdict(list)
    for row in rows:
        if row.kind == 'service':
            known[row.port].append(row)
    out = []
    for number, names, found in groups:
        old = next((r for r in known[number] if r.host in names), None)
        host = old.host if old else min(names, key=lambda n: (_is_ip(n), len(n), n))
        out.append({'kind': 'service', 'key': f'service|{host}|{number}', 'host': host, 'port': number, 'problem': str(number), 'end': None,
                    'facts': {'hosts': sorted(names), 'ips': sorted({p.ip for p in found})},
                    'since': min(p.first_seen for p in found), 'seen': max(p.last_seen for p in found)})
    return out


def current_certificates(**where):
    """Certificates in use, one line each even on several addresses, soonest end first.

    A certificate not seen during the month before the last scan of its address is
    left out: the site no longer shows it."""
    from django.db.models import Max
    from startScan.models import Certificate, Subdomain
    rows = (Certificate.objects.filter(**{f'subdomain__{k}': v for k, v in where.items()}).select_related('subdomain')
            .order_by('subdomain__target_domain', 'subdomain__name', 'port', '-seen_at')
            .distinct('subdomain__target_domain', 'subdomain__name', 'port'))
    last = {(d, n): x for d, n, x in Subdomain.objects.filter(**where).order_by()
            .values('target_domain', 'name').annotate(x=Max('discovered_date')).values_list('target_domain', 'name', 'x')}
    out = {}
    for c in rows:
        seen_then = last.get((c.subdomain.target_domain_id, c.subdomain.name))
        if seen_then and seen_then - c.seen_at > 30 * DAY:
            continue
        line = out.setdefault(c.fingerprint or f'#{c.subdomain.name}:{c.port}', c)
        line.hosts = sorted({*getattr(line, 'hosts', ()), c.subdomain.name})
        line.doors = sorted({*getattr(line, 'doors', ()), (c.subdomain.name, c.port)})
        line.last_seen = max(getattr(line, 'last_seen', c.seen_at), c.seen_at)
        line.wrong = getattr(line, 'wrong', False) or c.mismatched
    return sorted(out.values(), key=lambda c: c.not_after)


def problem_of(certificate, now=None):
    """What is wrong with a certificate, the most urgent first. '' when it is fine."""
    left = certificate.not_after - (now or timezone.now())
    return ('expired' if left <= timedelta(0) else 'expiring' if left <= CERTIFICATE_DAYS * DAY
            else 'self_signed' if certificate.self_signed else 'mismatched' if certificate.wrong else '')


def _certificates(domain, now):
    out = []
    for c in current_certificates(target_domain=domain):
        problem = problem_of(c, now)
        if problem:
            name = c.fingerprint or f'{c.subdomain.name}:{c.port}'
            out.append({'kind': 'certificate', 'key': f'certificate|{name}', 'host': c.hosts[0], 'port': c.port, 'problem': problem,
                        'end': c.not_after, 'since': c.seen_at, 'seen': c.last_seen,
                        'facts': {'hosts': c.hosts, 'doors': [list(d) for d in c.doors], 'subject': c.subject, 'issuer': c.issuer,
                                  'fingerprint': c.fingerprint, 'self_signed': c.self_signed, 'mismatched': c.wrong}})
    return out


def _registration(domain, now):
    end = domain.domain_info.expires if domain.domain_info else None
    if not end or end - now > DOMAIN_DAYS * DAY:
        return []
    return [{'kind': 'domain', 'key': f'domain|{domain.name}', 'host': domain.name, 'port': None, 'facts': {}, 'end': end,
             'problem': 'expired' if end <= now else 'expiring', 'since': now, 'seen': now}]


def _names(domain):
    from startScan.models import DnsFact
    return [{'kind': f.kind, 'key': f'{f.kind}|{f.name}', 'host': f.name, 'port': None, 'problem': f.problem, 'facts': f.facts, 'end': None,
             'since': f.seen_at, 'seen': f.seen_at} for f in DnsFact.objects.filter(domain=domain).exclude(problem='')]


# -------------------------------------------------------------------- register

def write(row, kind, at=None, author=None, **details):
    from startScan.models import ExposureEvent
    return ExposureEvent.objects.create(exposure=row, kind=kind, at=at or timezone.now(), author=author,
                                        author_name=author.username if author else '', details=details)


def _due(row, now):
    """« C'est voulu » is asked again on its review date."""
    if row.disposition != 'remediate' and row.review_date and row.review_date <= timezone.localdate(now):
        row.disposition, row.accepted = 'remediate', ''
        write(row, 'due', now, date=str(row.review_date))
        return True
    return False


# What gets worse by itself: an accepted « expires soon » is not an accepted « expired »...
_WORSE = {('expiring', 'expired'), ('self_signed', 'expiring'), ('self_signed', 'expired'), ('mismatched', 'expiring'), ('mismatched', 'expired'),
          *((mild, serious) for n, serious in enumerate(EMAIL) for mild in EMAIL[n + 1:]), ('dead_end', 'claimable'), ('dead_end', 'unregistered')}


def sync_domain(domain, now=None):
    """Bring the register of one target up to date. Sends nothing outside."""
    from reNgine.asm.lifecycle import _one_writer
    from startScan.models import EXPOSURE_BACK, EXPOSURE_FIXED, EXPOSURE_GONE, Certificate, DnsFact, Exposure
    now = now or timezone.now()
    new = []
    with _one_writer(domain.id):
        rows = {r.key: r for r in Exposure.objects.filter(domain=domain)}
        facts = [*_services(domain, rows.values()), *_certificates(domain, now), *_registration(domain, now), *_names(domain)]
        present = set()
        for fact in facts:
            since, seen = fact.pop('since'), fact.pop('seen')
            row = rows.get(fact['key'])
            if row is None:
                row = Exposure.objects.create(domain=domain, first_seen=since, last_seen=seen, **fact)
                write(row, 'seen', since, problem=row.problem)
                new.append(row)
            elif not row.active and seen <= row.closed_at:
                continue  # older than the closing: says nothing new
            else:
                before = row.problem
                if not row.active:
                    row.status, row.closed_at = EXPOSURE_BACK, None
                    write(row, 'back', seen)
                    new.append(row)
                elif (before, fact['problem']) in _WORSE:
                    write(row, 'worse', now, before=before, problem=fact['problem'])
                    if row.disposition == 'intended':  # the decision was about something else
                        row.disposition, row.accepted = 'remediate', ''
                for name in ('port', 'problem', 'facts', 'end'):
                    setattr(row, name, fact[name])
                row.last_seen = max(row.last_seen, seen)
                _due(row, now)
                row.save()
            present.add(row.key)
        for row in rows.values():
            if row.key in present or not row.active:
                continue
            if row.kind in ('email', 'abandoned') and not DnsFact.objects.filter(domain=domain, kind=row.kind, name=row.host, problem='').exists():
                continue  # no new answer of the DNS: says nothing
            replaced = row.kind != 'certificate' or Certificate.objects.filter(
                subdomain__target_domain=domain, subdomain__name__in=row.facts.get('hosts') or [row.host], seen_at__gt=row.last_seen).exists()
            row.status, row.closed_at = EXPOSURE_FIXED if replaced else EXPOSURE_GONE, now
            row.save()
            write(row, 'closed', now, status=row.status)
    return new


def sync(project):
    from targetApp.models import Domain
    return [x for d in Domain.objects.filter(project=project).select_related('domain_info') for x in sync_domain(d)]


def after_scan(scan_id):
    from startScan.models import ScanHistory
    return sync_domain(ScanHistory.objects.select_related('domain__domain_info').get(pk=scan_id).domain)


# ------------------------------------------------------------------- decisions

def decide(row, disposition, author, reason='', review_date=None):
    """A person answers. They always can: the register only keeps the trace."""
    now = timezone.now()
    row.disposition, row.reason, row.review_date = disposition, reason.strip(), review_date
    row.accepted = '' if disposition == 'remediate' else row.problem
    row.decided_by, row.decided_by_name, row.decided_at = author, author.username, now
    row.save()
    write(row, 'decision', now, author, disposition=disposition, reason=row.reason, until=str(review_date or ''))


def confirm(row, author, reason=''):
    """A person says it is settled, when the tool could not tell."""
    from startScan.models import EXPOSURE_FIXED
    now = timezone.now()
    for port in _ports(row):
        port.closed_at = now
        port.save(update_fields=['closed_at'])
    row.status, row.closed_at = EXPOSURE_FIXED, now
    row.save(update_fields=['status', 'closed_at'])
    write(row, 'confirmed', now, author, reason=reason.strip())


# --------------------------------------------------------------------- recheck

def _ports(row):
    from startScan.models import AssetPort
    if row.kind != 'service':
        return []
    return list(AssetPort.objects.filter(asset__domain_id=row.domain_id, asset__name__in=row.facts.get('hosts') or [row.host],
                                         number=row.port, closed_at=None))


def read_certificate(host, port):
    """The certificate this address gives now, in the shape httpx gives it, or None.
    One normal TLS connection. The certificate is read, not trusted."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=8) as raw, context.wrap_socket(raw, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
    except (OSError, ValueError):
        return None

    def first(name, oid):
        found = name.get_attributes_for_oid(oid)
        return str(found[0].value) if found else ''
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    subject = first(cert.subject, NameOID.COMMON_NAME)
    wanted = {host.lower(), '*.' + host.lower().split('.', 1)[-1]}
    return {'host': host, 'port': port, 'subject_cn': subject, 'subject_an': names, 'issuer_cn': first(cert.issuer, NameOID.COMMON_NAME),
            'issuer_org': [first(cert.issuer, NameOID.ORGANIZATION_NAME)], 'fingerprint_hash': {'sha256': cert.fingerprint(hashes.SHA256()).hex()},
            'not_before': cert.not_valid_before.isoformat() + 'Z', 'not_after': cert.not_valid_after.isoformat() + 'Z',
            'self_signed': cert.issuer == cert.subject, 'mismatched': not wanted & {n.lower() for n in [*names, subject]}}


def _look_certificate(row):
    from reNgine.asm.certificates import save_certificate
    from startScan.models import Subdomain
    answers = []
    for host, port in [tuple(d) for d in row.facts.get('doors') or [(row.host, row.port or 443)]][:20]:
        tls = read_certificate(host, port)
        place = Subdomain.objects.filter(target_domain=row.domain, name=host).order_by('-id').first()
        if tls and place:
            save_certificate(place, tls)
        answers.append(None if tls is None else tls['fingerprint_hash']['sha256'] == row.facts.get('fingerprint'))
    return 'present' if True in answers else 'silent' if None in answers else 'absent'


def _look_domain(row):
    from reNgine.tasks.dns import query_whois
    before = row.end
    try:
        query_whois(row.domain.name, force_reload_whois=True)
    except Exception as e:
        logger.warning('WHOIS of an exposure failed: %s', e)
        return 'silent'
    row.domain.refresh_from_db()
    info = row.domain.domain_info
    end = info.expires if info else None
    return 'silent' if not end else 'present' if end <= before or end - timezone.now() <= DOMAIN_DAYS * DAY else 'absent'


def recheck(row, author=None):
    """Look again at one exposure (button). Returns 'present', 'absent', 'silent',
    'offline' (our own connection is down) or 'refused' (out of the scope)."""
    from reNgine.asm.inventory import look_again
    from reNgine.asm.scope import is_host_allowed
    if not is_host_allowed(row.domain.project, row.host)[0]:
        return 'refused'  # out of the allowed scope: nothing was sent
    if row.kind == 'service':
        answers = set(look_again(_ports(row)).values()) or {'absent'}
        result = next((x for x in ('present', 'offline', 'silent') if x in answers), 'absent')
    elif row.kind == 'certificate':
        result = _look_certificate(row)
    elif row.kind == 'domain':
        result = _look_domain(row)
    else:
        from reNgine.asm import names
        problem = names.look(row.domain, (row.kind,), row.host).get((row.kind, row.host))
        result = 'silent' if problem is None else 'present' if problem else 'absent'
    now = timezone.now()
    row.refresh_from_db()
    row.checked_at, row.check_result = now, result
    if result == 'present':
        row.last_seen = now
    row.save(update_fields=['checked_at', 'check_result', 'last_seen'])
    write(row, 'check', now, author, result=result)
    sync_domain(row.domain, now)
    return result
