"""Numbers behind the three pages of charts: fixing, exposure, watching.

Same rule as data.py: it only reads, and an address is counted once.
"""
from collections import OrderedDict, defaultdict
from datetime import timedelta

from django.db.models import Exists, Max, OuterRef, Q
from django.utils import timezone

from easm import data
from reNgine.definitions import ABORTED_TASK, FAILED_TASK, SUCCESS_TASK

DAY = timedelta(days=1)

# ------------------------------------------------------------------------ fixing

# Days since the first sighting: {key of the filter: (from, to)}
AGES = OrderedDict([('7', (0, 7)), ('30', (7, 30)), ('90', (30, 90)), ('old', (90, None))])


def age_filter(key):
    start, end = AGES[key]
    now = timezone.now()
    query = Q(first_seen_date__lte=now - start * DAY) if start else Q()
    return query & Q(first_seen_date__gt=now - end * DAY) if end else query


def ages(project):
    """How long the findings to fix have been there: [{'key', 'urgent', 'other'}]"""
    rows = list(data.todo(project).values_list('first_seen_date', 'priority_tier'))
    now, out = timezone.now(), []
    for key, (start, end) in AGES.items():
        tiers = [tier or 9 for first, tier in rows
                 if first and start <= (now - first) / DAY and (end is None or (now - first) / DAY < end)]
        out.append({'key': key, 'urgent': sum(t <= 2 for t in tiers), 'other': sum(t > 2 for t in tiers)})
    return out


def exploited(project):
    """Findings to fix that the CISA lists as exploited: [{'name', 'cve', 'hosts', 'added', 'ransomware', 'id'}]"""
    from startScan.models import KevCatalog
    rows = (data.todo(project).filter(last_vuln__is_kev=True).select_related('last_vuln')
            .prefetch_related('last_vuln__cve_ids').order_by('first_seen_date'))
    out = OrderedDict()
    for lc in rows:
        line = out.setdefault(lc.name, {'name': lc.name, 'cves': set(), 'hosts': set(), 'id': lc.id})
        line['hosts'].add(lc.subdomain_name)
        line['cves'] |= {c.name.upper() for c in lc.last_vuln.cve_ids.all() if c.name}
    known = {k.cve_id: k for k in KevCatalog.objects.filter(cve_id__in={c for line in out.values() for c in line['cves']})}
    for line in out.values():
        entries = [known[c] for c in sorted(line['cves']) if c in known]
        line.update(cve=entries[0].cve_id if entries else '', added=entries[0].date_added if entries else None,
                    ransomware=any(e.known_ransomware_use.lower() == 'known' for e in entries), n=len(line['hosts']))
    return sorted(out.values(), key=lambda x: -x['n'])


# --------------------------------------------------------------------- exposure

REMOTE, DATABASE, FILES, INSIDE = 'Administration à distance', 'Base de données', 'Partage de fichiers', 'Réseau interne'
# Services made for the inside of a company: rarely a good idea on the Internet.
SENSITIVE = {
    22: REMOTE, 23: REMOTE, 3389: REMOTE, 5900: REMOTE, 5985: REMOTE, 5986: REMOTE, 2375: REMOTE, 6443: REMOTE, 10250: REMOTE,
    1433: DATABASE, 1521: DATABASE, 3306: DATABASE, 5432: DATABASE, 5984: DATABASE, 6379: DATABASE, 9042: DATABASE,
    9200: DATABASE, 11211: DATABASE, 27017: DATABASE,
    21: FILES, 445: FILES, 873: FILES, 2049: FILES, 111: INSIDE, 135: INSIDE, 161: INSIDE, 389: INSIDE}


def sensitive(rows):
    """Open sensitive ports: ([{'port', 'name', 'family', 'n'}], number of addresses). rows: data.hosts()"""
    count, touched = defaultdict(int), 0
    for host in rows:
        ports = [p.number for p in data.ports_of(host) if p.number in SENSITIVE]
        touched += bool(ports)
        for port in ports:
            count[port] += 1
    lines = [{'port': p, 'name': data.SERVICE.get(p, str(p)), 'family': SENSITIVE[p], 'n': n} for p, n in count.items()]
    return sorted(lines, key=lambda x: (-x['n'], x['port'])), touched


def _visits(project):
    """Rows of the finished scans that visited the websites. Without the scans where no
    site answered at all: our own connection was probably down."""
    from startScan.models import Subdomain
    rows = Subdomain.objects.filter(target_domain__project=project, scan_history__scan_status=SUCCESS_TASK,
                                    scan_history__tasks__contains=['http_crawl'], discovered_date__isnull=False)
    good = set(rows.filter(http_status__gt=0).order_by().values_list('scan_history_id', flat=True))
    return rows.filter(scan_history_id__in=good)


def moves(project, days=30):
    """Addresses seen for the first time, and those that no longer answer, in the last days.

    {'in': [(host, when)], 'out': [(host, when)]}, most recent first. "when" for a
    lost address: the first visit without an answer after its last answer."""
    limit = timezone.now() - days * DAY
    new = [(h, h.first) for h in data.hosts(project).filter(first__gt=limit).order_by('-first', 'name')]
    silent = list(data.hosts(project).exclude(data.UP).filter(answered__isnull=False))
    since = defaultdict(list)
    for domain, name, when in (_visits(project).filter(name__in=[h.name for h in silent]).order_by()
                               .values_list('target_domain', 'name', 'discovered_date')):
        since[domain, name].append(when)
    gone = []
    for host in silent:
        after = [when for when in since[host.target_domain_id, host.name] if when > host.answered]
        if after and min(after) > limit:
            gone.append((host, min(after)))
    return {'in': new, 'out': sorted(gone, key=lambda x: x[1], reverse=True)}


# What is left before an end date: {key: (from, to)} in days
LEFT = OrderedDict([('past', (None, 0)), ('30', (0, 30)), ('60', (30, 60)), ('90', (60, 90)), ('later', (90, None))])


def certificates(project):
    """Certificates in use, one line each even on several addresses, soonest end first.

    A certificate not seen during the month before the last scan of its address is
    left out: the site no longer shows it."""
    from startScan.models import Certificate, Subdomain
    rows = (Certificate.objects.filter(subdomain__target_domain__project=project).select_related('subdomain')
            .order_by('subdomain__target_domain', 'subdomain__name', 'port', '-seen_at')
            .distinct('subdomain__target_domain', 'subdomain__name', 'port'))
    last = {(d, n): x for d, n, x in Subdomain.objects.filter(target_domain__project=project).order_by()
            .values('target_domain', 'name').annotate(x=Max('discovered_date')).values_list('target_domain', 'name', 'x')}
    out = {}
    for c in rows:
        seen_then = last.get((c.subdomain.target_domain_id, c.subdomain.name))
        if seen_then and seen_then - c.seen_at > 30 * DAY:
            continue
        line = out.setdefault(c.fingerprint or f'#{c.pk}', c)
        line.hosts = sorted({*getattr(line, 'hosts', ()), c.subdomain.name})
    return sorted(out.values(), key=lambda c: c.not_after)


def expirations(project):
    """{'table': [{'label', 'cells': [{'key', 'n'}]}], 'next': [...], 'unknown': domains without a date}"""
    from targetApp.models import Domain
    now = timezone.now()
    lines = [{'kind': 'cert', 'name': c.subject or c.subdomain.name, 'end': c.not_after, 'more': len(c.hosts) - 1,
              'host': c.hosts[0], 'id': c.subdomain_id} for c in certificates(project)]
    domains = list(Domain.objects.filter(project=project).select_related('domain_info'))
    dated = [d for d in domains if d.domain_info and d.domain_info.expires]
    lines += [{'kind': 'domain', 'name': d.name, 'end': d.domain_info.expires, 'id': d.id} for d in dated]
    for line in lines:
        line['days'] = (line['end'] - now).days
        line['key'] = next(k for k, (a, b) in LEFT.items() if (a is None or line['days'] >= a) and (b is None or line['days'] < b))
    table = [{'kind': kind, 'total': sum(x['kind'] == kind for x in lines),
              'cells': [{'key': k, 'n': sum(x['kind'] == kind and x['key'] == k for x in lines)} for k in LEFT]} for kind in ('cert', 'domain')]
    return {'table': table, 'next': sorted((x for x in lines if x['key'] != 'later'), key=lambda x: x['end'])[:8],
            'unknown': [d for d in domains if d not in dated], 'total': len(lines)}


# --------------------------------------------------------------------- watching

def _last_tests(project):
    """{(domain, address): date of its last complete vulnerability test}"""
    from startScan.models import ScanActivity, ScanHistory, SubScan, Subdomain
    steps = ScanActivity.objects.filter(scan_of=OuterRef('pk'))
    tested = ScanHistory.objects.filter(
        Exists(steps.filter(name='vulnerability_scan', status=SUCCESS_TASK)),
        ~Exists(steps.filter(name__in=data.DETAIL_STEP, status=FAILED_TASK)), domain__project=project)
    out = {}
    for domain, name, when in (Subdomain.objects.filter(scan_history__in=tested, http_status__gt=0).order_by()
                               .values('target_domain', 'name').annotate(x=Max('scan_history__start_scan_date'))
                               .values_list('target_domain', 'name', 'x')):
        out[domain, name] = when
    alone = (SubScan.objects.filter(subdomain__target_domain__project=project, type='vulnerability_scan', status=SUCCESS_TASK)
             .order_by().values('subdomain__target_domain', 'subdomain__name').annotate(x=Max('start_scan_date'))
             .values_list('subdomain__target_domain', 'subdomain__name', 'x'))
    for domain, name, when in alone:
        out[domain, name] = max(when, out.get((domain, name)) or when)
    return out


TESTED = ('7', '30', 'old', 'never')


def coverage(project):
    """Websites that answer, by date of their last vulnerability test: {key: [host]}

    The vulnerability tests only look at websites: an address that only has other open
    ports is not counted here."""
    last, now = _last_tests(project), timezone.now()
    out = {key: [] for key in TESTED}
    for host in data.hosts(project).filter(http_status__gt=0).order_by('name'):
        when = last.get((host.target_domain_id, host.name))
        days = (now - when) / DAY if when else None
        out['never' if days is None else '7' if days <= 7 else '30' if days <= 30 else 'old'].append(host)
    return out


def scans_by_week(project, weeks=12):
    """Finished scans per week: [{'end', 'done', 'partial', 'failed', 'stopped'}]"""
    now = timezone.now()
    out = [{'end': now - timedelta(weeks=i), 'done': 0, 'partial': 0, 'failed': 0, 'stopped': 0} for i in range(weeks - 1, -1, -1)]
    for start, status, some in (data.scans(project).filter(start_scan_date__gt=now - timedelta(weeks=weeks))
                                .order_by().values_list('start_scan_date', 'scan_status', 'some_done')):
        kind = {SUCCESS_TASK: 'done', ABORTED_TASK: 'stopped', FAILED_TASK: 'partial' if some else 'failed'}.get(status)
        if kind:
            out[weeks - 1 - int((now - start) / timedelta(weeks=1))][kind] += 1
    first = next((i for i, w in enumerate(out) if w['done'] + w['partial'] + w['failed'] + w['stopped']), len(out) - 1)
    return out[max(0, min(first, len(out) - 4)):]


# ------------------------------------------------- filters of the list of assets

ONLY = OrderedDict([
    ('sensitive', 'Service sensible ouvert'), ('cert', 'Certificat expiré ou à renouveler'), ('in7', 'Apparues depuis 7 jours'), ('in30', 'Apparues depuis 30 jours'),
    ('out7', 'Ne répondent plus depuis 7 jours'), ('out30', 'Ne répondent plus depuis 30 jours'), ('untested', 'Sites à tester (plus de 7 jours)')])


def only(project, rows, key):
    """The addresses behind a figure of the charts."""
    if key == 'sensitive':
        from startScan.models import Port
        return rows.filter(Exists(Port.objects.filter(ip_address__ip_addresses=OuterRef('pk'), number__in=SENSITIVE)))
    if key == 'cert':
        names = {(c.subdomain.target_domain_id, n) for c in certificates(project) if c.not_after < timezone.now() + 30 * DAY for n in c.hosts}
        query = Q(pk__in=[])
        for domain, name in names:
            query |= Q(target_domain=domain, name=name)
        return rows.filter(query)
    if key == 'untested':
        found = coverage(project)
        return rows.filter(pk__in=[h.pk for k in TESTED if k != '7' for h in found[k]])
    way, days = key.rstrip('0123456789'), int(key.lstrip('inout'))
    return rows.filter(pk__in=[h.pk for h, _when in moves(project, days)[way]])
