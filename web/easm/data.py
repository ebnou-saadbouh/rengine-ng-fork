"""What the screens read. No writing here.

The scanner keeps one row per address AND per scan. The screens show one line per
address: its most recent complete row, with the dates of the older ones.
"""
import json
from collections import Counter, OrderedDict, defaultdict
from datetime import timedelta

from django.core.cache import cache
from django.db.models import (
    Case, CharField, Count, Exists, F, IntegerField, Max, Min, OuterRef, Q, Subquery, Value, When)
from django.db.models.functions import Coalesce, Concat, Greatest, Least
from django.utils import timezone

from easm.i18n import _, plural
from reNgine.definitions import (
    ABORTED_TASK, FAILED_TASK, INITIATED_TASK, RUNNING_TASK, SUCCESS_TASK)

# --------------------------------------------------------------------- findings

PRIORITY = {1: 'Déjà exploitée (KEV)', 2: 'Exploitation probable', 3: 'Standard', 4: 'Faible'}
SEVERITY = {-1: 'Inconnue', 0: 'Information', 1: 'Faible', 2: 'Moyenne', 3: 'Élevée', 4: 'Critique'}
STATUS = {'new': ('Nouvelle', 'new'), 'open': ('Présente', ''), 'reappeared': ('Réapparue', 'warn'),
          'fixed': ('Corrigée', 'ok'), 'not_exposed': ('Plus exposée', 'off')}
DECISION = {'remediate': 'À traiter', 'risk_accepted': 'Risque accepté', 'false_positive': 'Faux positif',
            'not_ours': 'Pas à nous', 'wont_fix': 'Ne pas corriger'}

ACTIVE = Q(status__in=('new', 'open', 'reappeared'))
UNDECIDED = Q(disposition='remediate')
# Findings without a severity to act on (a version number, a detected product...).
# Never the ones known to be exploited.
INFO = Q(severity=0) & (Q(priority_tier__gte=3) | Q(priority_tier=None))
TO_CONFIRM = (Q(status__in=('new', 'open', 'reappeared'), last_check_result='blocked')
              & (Q(last_seen_date=None) | Q(last_seen_date__lt=F('last_checked_at'))))


def every(project):
    """Every row of the register. A flaw seen under a name and under its IP has two."""
    from startScan.models import VulnerabilityLifecycle
    return VulnerabilityLifecycle.objects.filter(domain__project=project)


def findings(project):
    """One row per flaw, for the lists and the counters (see reNgine/asm/twins.py)."""
    from reNgine.asm.twins import hidden
    memo = getattr(project, 'easm_memo', {})  # set for the time of one page
    if 'hidden' not in memo:
        memo['hidden'] = hidden(every(project))
    return every(project).exclude(pk__in=memo['hidden'])


def todo(project):
    return findings(project).filter(ACTIVE & UNDECIDED).exclude(INFO)


def info(project):
    return findings(project).filter(ACTIVE & UNDECIDED & INFO)


def exposures(project):
    from startScan.models import Exposure
    return Exposure.objects.filter(domain__project=project)


def exposures_todo(project):
    from startScan.models import EXPOSURE_ACTIVE, TO_HANDLE
    return exposures(project).filter(status__in=EXPOSURE_ACTIVE, disposition=TO_HANDLE)


# ----------------------------------------------------------------------- assets

def not_ours(project):
    """Names a person answered « Pas à nous » to, in « À examiner »."""
    from startScan.models import LEAD_FOREIGN, Lead
    return Lead.objects.filter(project=project, answer=LEAD_FOREIGN).values('name')


def count_hosts(project):
    """Same number as hosts(project).count(), without its annotations."""
    from startScan.models import Subdomain
    return (Subdomain.objects.filter(target_domain__project=project).exclude(name='').exclude(name__in=not_ours(project))
            .order_by().values('target_domain', 'name').distinct().count())


def hosts(project):
    """One Subdomain row per address: the last complete scan wins over a scan
    that is still running, was stopped or failed."""
    from startScan.models import Asset, Port, Subdomain, VulnerabilityLifecycle
    from easm.models import APPROVED, CANDIDATE, AssetNote
    mine = Subdomain.objects.filter(target_domain__project=project).exclude(name='').exclude(name__in=not_ours(project))
    latest = (mine
              # No scan: kept when its scan was deleted (see reNgine/asm/inventory.py).
              .annotate(rank=Case(When(Q(scan_history__scan_status=SUCCESS_TASK) | Q(scan_history=None), then=0),
                                  default=1, output_field=IntegerField()))
              .order_by('target_domain', 'name', 'rank', '-id').distinct('target_domain', 'name'))
    same = Subdomain.objects.filter(target_domain=OuterRef('target_domain'), name=OuterRef('name')).order_by()

    def date(kind, rows):
        return Subquery(rows.values('name').annotate(x=kind('discovered_date')).values('x'))
    waiting = (VulnerabilityLifecycle.objects
               .filter(ACTIVE & UNDECIDED).exclude(INFO)
               .filter(domain=OuterRef('target_domain'), subdomain_name=OuterRef('name'))
               .order_by().values('subdomain_name'))
    note = AssetNote.objects.filter(project=project, name=OuterRef('name'))
    asset = Asset.objects.filter(domain=OuterRef('target_domain'), name=OuterRef('name'))
    # Under a domain that a person added: ours without asking. Anything else is a question.
    below = Q(name=F('target_domain__name')) | Q(name__endswith=Concat(Value('.'), F('target_domain__name')))
    return (Subdomain.objects.filter(pk__in=latest.values('pk')).annotate(
        first=Least(Subquery(asset.values('first_seen')), date(Min, same)),
        answered=Greatest(Subquery(asset.values('last_answered')), date(Max, same.filter(http_status__gt=0))),
        has_port=Exists(Port.objects.filter(ip_address__ip_addresses=OuterRef('pk'))),
        waiting=Coalesce(Subquery(waiting.annotate(n=Count('id')).values('n')), 0),
        worst=Subquery(waiting.annotate(w=Min('priority_tier')).values('w')),
        review=Coalesce(Subquery(note.values('state')), Case(When(below, then=Value(APPROVED)), default=Value(CANDIDATE)),
                        output_field=CharField()),
        team=Coalesce(Subquery(note.values('team')), Value(''), output_field=CharField()),
    ))


UP = Q(http_status__gt=0) | Q(has_port=True)


def interesting():
    """Addresses whose name or page title contains one of the words chosen in the
    settings (admin, login...): forgotten doors are often there."""
    from scanEngine.models import InterestingLookupModel
    rows = list(InterestingLookupModel.objects.order_by('custom_type', '-id'))
    chosen = next((r for r in rows if r.custom_type), None) or (rows[0] if rows else None)
    words = {w.strip().lower() for r in rows for w in (r.keywords or '').split(',') if w.strip()}
    if not words or chosen is None:
        return Q(pk__in=[])
    query = Q(pk__in=[])
    for word in words:
        if chosen.url_lookup:
            query |= Q(name__icontains=word)
        if chosen.title_lookup:
            query |= Q(page_title__icontains=word)
    return query & Q(http_status=200) if chosen.condition_200_http_lookup else query


# Families of addresses that take parameters, as sorted by the tool gf. The words say
# what a developer has to check, not how to abuse them.
PATTERN = {'debug_logic': 'Mode de débogage', 'idor': 'Numéro d’objet', 'interestingparams': 'Paramètre sensible',
           'interestingext': 'Extension de fichier sensible', 'interestingsubs': 'Nom sensible', 'lfi': 'Nom de fichier',
           'rce': 'Commande', 'redirect': 'Redirection', 'sqli': 'Requête de base de données', 'ssrf': 'Adresse appelée',
           'ssti': 'Modèle de page', 'xss': 'Texte affiché', 'img-traversal': 'Chemin d’image', 'cors': 'Partage entre sites',
           'aws-keys': 'Clé cloud', 's3-buckets': 'Stockage cloud', 'takeovers': 'Nom à l’abandon'}


# ------------------------------------------------------------------------ scans

ENGINE = {
    'asm - monitoring (inventory)': 'Vérifier le connu',
    'asm - monitoring (fast)': 'Tout regarder',
    'initial scan - rengine recommended': 'Découvrir',
    'scan - active (common ports)': 'Scan complet',
    'scan - active (common-uncommon ports)': 'Scan complet, ports étendus',
    'scan - active (import subdomains - common ports)': 'Scan complet sur une liste d’adresses',
    'initial scan - passive (import subdomains)': 'Reconnaissance sur une liste d’adresses',
    'initial scan - passive with screenshots (common ports)': 'Reconnaissance avec captures',
    'initial scan - passive with screenshots (common-uncommon ports)': 'Reconnaissance avec captures, ports étendus',
    'subscan - vulnerabilities': 'Une adresse : failles connues',
    'subscan - port scan': 'Une adresse : ports ouverts',
    'subscan - fetch urls': 'Une adresse : pages du site',
    'subscan - file fuzzing': 'Une adresse : fichiers oubliés',
    'subscan - waf detection': 'Une adresse : pare-feu web',
    'subscan - screenshots': 'Une adresse : capture d’écran',
}
MONITOR, DISCOVER = 'ASM - Monitoring (inventory)', 'Initial Scan - reNgine recommended'

STEP = OrderedDict([
    ('subdomain_discovery', 'Recherche de sous-domaines'), ('osint', 'Traces publiques'),
    ('pre_crawl', 'Première visite des sites'), ('port_scan', 'Ports ouverts'),
    ('waf_detection', 'Pare-feu web'), ('fetch_url', 'Pages des sites'),
    ('intermediate_crawl', 'Deuxième visite des sites'), ('dir_file_fuzz', 'Fichiers oubliés'),
    ('screenshot', 'Captures d’écran'), ('vulnerability_scan', 'Failles connues'),
    ('post_crawl', 'Dernière visite des sites')])
DETAIL_STEP = {'nuclei_scan': 'Tests Nuclei', 'dalfox_xss_scan': 'Tests XSS (Dalfox)',
               'crlfuzz_scan': 'Tests CRLF (CRLFuzz)', 's3scanner': 'Stockages cloud',
               'nuclei_individual_severity_module': 'Tests Nuclei par gravité'}
HIDDEN_STEP = {'http_crawl': 'Visite des sites', 'nmap': 'Détail des ports (Nmap)',
               'run_nmap': 'Détail des ports (Nmap)'}  # shown only when they fail
TEST = {'subdomain_discovery': 'Sous-domaines', 'osint': 'Traces publiques', 'port_scan': 'Ports',
        'waf_detection': 'Pare-feu', 'fetch_url': 'Pages', 'dir_file_fuzz': 'Fichiers oubliés',
        'screenshot': 'Captures', 'vulnerability_scan': 'Failles', 'http_crawl': 'Visite des sites'}

SCAN_STATE = {INITIATED_TASK: ('En attente', 'off'), RUNNING_TASK: ('En cours', 'new'),
              SUCCESS_TASK: ('Terminé', 'ok'), FAILED_TASK: ('Échoué', 'bad'),
              ABORTED_TASK: ('Arrêté', '')}
INCOMPLETE = ('Incomplet', 'warn')  # a step failed, the others were done
IN_PROGRESS = (INITIATED_TASK, RUNNING_TASK)


def engine_label(engine):
    """Our short name when there is one, else the name written by the user."""
    name = getattr(engine, 'engine_name', engine) or ''
    return ENGINE.get(name.strip().lower(), name)


def scans(project):
    from startScan.models import ScanActivity, ScanHistory
    return (ScanHistory.objects.filter(domain__project=project)
            .annotate(some_done=Exists(ScanActivity.objects.filter(scan_of=OuterRef('pk'), status=SUCCESS_TASK)))
            .select_related('domain', 'scan_type', 'initiated_by', 'aborted_by').order_by('-start_scan_date', '-id'))


def own_activities(scan):
    """Without those of the tests of one address, which are stored with the scan."""
    alone = {i for ids in scan.subscan_set.values_list('celery_ids', flat=True) for i in ids or []}
    return [a for a in scan.scanactivity_set.all() if a.celery_id not in alone]


def steps(scan):
    """The stages of a scan in order: [{name, label, state, time, error}]."""
    planned = set(scan.tasks or [])
    if 'http_crawl' in planned:
        planned |= {'pre_crawl', 'post_crawl'}
        if planned & {'port_scan', 'fetch_url'}:
            planned.add('intermediate_crawl')
    seen, broken = {}, False
    for activity in own_activities(scan):
        broken |= activity.name in DETAIL_STEP and activity.status == FAILED_TASK
        old = seen.get(activity.name)
        if old is None or activity.time >= old.time:
            seen[activity.name] = activity
    out = []
    for name, label in STEP.items():
        activity = seen.get(name)
        if activity is None and name not in planned:
            continue
        status = getattr(activity, 'status', None)
        if name == 'vulnerability_scan' and broken and status == SUCCESS_TASK:
            status = FAILED_TASK  # one of its tools
        state = {SUCCESS_TASK: 'd', FAILED_TASK: 'e', ABORTED_TASK: 'e', RUNNING_TASK: 'r'}.get(status, '')
        out.append({'name': name, 'label': label, 'state': state, 'time': getattr(activity, 'time', None),
                    'error': getattr(activity, 'error_message', '') or '',
                    'status': status})
    return out


def silent(rows):
    """Finished scans in which no website answered: they say nothing about the findings."""
    from startScan.models import Subdomain
    ids = [s.id for s in rows if s.scan_status == SUCCESS_TASK and 'http_crawl' in (s.tasks or [])]
    seen = Subdomain.objects.filter(scan_history_id__in=ids).order_by()
    return set(seen.values_list('scan_history_id', flat=True)) - set(
        seen.filter(http_status__gt=0).values_list('scan_history_id', flat=True))


def progress(scan):
    """(done, total, percent, label of the current stage)"""
    stages = steps(scan)
    done = sum(1 for s in stages if s['state'] in ('d', 'e'))
    current = next((s['label'] for s in stages if s['state'] == 'r'), None)
    if scan.scan_status == INITIATED_TASK:
        current = 'En attente de départ'
    elif current is None and not done:
        current = 'Démarrage'
    elif current is None:  # between two stages
        current = next((s['label'] for s in stages if not s['state']), None)
    total = len(stages) or 1
    return done, total, round(100 * done / total), current or 'Mise à jour du registre'


def planned(project):
    """Scheduled scans of the project. The domain and the engine are only stored in the
    JSON arguments of the task."""
    from django_celery_beat.models import PeriodicTask
    from scanEngine.models import EngineType
    from targetApp.models import Domain
    domains = {d.id: d for d in Domain.objects.filter(project=project)}
    engines = {e.id: e for e in EngineType.objects.all()}
    out = []
    for task in (PeriodicTask.objects.filter(task='initiate_scan')
                 .select_related('interval', 'crontab', 'clocked').order_by('-enabled', 'id')):
        try:
            args = json.loads(task.kwargs or '{}')
            task.domain_id, task.engine_id = int(args['domain_id']), int(args.get('engine_id') or 0)
        except (KeyError, TypeError, ValueError):
            continue
        if task.domain_id in domains:
            task.domain, task.engine = domains[task.domain_id], engines.get(task.engine_id)
            out.append(task)
    return out


WEEK = ('dimanche', 'lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi')


def rhythm(task):
    """How often a scheduled scan runs, in words."""
    from easm.templatetags.easm import moment
    if task.clocked:
        return _('Une seule fois, le {when}', when=moment(task.clocked.clocked_time))
    if task.crontab:
        c = task.crontab
        if not (c.hour.isdigit() and c.minute.isdigit()):
            return str(c)
        hour = f'{int(c.hour):02d}:{int(c.minute):02d}'
        if c.day_of_month == '1-7' and c.day_of_week.isdigit():
            return _('Le premier {day} du mois à {hour}', day=_(WEEK[int(c.day_of_week) % 7]), hour=hour)
        if c.day_of_month.isdigit():
            return _('Chaque mois, le {n} à {hour}', n=c.day_of_month, hour=hour)
        if c.day_of_week.isdigit():
            return _('Chaque {day} à {hour}', day=_(WEEK[int(c.day_of_week) % 7]), hour=hour)
        return _('Chaque jour à {hour}', hour=hour)
    if task.interval:
        n, period = task.interval.every, task.interval.period
        names = {'days': ('Chaque jour', 'Tous les {n} jours'), 'hours': ('Chaque heure', 'Toutes les {n} heures'),
                 'minutes': ('Chaque minute', 'Toutes les {n} minutes'), 'seconds': ('Chaque seconde', 'Toutes les {n} secondes')}
        return _(names.get(period, (str(task.interval),) * 2)[n > 1], n=n)
    return '–'


def next_run(task):
    """When it should start next, or None when it is off or already done."""
    if not task.enabled:
        return None
    now = timezone.now()
    if task.clocked:
        return task.clocked.clocked_time if task.clocked.clocked_time > now else None
    if task.start_time and task.start_time > now and not task.last_run_at:
        return task.start_time
    try:
        wait = task.schedule.remaining_estimate(timezone.localtime(task.last_run_at or now))
        return max(now, now + wait)
    except Exception:
        return None


def live_summary(project):
    from startScan.models import SubScan
    n = scans(project).filter(scan_status__in=IN_PROGRESS).count()
    n += SubScan.objects.filter(scan_history__domain__project=project, status__in=IN_PROGRESS).count()
    text = _(plural(n, '{n} scan en cours', '{n} scans en cours'), n=n) if n else ''
    return {'running': n, 'text': text}


def scan_changes(scan_ids):
    """{scan id: Counter(status: n)} read from the journal, for a list of scans."""
    from reNgine.asm.lifecycle import changes_for_scan
    out = {}
    for scan_id in scan_ids:
        key = f'easm-changes-{scan_id}'
        value = cache.get(key)
        if value is None:
            value = {kind: len(rows) for kind, rows in changes_for_scan(scan_id).items() if rows}
            cache.set(key, value, 60)
        out[scan_id] = value
    return out


# ----------------------------------------------------------------------- charts

def weekly(project, weeks=12):
    """How many findings were waiting at the end of each week, replayed from the
    journal: [{'end', 'urgent', 'other'}], plus the new and fixed ones per week."""
    from reNgine.asm.lifecycle import compute_state
    from reNgine.asm.twins import pairs
    from startScan.models import VulnerabilityEvent
    last = VulnerabilityEvent.objects.filter(lifecycle__domain__project=project).aggregate(x=Max('id'))['x']
    today = timezone.localdate()
    key = f'easm-weekly-{project.id}-{last}-{today}-{weeks}'
    out = cache.get(key)
    if out is not None:
        return out
    now = timezone.now()
    ends = [now - timedelta(weeks=i) for i in range(weeks - 1, -1, -1)]
    out = [{'end': end, 'todo': set(), 'new': set(), 'fixed': set()} for end in ends]
    register = every(project).exclude(INFO)
    tiers = {pk: tier or 9 for pk, tier in register.values_list('id', 'priority_tier')}
    journals = defaultdict(list)
    for event in VulnerabilityEvent.objects.filter(lifecycle__in=tiers).order_by('occurred_at', 'id'):
        journals[event.lifecycle_id].append(event)
    for pk, events in journals.items():
        moves = {event.pk: status for event, status in compute_state(events).transitions}
        status, decided, timeline = None, False, []
        for event in events:
            if event.kind == 'imported':
                status = (event.details or {}).get('status') or status or 'open'
            status = moves.get(event.pk, status)
            if event.kind == 'decision':
                decided = (event.details or {}).get('disposition') != 'remediate'
            elif event.kind == 'expired':
                decided = False
            timeline.append((event.occurred_at, status in ('new', 'open', 'reappeared') and not decided))
            for week in out:
                if week['end'] - timedelta(weeks=1) < event.occurred_at <= week['end'] and event.pk in moves:
                    if moves[event.pk] in ('new', 'reappeared'):
                        week['new'].add(pk)
                    elif moves[event.pk] in ('fixed', 'not_exposed'):
                        week['fixed'].add(pk)
        for week in out:
            waiting = [state for when, state in timeline if when <= week['end']]
            if waiting and waiting[-1]:
                week['todo'].add(pk)
    # A name and its IP in the same state count once, week after week.
    twins = [(ip.pk, lc.pk) for ip, lc in pairs(register) if tiers[ip.pk] >= tiers[lc.pk]]
    for week in out:
        for name in ('todo', 'new', 'fixed'):
            week[name] -= {ip for ip, lc in twins if lc in week[name]}
        todo_then = week.pop('todo')
        week['urgent'] = sum(1 for pk in todo_then if tiers[pk] <= 2)
        week.update(other=len(todo_then) - week['urgent'], new=len(week['new']), fixed=len(week['fixed']))
    # Weeks before the first event say nothing: leave them out.
    first = next((i for i, w in enumerate(out) if w['urgent'] + w['other'] + w['new'] + w['fixed']), len(out) - 1)
    out = out[max(0, min(first, len(out) - 4)):]
    cache.set(key, out, 3600)
    return out


def assets_by_week(project, weeks=12):
    first = [x for x in hosts(project).values_list('first', flat=True) if x]
    now = timezone.now()
    out = [{'end': now - timedelta(weeks=i)} for i in range(weeks - 1, -1, -1)]
    for week in out:
        week['n'] = sum(1 for d in first if d <= week['end'])
    start = next((i for i, w in enumerate(out) if w['n']), len(out) - 1)
    return out[max(0, min(start, len(out) - 4)):]


def time_to_fix(project):
    """Days between the first sighting and the verified fix: {priority: [days]}"""
    from startScan.models import VulnerabilityEvent
    rows = findings(project).filter(status='fixed', fix_verified=True).exclude(INFO)
    fixed = dict(VulnerabilityEvent.objects.filter(lifecycle__in=rows).filter(
        Q(kind='confirmed') | Q(kind='check', result='absent')).order_by().values('lifecycle')
        .annotate(x=Max('occurred_at')).values_list('lifecycle', 'x'))
    out = defaultdict(list)
    for pk, first, tier in rows.values_list('id', 'first_seen_date', 'priority_tier'):
        if pk in fixed and first:
            out[tier or 3].append((fixed[pk] - first).total_seconds() / 86400)
    return out


def average(times):
    """(average, number) of the days given by time_to_fix, all priorities together."""
    days = [d for some in times.values() for d in some]
    return (round(sum(days) / len(days), 1), len(days)) if days else (None, 0)


def top(counter, n=8):
    return [{'label': k, 'n': v} for k, v in counter.most_common(n)]


SERVICE = {21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 111: 'RPC', 135: 'RPC Windows',
           143: 'IMAP', 161: 'SNMP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 587: 'SMTP', 873: 'rsync', 993: 'IMAPS',
           995: 'POP3S', 1433: 'SQL Server', 1521: 'Oracle', 2049: 'NFS', 2375: 'Docker', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
           5900: 'VNC', 5984: 'CouchDB', 5985: 'WinRM', 5986: 'WinRM', 6379: 'Redis', 6443: 'Kubernetes', 8080: 'HTTP', 8443: 'HTTPS',
           9042: 'Cassandra', 9200: 'Elasticsearch', 10250: 'Kubelet', 11211: 'Memcached', 27017: 'MongoDB'}


def service(port):
    name = SERVICE.get(port.number) or (port.service_name or '').split('/')[0]
    return '' if name == 'unknown' else name


def port_label(port):
    """« 443, HTTPS ». The scanner names the same port in several ways (web, http...)."""
    name = service(port)
    return f'{port.number}, {name}' if name else str(port.number)


def ports_of(host):
    """Known ports of one address: [Port], lowest number first, once each."""
    out = {}
    for ip in host.ip_addresses.all():
        for port in ip.ports.all():
            out.setdefault(port.number, port)
    return [out[n] for n in sorted(out)]


def exposure(project, rows=None):
    """Counters behind the charts, computed on the latest row of every address."""
    if rows is None:
        rows = hosts(project).prefetch_related('ip_addresses__ports', 'ip_addresses__geo_iso', 'technologies')
    out = defaultdict(Counter)
    up = known = 0
    for host in rows:
        known += 1
        ports = ports_of(host)
        up += bool(host.http_status or ports)
        for port in ports:
            out['ports'][port_label(port)] += 1
        for tech in host.technologies.all():
            out['tech'][tech.name.split(':')[0]] += 1
        if host.http_status:
            out['http'][host.http_status] += 1
        for ip in host.ip_addresses.all():
            out['ips'][ip.address] += 1
            if ip.geo_iso and ip.geo_iso.iso:
                out['country'][ip.geo_iso.iso.upper()] += 1
    out['totals'].update(known=known, up=up)
    return out
