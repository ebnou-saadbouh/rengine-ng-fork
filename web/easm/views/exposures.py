"""Exposures, what is settled, certificates and ports: what anyone can see from outside."""
import csv
from datetime import timedelta

from django.contrib import messages
from django.core.cache import cache
from django.db.models import Count, Min
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils import timezone
from django.utils.dateparse import parse_date

from easm import data, expositions, stats
from easm.base import DECIDE, SCAN, as_json, done, go, number, paginate, screen, show
from easm.i18n import _, counted
from easm.views.findings import _safe

CHECK_MINUTES = 5  # a recheck that has not answered after this is over


def refresh(project, now=False):
    """End dates get closer without any scan: the register is compared again when a page
    opens, at most every ten minutes. Nothing is sent outside."""
    from reNgine.asm import exposures, leads
    if now or cache.add(f'easm-refresh-{project.id}', 1, 600):
        exposures.sync(project)
        leads.sync(project)


def _search(rows, q):
    """By name, address or port, in the language of the page."""
    q = q.lower()
    return [x for x in rows if not q or any(q in str(part).lower() for part in (x.name, *x.hosts, x.port or '', x.facts.get('subject') or '', x.facts.get('issuer') or ''))]


def _listed(request, project):
    kind = request.GET.get('kind') if request.GET.get('kind') in expositions.KINDS else ''
    everything = expositions.dress(list(data.exposures_todo(project).select_related('domain')))
    rows = _search([x for x in everything if not kind or x.kind == kind], (request.GET.get('q') or '').strip())
    if domain := number(request.GET.get('domain')):
        rows = [x for x in rows if x.domain_id == domain]
    return kind, everything, sorted(rows, key=expositions.weight)


@screen(act=DECIDE)
def register(request, project):
    from targetApp.models import Domain
    if request.method == 'POST':
        rows = list(data.exposures(project).filter(pk__in=[i for i in map(number, request.POST.getlist('id')) if i]))
        back = go(project, 'expositions', query=f'?{request.GET.urlencode()}' if request.GET else '')
        return _decide(request, project, rows, back)
    refresh(project)
    kind, everything, rows = _listed(request, project)
    names = {'service': 'Services sensibles', 'certificate': 'Certificats', 'domain': 'Noms de domaine', 'email': 'Protection e-mail', 'abandoned': 'Noms abandonnés'}
    return show(request, 'expositions.html', {
        'kind': kind, 'page': paginate(request, rows), 'total': len(rows), 'everything': len(everything),
        'kinds': [('', 'Toutes', len(everything))] + [(k, names[k], sum(x.kind == k for x in everything)) for k in names],
        'domains': Domain.objects.filter(project=project).order_by('name'), 'default_end': _end(),
    }, 'findings')


def _end():
    from reNgine.asm.exposures import INTENDED_DAYS
    return timezone.localdate() + timedelta(days=INTENDED_DAYS)


def _decide(request, project, rows, back):
    """« C'est voulu », « À laisser expirer », or back to « À traiter »."""
    from reNgine.asm.exposures import decide
    answer, reason = request.POST.get('disposition'), (request.POST.get('reason') or '').strip()
    try:
        until = parse_date(request.POST.get('until') or '') or _end()
    except ValueError:
        until = None
    if not rows:
        messages.error(request, _('Aucune ligne sélectionnée.'))
    elif answer not in ('remediate', 'accept'):
        messages.error(request, _('Choix invalide.'))
    elif answer == 'accept' and not reason:
        messages.error(request, _('Une raison est obligatoire.'))
    elif answer == 'accept' and (until is None or until <= timezone.localdate()):
        messages.error(request, _('La date de fin est invalide ou déjà passée.'))
    else:
        fresh = all(row.disposition == 'remediate' for row in rows)
        for row in rows:
            chosen = 'remediate' if answer == 'remediate' else expositions.ACCEPT.get(row.kind, 'intended') if row.problem in ('expired', 'expiring') else 'intended'
            decide(row, chosen, request.user, reason, None if answer == 'remediate' else until)
        if answer == 'remediate':
            messages.success(request, counted(len(rows), '{n} exposition remise à traiter.', '{n} expositions remises à traiter.'))
        else:
            done(request, _('Décision enregistrée. À retrouver dans « Réglées et acceptées ».'), reverse('easm_expositions', args=[project.slug]) if fresh else None,
                 id=[r.pk for r in rows], disposition='remediate')
    return back


@screen(act=DECIDE)
def record(request, project, exposure_id):
    from startScan.models import Subdomain
    row = get_object_or_404(data.exposures(project).select_related('domain__domain_info', 'decided_by'), pk=exposure_id)
    if request.method == 'POST':
        return _decide(request, project, [row], go(project, 'exposition', row.pk))
    expositions.dress([row])
    known = dict(Subdomain.objects.filter(target_domain=row.domain, name__in=row.hosts).order_by('id').values_list('name', 'id'))
    can_expire = row.problem in ('expired', 'expiring') and row.kind in expositions.ACCEPT
    return show(request, 'exposition.html', {
        'x': row, 'why': expositions.why(row), 'fix': expositions.fix(row), 'also': expositions.also(row), 'sentence': expositions.sentence(row), 'kind': expositions.KINDS.get(row.kind, ''),
        'places': [(h, known.get(h)) for h in row.hosts], 'history': expositions.history(row), 'default_end': _end(), 'can_expire': can_expire,
        'checking': _checking(row), 'check': expositions.CHECK.get(row.check_result), 'left_text': expositions.left_text(row) if row.active else '',
        # The tool could not tell: a person may say what they saw on the server.
        'confirmable': row.active and row.check_result in ('silent', 'offline', 'refused'),
    }, 'findings')


def _checking(row):
    return bool(row.check_requested_at and row.check_requested_at > timezone.now() - timedelta(minutes=CHECK_MINUTES)
                and not (row.checked_at and row.checked_at > row.check_requested_at))


@screen(act=SCAN)
def recheck(request, project, exposure_id):
    """Look at it again, in the background: one ordinary connection, no test."""
    from reNgine.tasks import recheck_exposure
    from startScan.models import Exposure
    row = get_object_or_404(data.exposures(project), pk=exposure_id)
    if request.method == 'POST':
        if _checking(row):
            messages.warning(request, _('Une revérification est déjà en cours.'))
        else:
            Exposure.objects.filter(pk=row.pk).update(check_requested_at=timezone.now())
            try:
                recheck_exposure.delay(row.pk, request.user.pk)
            except Exception:
                Exposure.objects.filter(pk=row.pk).update(check_requested_at=None)
                messages.error(request, _('La revérification n’a pas pu être lancée.'))
    return go(project, 'exposition', row.pk)


@screen()
def record_state(request, project, exposure_id):
    row = get_object_or_404(data.exposures(project), pk=exposure_id)
    return as_json({'state': 'checking' if _checking(row) else 'done'})


@screen(act=DECIDE)
def confirm(request, project, exposure_id):
    from reNgine.asm import exposures
    row = get_object_or_404(data.exposures(project), pk=exposure_id)
    if request.method == 'POST' and row.active and row.check_result in ('silent', 'offline', 'refused'):
        exposures.confirm(row, request.user, (request.POST.get('note') or '')[:1000])
        messages.success(request, _('Enregistré.'))
    return go(project, 'exposition', row.pk)


@screen()
def export(request, project):
    """The list as a CSV file, for a spreadsheet or a ticketing tool."""
    _kind, _all, rows = _listed(request, project)
    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="expositions-{project.slug}-{timezone.localdate():%Y-%m-%d}.csv"'
    response.write('\ufeff')
    out = csv.writer(response, delimiter=';')
    out.writerow([_(h) for h in ('Exposition', 'Type', 'Adresse', 'Port', 'Aussi sur', 'Date de fin', 'Première vue', 'Dernière vue', 'À faire', 'Fiche')])
    for x in rows:
        out.writerow([_safe(v) for v in (
            x.name, _(expositions.KINDS.get(x.kind, '')), x.host, x.port or '', ', '.join(h for h in x.hosts if h != x.host), f'{x.end:%Y-%m-%d}' if x.end else '',
            f'{x.first_seen:%Y-%m-%d}', f'{x.last_seen:%Y-%m-%d}', expositions.fix(x), request.build_absolute_uri(go(project, 'exposition', x.pk).url))])
    return response


# --------------------------------------------------------------- settled

OUTCOMES = (('', 'Tout'), ('fixed', 'Réglées'), ('accepted', 'Acceptées'), ('dismissed', 'Écartées'))


@screen()
def settled(request, project):
    """What no longer waits for anyone: findings and exposures together, and why."""
    wanted, q = request.GET.get('outcome') or '', (request.GET.get('q') or '').strip().lower()
    rows = []
    for lc in data.findings(project).exclude(data.ACTIVE & data.UNDECIDED).exclude(data.INFO).select_related('disposition_by'):
        decided = lc.disposition != 'remediate' and lc.status in ('new', 'open', 'reappeared')
        outcome = ('accepted' if lc.disposition in ('risk_accepted', 'wont_fix') else 'dismissed') if decided else 'fixed'
        label, css = (data.DECISION.get(lc.disposition, ''), '') if decided else data.STATUS[lc.status]
        when = lc.disposition_at if decided else max(filter(None, (lc.last_checked_at, lc.unreachable_since if lc.status == 'not_exposed' else None, lc.last_seen_date)), default=None)
        rows.append({'what': lc.name or '', 'kind': 'finding', 'id': lc.pk, 'host': lc.subdomain_name or '', 'port': lc.port, 'outcome': outcome, 'label': label, 'css': css,
                     'when': when, 'who': lc.disposition_by.username if decided and lc.disposition_by else '', 'reason': lc.disposition_reason if decided else '',
                     'until': lc.review_date if decided else None})
    for x in expositions.dress(list(data.exposures(project).exclude(pk__in=data.exposures_todo(project).values('pk')))):
        rows.append({'what': x.name, 'kind': 'exposition', 'id': x.pk, 'host': x.host, 'port': x.port, 'outcome': 'accepted' if x.active else 'fixed',
                     'label': x.answer if x.active else x.label, 'css': '' if x.active else x.css, 'when': x.decided_at if x.active else x.closed_at,
                     'who': x.decided_by_name if x.active else '', 'reason': x.reason if x.active else '', 'until': x.review_date if x.active else None})
    if q:
        rows = [r for r in rows if q in f'{r["what"]} {r["host"]} {r["reason"]}'.lower()]
    numbers = {k: sum(r['outcome'] == k for r in rows) if k else len(rows) for k, _label in OUTCOMES}
    if wanted in numbers and wanted:
        rows = [r for r in rows if r['outcome'] == wanted]
    rows.sort(key=lambda r: (r['when'] is None, -(r['when'].timestamp() if r['when'] else 0), r['what']))
    return show(request, 'settled.html', {'page': paginate(request, rows), 'total': len(rows), 'outcomes': [(k, label, numbers[k]) for k, label in OUTCOMES], 'wanted': wanted}, 'findings')


# ---------------------------------------------------------- certificates, ports

@screen()
def certificates(request, project):
    from reNgine.asm.exposures import problem_of
    refresh(project)
    q, now = (request.GET.get('q') or '').strip().lower(), timezone.now()
    rows = stats.certificates(project)
    known = {x.facts.get('fingerprint'): x.pk for x in data.exposures(project).filter(kind='certificate') if x.active}
    for c in rows:
        c.days, c.problem, c.exposure = (c.not_after - now).days, problem_of(c, now), known.get(c.fingerprint)
        c.more = len(c.hosts) - 1
    numbers = {'': len(rows), 'past': sum(c.days < 0 for c in rows), '30': sum(0 <= c.days < 30 for c in rows), 'other': sum(c.problem in ('self_signed', 'mismatched') for c in rows)}
    left = request.GET.get('left') if request.GET.get('left') in numbers else ''
    tests = {'past': lambda c: c.days < 0, '30': lambda c: 0 <= c.days < 30, 'other': lambda c: c.problem in ('self_signed', 'mismatched')}
    rows = [c for c in rows if (not left or tests[left](c)) and (not q or q in ' '.join((*c.hosts, c.subject or '', c.issuer or '')).lower())]
    return show(request, 'certificates.html', {
        'page': paginate(request, rows), 'total': len(rows), 'left': left, 'ends': stats.expirations(project),
        'picks': [('', 'Tous', numbers['']), ('past', 'Expirés', numbers['past']), ('30', 'Moins de 30 jours', numbers['30']), ('other', 'Autre défaut', numbers['other'])]}, 'assets')


@screen()
def ports(request, project):
    """One line per port number: what it is, on how many addresses, since when."""
    from reNgine.asm.exposures import SENSITIVE
    from startScan.models import AssetPort
    mine = AssetPort.objects.filter(asset__domain__project=project)
    rows = list(mine.filter(closed_at=None).order_by().values('number').annotate(n=Count('asset__name', distinct=True), first=Min('first_seen')).order_by('number'))
    names = {}
    for number_, name in mine.filter(closed_at=None).order_by('asset__name').values_list('number', 'asset__name').distinct():
        names.setdefault(number_, []).append(name)
    for r in rows:
        r['family'], r['service'], r['names'] = SENSITIVE.get(r['number'], ''), data.SERVICE.get(r['number'], ''), names[r['number']][:4]
        r['more'] = r['n'] - len(r['names'])
    total, risky = len(rows), sum(bool(r['family']) for r in rows)
    if request.GET.get('only') == 'sensitive':
        rows = [r for r in rows if r['family']]
    rows.sort(key=lambda r: (not r['family'], -r['n'], r['number']))
    closed = mine.exclude(closed_at=None).filter(closed_at__gt=timezone.now() - timedelta(days=90)).select_related('asset').order_by('-closed_at')[:30]
    for p in closed:
        p.service = data.SERVICE.get(p.number, '')
    ids = {h.name: h.pk for h in data.hosts(project).filter(name__in={p.asset.name for p in closed})} if closed else {}
    for p in closed:
        p.host_id = ids.get(p.asset.name)
    return show(request, 'ports.html', {'rows': rows, 'total': total, 'risky': risky, 'closed': closed, 'only': request.GET.get('only')}, 'assets')
