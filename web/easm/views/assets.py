import csv
from collections import OrderedDict, defaultdict
from datetime import timedelta

from django.contrib import messages
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone

from easm import actions, ai, data, stats
from easm.base import RESULTS, SCAN, TARGETS, go, language, may, number, paginate, screen, show
from easm.i18n import _, counted
from easm.models import CANDIDATE, STATE_CHOICES, AssetNote
from easm.views.findings import _safe

SORTS = {'risk': ('worst', '-waiting', 'name'), 'name': ('name',), 'new': ('-first', 'name'), 'code': ('http_status', 'name')}



def _filtered(request, project):
    rows = data.hosts(project)
    get = request.GET
    q = (get.get('q') or '').strip()
    if q:
        rows = rows.filter(Q(name__icontains=q) | Q(page_title__icontains=q) | Q(cname__icontains=q)
                           | Q(pk__in=_having(project, ip_addresses__address__startswith=q))
                           | Q(pk__in=_having(project, technologies__name__icontains=q)))
    if get.get('state') == 'up':
        rows = rows.filter(data.UP)
    elif get.get('state') == 'down':
        rows = rows.exclude(data.UP)
    if get.get('review') in dict(STATE_CHOICES):
        rows = rows.filter(review=get['review'])
    if domain := number(get.get('domain')):
        rows = rows.filter(target_domain_id=domain)
    if port := number(get.get('port')):
        rows = rows.filter(pk__in=_having(project, ip_addresses__ports__number=port))
    if get.get('tech'):
        rows = rows.filter(pk__in=_having(project, technologies__name__istartswith=get['tech']))
    if number(get.get('http')):
        rows = rows.filter(http_status=number(get['http']))
    if get.get('team'):
        rows = rows.filter(team=get['team'])
    if get.get('only') == 'watch':
        rows = rows.filter(data.interesting() | Q(is_important=True))
    elif get.get('only') == 'risk':
        rows = rows.filter(waiting__gt=0)
    elif get.get('only') in stats.ONLY:
        rows = stats.only(project, rows, get['only'])
    from django.db.models import F
    order = SORTS.get(get.get('sort'), SORTS['risk'])
    return rows.order_by(*(F('worst').asc(nulls_last=True) if o == 'worst' else o for o in order))


def _having(project, **conditions):
    from startScan.models import Subdomain
    return Subdomain.objects.filter(target_domain__project=project, **conditions).order_by().values('pk')


def _names(request, project):
    """Rows ticked in the list, restricted to the project."""
    from startScan.models import Subdomain
    ids = [number(x) for x in request.POST.getlist('id')]
    return list(Subdomain.objects.filter(target_domain__project=project, id__in=[i for i in ids if i]))


def _remember(request, project, names, state=None, team=None, note=None):
    for name in names:
        row, _x = AssetNote.objects.get_or_create(project=project, name=name)
        if state:
            row.state = state
        if team is not None:
            row.team = team.strip()[:120]
        if note is not None:
            row.note = note.strip()
        row.updated_by, row.updated_by_name = request.user, request.user.username
        row.save()


def _forget(project, rows):
    """Remove addresses from the inventory: every past row of each of them."""
    from reNgine.asm.inventory import forget
    names = {(r.target_domain_id, r.name) for r in rows}
    for domain, name in names:
        forget(domain, name)
    AssetNote.objects.filter(project=project, name__in=[n for _d, n in names]).delete()
    return len(names)


@screen(act=TARGETS)
def assets(request, project):
    from targetApp.models import Domain
    if request.method == 'POST':
        rows = _names(request, project)
        do = request.POST.get('do')
        back = go(project, 'assets', query=f'?{request.GET.urlencode()}' if request.GET else '')
        if not rows:
            messages.error(request, _('Aucune adresse sélectionnée.'))
        elif do == 'state' and request.POST.get('state') in dict(STATE_CHOICES):
            _remember(request, project, {r.name for r in rows}, state=request.POST['state'],
                      team=request.POST.get('team') or None)
            messages.success(request, counted(len(rows), '{n} adresse mise à jour.', '{n} adresses mises à jour.'))
        elif do == 'delete' and may(request.user, RESULTS):
            messages.success(request, counted(
                _forget(project, rows), '{n} adresse retirée de l’inventaire.', '{n} adresses retirées de l’inventaire.'))
        elif do == 'test' and may(request.user, SCAN):
            _test_all(request, rows, request.POST.getlist('test'))
        elif do == 'file':
            return _csv(project, data.hosts(project).filter(id__in=[r.id for r in rows]).order_by('name'))
        return back
    rows = _filtered(request, project)
    page = paginate(request, rows.select_related('target_domain').prefetch_related(
        'ip_addresses__ports', 'technologies'))
    recent = timezone.now() - timedelta(days=7)
    for h in page.object_list:
        h.ports = data.ports_of(h)
        h.label, h.fresh = dict(STATE_CHOICES)[h.review], bool(h.first and h.first > recent and h.review == CANDIDATE)
    everything = data.hosts(project)
    return show(request, 'assets.html', {
        'page': page, 'total': page.paginator.count, 'known': everything.count(),
        'domains': Domain.objects.filter(project=project).order_by('name'), 'states': STATE_CHOICES, 'only': stats.ONLY.items(),
        'offer': [(k, label) for k, label, _name in actions.ONE_ADDRESS],
        'teams': AssetNote.objects.filter(project=project).exclude(team='').order_by('team').values_list('team', flat=True).distinct(),
        'waiting': everything.filter(review=CANDIDATE).count(),
    }, 'assets')


def _test_all(request, rows, tests):
    """The same tests on every selected address, one background job each."""
    if len(rows) > 50:
        messages.error(request, _('50 adresses au plus à la fois. Pour davantage, lancez un scan.'))
        return
    started, refused = 0, ''
    for host in rows:
        n, why = actions.test_address(host, tests)
        started, refused = started + n, why or refused
    if started:
        messages.success(request, counted(started, '{n} test lancé.', '{n} tests lancés.'))
    if refused:
        messages.warning(request, _(refused))
    elif not started:
        messages.error(request, _('Choisissez au moins un test.'))


@screen()
def export(request, project):
    return _csv(project, _filtered(request, project))


def _csv(project, rows):
    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="adresses-{project.slug}-{timezone.localdate():%Y-%m-%d}.csv"'
    response.write('\ufeff')
    out = csv.writer(response, delimiter=';')
    out.writerow([_(x) for x in ('Adresse', 'Domaine', 'Statut', 'Équipe', 'IP', 'Ports', 'Code HTTP', 'Titre', 'Technologies',
                                 'Failles à traiter', 'Première vue', 'Dernière réponse')])
    for h in rows.select_related('target_domain').prefetch_related('ip_addresses__ports', 'technologies'):
        out.writerow([_safe(x) for x in (
            h.name, h.target_domain.name, _(dict(STATE_CHOICES)[h.review]), h.team,
            ', '.join(i.address or '' for i in h.ip_addresses.all()), ', '.join(str(p.number) for p in data.ports_of(h)),
            h.http_status or '', h.page_title or '', ', '.join(t.name for t in h.technologies.all()), h.waiting,
            f'{h.first:%Y-%m-%d}' if h.first else '', f'{h.answered:%Y-%m-%d}' if h.answered else '')])
    return response


def _past(host):
    """What changed on this address from one scan to the next, most recent first."""
    from startScan.models import Subdomain
    rows = (Subdomain.objects.filter(target_domain=host.target_domain, name=host.name, scan_history__scan_status=2)
            .select_related('scan_history').prefetch_related('ip_addresses__ports', 'technologies').order_by('id'))
    out, old = [], None
    for row in list(rows)[-60:]:
        now = OrderedDict([
            ('Réponse', str(row.http_status) if row.http_status else '–'),
            ('Titre', (row.page_title or '–')[:120]),
            ('Serveur', row.webserver or '–'),
            ('IP', ', '.join(sorted(i.address or '' for i in row.ip_addresses.all())) or '–'),
            ('Ports', ', '.join(str(p.number) for p in data.ports_of(row)) or '–'),
            ('Technologies', ', '.join(sorted(t.name for t in row.technologies.all())) or '–')])
        if old is None:
            out.append({'when': row.discovered_date, 'scan': row.scan_history_id, 'first': True, 'moves': []})
        else:
            moves = [(k, old[k], v) for k, v in now.items() if v != old[k] and v != '–']
            # "–" often only means that this scan did not look: say it for the answer alone.
            if now['Réponse'] == '–' != old['Réponse']:
                moves.insert(0, ('Réponse', old['Réponse'], '–'))
            if moves:
                out.append({'when': row.discovered_date, 'scan': row.scan_history_id, 'moves': moves})
        old = now if old is None else OrderedDict((k, v if v != '–' or k == 'Réponse' else old[k]) for k, v in now.items())
    return out[::-1]


@screen(act=TARGETS)
def asset(request, project, host_id):
    from reNgine.asm import networks
    from startScan.models import EndPoint, SubScan, Subdomain
    any_row = get_object_or_404(Subdomain, pk=host_id, target_domain__project=project)
    host = (data.hosts(project).filter(target_domain=any_row.target_domain, name=any_row.name)
            .select_related('target_domain').prefetch_related('ip_addresses__ports', 'ip_addresses__geo_iso', 'technologies', 'waf').first())
    if request.method == 'POST':
        if request.POST.get('state') in dict(STATE_CHOICES):
            _remember(request, project, [host.name], request.POST['state'], request.POST.get('team') or '', request.POST.get('note') or '')
            Subdomain.objects.filter(target_domain=host.target_domain, name=host.name).update(is_important=bool(request.POST.get('important')))
            messages.success(request, _('Enregistré.'))
        return go(project, 'asset', host.id)
    same_name = Q(subdomain__name=host.name, target_domain=host.target_domain)
    pages = EndPoint.objects.filter(same_name)
    tests = SubScan.objects.filter(subdomain__name=host.name, subdomain__target_domain=host.target_domain).select_related('engine').order_by('-start_scan_date')
    ips = [i for i in host.ip_addresses.all()]
    owners = networks.owners([i.address for i in ips])
    for ip in ips:
        ip.net = owners.get(ip.address)
    neighbours = data.hosts(project).filter(pk__in=_having(project, ip_addresses__in=ips)).exclude(pk=host.pk).order_by('name') if ips else []
    found = {}
    for row in Subdomain.objects.filter(target_domain=host.target_domain, name=host.name).prefetch_related('directories__directory_files').order_by('-id'):
        for folder in row.directories.all():
            for f in folder.directory_files.all():
                found.setdefault(f.url, f)
        if found:
            break
    lcs = data.every(project).filter(subdomain_name=host.name, domain=host.target_domain).exclude(status='fixed').order_by('priority_tier', '-severity')
    return show(request, 'asset.html', {
        'h': host, 'ports': data.ports_of(host), 'ips': ips, 'states': STATE_CHOICES, 'label': dict(STATE_CHOICES)[host.review],
        'note': AssetNote.objects.filter(project=project, name=host.name).first(),
        'findings': [x for x in lcs if not (x.severity == 0 and (x.priority_tier or 3) >= 3)],
        'infos': [x for x in lcs if x.severity == 0 and (x.priority_tier or 3) >= 3],
        'fixed': data.every(project).filter(subdomain_name=host.name, domain=host.target_domain, status='fixed').count(),
        'shot': pages.exclude(screenshot_path=None).exclude(screenshot_path='').order_by('-id').first(),
        'pages': pages.values('http_url').distinct().count(), 'files': sorted(found.values(), key=lambda f: (f.http_status, f.url or ''))[:60],
        'past': _past(host)[:30], 'tests': tests[:8], 'test_names': data.TEST,
        'offer': [(k, label) for k, label, _e in actions.ONE_ADDRESS], 'neighbours': neighbours[:20],
        'certificates': [c for c in stats.certificates(project) if c.subdomain.target_domain_id == host.target_domain_id and host.name in c.hosts],
        'busy': tests.filter(status__in=data.IN_PROGRESS).exists(), 'can_important': True,
        'poll_state': _state(project), 'ai': ai.text_about(project, 'address', host.name),
    }, 'assets')


def _state(project):
    from easm.views.scans import data_state
    return data_state(project)


@screen(act=SCAN)
def test(request, project, host_id):
    """Start one or several tests on this address only."""
    from startScan.models import Subdomain
    host = get_object_or_404(Subdomain.objects.select_related('target_domain'), pk=host_id, target_domain__project=project)
    if request.method == 'POST':
        started, why = actions.test_address(host, request.POST.getlist('test'))
        if started:
            messages.success(request, counted(started, '{n} test lancé sur cette adresse.', '{n} tests lancés sur cette adresse.'))
        if why:
            messages.error(request, _(why))
        elif not started:
            messages.error(request, _('Choisissez au moins un test.'))
    return go(project, 'asset', host_id, query='#tests')


@screen(act=SCAN)
def advise(request, project, host_id):
    """Ask the chosen AI model what to secure first on this address."""
    from reNgine.asm.ai import writing
    from startScan.models import Subdomain
    host = get_object_or_404(Subdomain, pk=host_id, target_domain__project=project)
    if request.method == 'POST':
        writing.ask(project, 'address', host.name, request.user, language(request), host.target_domain)
        messages.success(request, _('Demande envoyée à l’IA.'))
    return go(project, 'asset', host_id, query='#conseils')


@screen(act=RESULTS)
def forget(request, project, host_id):
    from startScan.models import Subdomain
    host = get_object_or_404(Subdomain, pk=host_id, target_domain__project=project)
    if request.method != 'POST':
        return go(project, 'asset', host_id)
    _forget(project, [host])
    messages.success(request, _('Adresse retirée de l’inventaire.'))
    return go(project, 'assets')


# ---------------------------------------------------------------- map and pictures

@screen()
def chart(request, project):
    """The map: domain, addresses, IP addresses, open ports."""
    from targetApp.models import Domain
    domains = Domain.objects.filter(project=project).order_by('name')
    chosen = domains.filter(id=number(request.GET.get('domain')) or 0).first() or domains.annotate(
        n=Count('subdomain')).order_by('-n', 'name').first()
    rows = (data.hosts(project).filter(target_domain=chosen).order_by('name')
            .prefetch_related('ip_addresses__ports')) if chosen else data.hosts(project).none()
    if request.GET.get('state') == 'up':
        rows = rows.filter(data.UP)
    if request.GET.get('only') == 'risk':
        rows = rows.filter(waiting__gt=0)
    total = rows.count()
    hosts = list(rows[:200])
    for h in hosts:
        h.nodes = [{'ip': ip, 'ports': sorted(ip.ports.all(), key=lambda p: p.number)} for ip in h.ip_addresses.all()]
        h.quiet = not (h.http_status or h.has_port)
    return show(request, 'map.html', {'domains': domains, 'chosen': chosen, 'hosts': hosts, 'total': total}, 'assets')


@screen()
def shots(request, project):
    from startScan.models import EndPoint
    rows = (EndPoint.objects.filter(target_domain__project=project).exclude(screenshot_path=None).exclude(screenshot_path=''))
    q = (request.GET.get('q') or '').strip()
    if q:
        rows = rows.filter(Q(http_url__icontains=q) | Q(page_title__icontains=q))
    if number(request.GET.get('http')):
        rows = rows.filter(http_status=number(request.GET['http']))
    rows = rows.order_by('http_url', '-id').distinct('http_url').select_related('subdomain').prefetch_related('techs')
    page = paginate(request, rows, 24)
    codes = (EndPoint.objects.filter(target_domain__project=project).exclude(screenshot_path=None).exclude(screenshot_path='')
             .order_by('http_status').values_list('http_status', flat=True).distinct())
    return show(request, 'shots.html', {'page': page, 'total': page.paginator.count, 'codes': [c for c in codes if c]}, 'assets')


def _pages(request, project):
    from startScan.models import EndPoint
    rows = EndPoint.objects.filter(target_domain__project=project)
    q = (request.GET.get('q') or '').strip()
    if q:
        rows = rows.filter(Q(http_url__icontains=q) | Q(page_title__icontains=q))
    if number(request.GET.get('http')):
        rows = rows.filter(http_status=number(request.GET['http']))
    if domain := number(request.GET.get('domain')):
        rows = rows.filter(target_domain_id=domain)
    if scan := number(request.GET.get('scan')):
        rows = rows.filter(scan_history_id=scan)
    if pattern := request.GET.get('pattern'):
        rows = rows.filter(matched_gf_patterns__icontains=pattern)
    return rows.order_by('http_url', '-id').distinct('http_url')


@screen()
def pages(request, project):
    from startScan.models import DirectoryFile, EndPoint, Subdomain
    from targetApp.models import Domain
    if request.GET.get('format') == 'txt':
        response = HttpResponse('\n'.join(_pages(request, project).values_list('http_url', flat=True)), content_type='text/plain; charset=utf-8')
        response['Content-Disposition'] = f'attachment; filename="pages-{project.slug}.txt"'
        return response
    mine = EndPoint.objects.filter(target_domain__project=project)
    patterns = defaultdict(int)
    for text in mine.exclude(matched_gf_patterns=None).exclude(matched_gf_patterns='').order_by('http_url', '-id').distinct('http_url').values_list('matched_gf_patterns', flat=True):
        for word in text.split(','):
            patterns[word.strip()] += 1
    files = (DirectoryFile.objects.filter(directory_files__directories__in=Subdomain.objects.filter(target_domain__project=project))
             .order_by('url', '-id').distinct('url'))
    page = paginate(request, (files.filter(url__icontains=request.GET.get('q') or '') if request.GET.get('view') == 'files'
                              else _pages(request, project).select_related('subdomain').prefetch_related('techs')), 60)
    for e in page.object_list:
        e.words = [data.PATTERN.get(w.strip(), w.strip()) for w in (getattr(e, 'matched_gf_patterns', '') or '').split(',') if w.strip()]
    return show(request, 'pages.html', {
        'page': page, 'total': page.paginator.count, 'n_pages': mine.values('http_url').distinct().count(), 'n_files': files.count(),
        'patterns': [(k, data.PATTERN.get(k, k), n) for k, n in sorted(patterns.items(), key=lambda x: -x[1])],
        'codes': [c for c in mine.order_by('http_status').values_list('http_status', flat=True).distinct() if c],
        'domains': Domain.objects.filter(project=project).order_by('name'), 'view': request.GET.get('view') or 'pages',
    }, 'assets')


@screen()
def traces(request, project):
    """What anybody can read about the organisation: e-mails, names, documents..."""
    from startScan.models import Dork, Email, Employee, MetaFinderDocument, S3Bucket, ScanHistory
    mine = ScanHistory.objects.filter(domain__project=project)
    dorks = defaultdict(list)
    for d in Dork.objects.filter(dorks__in=mine).order_by('type', 'url').distinct():
        dorks[d.type or '?'].append(d)
    documents = {}
    for doc in MetaFinderDocument.objects.filter(Q(target_domain__project=project) | Q(scan_history__in=mine)).order_by('-id'):
        documents.setdefault(doc.url or doc.doc_name, doc)
    buckets = list(S3Bucket.objects.filter(buckets__in=mine).distinct().order_by('name'))
    for b in buckets:
        b.open_read = b.perm_all_users_read == 1 or b.perm_all_users_full_control == 1
        b.open_write = b.perm_all_users_write == 1 or b.perm_all_users_full_control == 1
    return show(request, 'traces.html', {
        'emails': Email.objects.filter(emails__in=mine).distinct().order_by('address'),
        'employees': Employee.objects.filter(employees__in=mine).distinct().order_by('name'),
        'dorks': dict(dorks), 'n_dorks': sum(map(len, dorks.values())), 'documents': list(documents.values())[:300], 'buckets': buckets,
        'authors': sorted({d.author for d in documents.values() if d.author})[:40],
        'software': sorted({d.producer or d.creator for d in documents.values() if d.producer or d.creator})[:40],
    }, 'assets')


# --------------------------------------------------------------- domains and groups

def _expiry(domain):
    end = getattr(domain.domain_info, 'expires', None)
    return (end, (end - timezone.now()).days) if end else (None, None)


@screen(act=TARGETS)
def domains(request, project):
    from reNgine.asm.scope import is_host_allowed
    from startScan.models import ScopePolicy
    from targetApp.models import Domain, Organization
    if request.method == 'POST':
        return _change_domains(request, project)
    rows = list(Domain.objects.filter(project=project).select_related('domain_info').prefetch_related('domains').order_by('name'))
    hosts = dict(data.hosts(project).order_by().values_list('target_domain').annotate(n=Count('id')))
    todo = dict(data.todo(project).order_by().values_list('domain').annotate(n=Count('id')))
    last = {}
    for s in data.scans(project).filter(scan_status=2):
        last.setdefault(s.domain_id, s)
    watched = {t.domain_id for t in data.planned(project) if t.enabled and not t.clocked}
    for d in rows:
        d.hosts, d.todo, d.last, d.watched = hosts.get(d.id, 0), todo.get(d.id, 0), last.get(d.id), d.id in watched
        d.end, d.days = _expiry(d)
        d.allowed = is_host_allowed(project, d.name)[0]
        d.groups = [g.name for g in d.domains.all()]
    return show(request, 'domains.html', {
        'rows': rows, 'strict': ScopePolicy.objects.filter(project=project, strict_mode=True).exists(),
        'groups': Organization.objects.filter(project=project).prefetch_related('domains').order_by('name'),
        'adding': request.GET.get('add') or not rows, 'prefill': request.GET.get('name', ''),
    }, 'assets')


def _change_domains(request, project):
    from targetApp.models import Domain, Organization
    do, back = request.POST.get('do'), go(project, 'domains')
    if do == 'add':
        text = request.POST.get('names') or ''
        for upload in request.FILES.getlist('file'):
            if upload.size > 2 * 1024 * 1024:
                messages.error(request, _('Ce fichier dépasse 2 Mo.'))
                return back
            # Text or CSV: the first column is the name, as in the former import.
            text += '\n' + '\n'.join(line.split(',')[0] for line in upload.read().decode('utf-8', 'replace').splitlines())
        group, name = None, (request.POST.get('group') or '').strip()[:300]
        if name:
            group = Organization.objects.filter(name=name).first()
            if group and group.project_id != project.id:
                messages.error(request, _('Ce nom de groupe est déjà utilisé par un autre projet.'))
                return back
            group = group or Organization.objects.create(name=name, project=project, insert_date=timezone.now())
        added, refused = actions.add_domains(project, text, (request.POST.get('description') or '').strip(), group)
        if added:
            actions.extend_rhythm(project, request.user)
            messages.success(request, _('Ajouté : {names}.', names=', '.join(added[:20]) + ('…' if len(added) > 20 else '')))
        if refused:
            messages.warning(request, _('Non ajouté : {names}.', names=' ; '.join(f'{n} ({_(why)})' for n, why in refused[:20])))
        if not added and not refused:
            messages.error(request, _('Écrivez au moins un domaine.'))
    elif do == 'delete':
        rows = list(Domain.objects.filter(project=project, id__in=[number(x) for x in request.POST.getlist('id')]))
        if any(data.scans(project).filter(domain=d, scan_status__in=data.IN_PROGRESS).exists() for d in rows):
            messages.error(request, _('Un scan en cours doit d’abord être arrêté.'))
            return back
        for d in rows:
            actions.delete_domain(d)
        messages.success(request, counted(len(rows), '{n} domaine supprimé avec son historique.', '{n} domaines supprimés avec leur historique.'))
    elif do in ('group', 'group_delete'):
        group = Organization.objects.filter(project=project, id=number(request.POST.get('id')) or 0).first()
        if do == 'group_delete':
            if group:
                group.delete()
                messages.success(request, _('Groupe supprimé. Ses domaines restent.'))
            return back
        name = (request.POST.get('name') or '').strip()[:300]
        if not name or Organization.objects.filter(name=name).exclude(pk=group.pk if group else None).exists():
            messages.error(request, _('Ce nom de groupe est vide ou déjà utilisé.'))
            return back
        group = group or Organization(project=project, insert_date=timezone.now())
        group.name, group.description = name, (request.POST.get('description') or '').strip()
        group.save()
        group.domains.set(Domain.objects.filter(project=project, id__in=[number(x) for x in request.POST.getlist('member')]))
        messages.success(request, _('Groupe enregistré.'))
    return back


@screen(act=TARGETS)
def domain(request, project, domain_id):
    from reNgine.asm.scope import is_host_allowed
    from targetApp.models import Domain
    row = get_object_or_404(Domain.objects.select_related('domain_info__registrar', 'domain_info__registrant'), pk=domain_id, project=project)
    back = go(project, 'domain', domain_id)
    if request.method == 'POST':
        if request.POST.get('do') == 'whois':
            from reNgine.tasks import query_whois
            try:
                answer = query_whois.apply_async(args=(row.name, True)).get(timeout=120)
            except Exception:
                answer = {}
            if answer and answer.get('status'):
                messages.success(request, _('Informations du registre mises à jour.'))
            else:
                messages.error(request, _('Le registre n’a pas répondu. Réessayez plus tard ou ajoutez une clé Netlas.'))
        else:
            row.description = (request.POST.get('description') or '').strip()
            row.save(update_fields=['description'])
            messages.success(request, _('Enregistré.'))
        return back
    info = row.domain_info
    hosts = data.hosts(project).filter(target_domain=row)
    records = defaultdict(list)
    for r in (info.dns_records.all() if info else []):
        records[r.type.upper()].append(r.name)
    known = set(Domain.objects.filter(project=project).values_list('name', flat=True))
    related = sorted({r.name for r in [*info.related_domains.all(), *info.related_tlds.all()]} - {row.name}) if info else []
    end, days = _expiry(row)
    return show(request, 'domain.html', {
        'd': row, 'info': info, 'holder': (info.registrant.organization or info.registrant.name) if info and info.registrant else '', 'end': end, 'days': days, 'records': dict(records),
        'servers': [n.name for n in info.name_servers.all()] if info else [],
        'statuses': [n.name for n in info.status.all()] if info else [],
        'old_ips': info.historical_ips.all()[:40] if info else [],
        'related': [{'name': n, 'known': n in known} for n in related[:80]],
        'hosts': hosts.count(), 'up': hosts.filter(data.UP).count(), 'todo': data.todo(project).filter(domain=row).count(),
        'scans': data.scans(project).filter(domain=row)[:6], 'allowed': is_host_allowed(project, row.name),
        'planned': [(data.rhythm(t), t.engine) for t in data.planned(project) if t.domain_id == row.id and t.enabled],
        'groups': row.domains.all(),
    }, 'assets')
