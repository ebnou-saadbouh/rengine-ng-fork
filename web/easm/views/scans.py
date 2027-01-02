import re
from collections import defaultdict
from datetime import timedelta

from django.contrib import messages
from django.db.models import Count
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone

from easm import actions, ai, data
from easm.base import RESULTS, SCAN, go, language, number, paginate, screen, show
from easm.i18n import _, counted
from easm.templatetags.easm import lasted

NAME = r'(\*\.)?[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)+'
HOW = (('now', 'Tout de suite'), ('week', 'Chaque semaine'), ('month', 'Chaque mois'), ('once', 'Une seule fois, plus tard'))

def _lines(text):
    return list(dict.fromkeys(x.strip() for x in (text or '').replace(',', '\n').splitlines() if x.strip()))


def _with_changes(rows):
    """Add to each scan what it changed in the register."""
    found = data.scan_changes([s.id for s in rows])
    silent = data.silent(rows)
    for scan in rows:
        scan.silent = scan.id in silent
        c = found.get(scan.id, {})
        scan.changes = [(n, one, many) for n, one, many in (
            (c.get('new', 0), '{n} nouvelle', '{n} nouvelles'), (c.get('reappeared', 0), '{n} réapparue', '{n} réapparues'),
            (c.get('fixed', 0), '{n} corrigée', '{n} corrigées'),
            (c.get('not_exposed', 0), '{n} plus exposée', '{n} plus exposées')) if n]
    return rows


def _usual(project, engine):
    """How long this kind of scan took lately on this project, in words."""
    ends = [x for x in data.scans(project).filter(scan_type=engine, scan_status=2).values_list('start_scan_date', 'stop_scan_date')[:5] if all(x)] if engine else []
    return lasted(timezone.now() - sum((stop - start for start, stop in ends), timedelta()) / len(ends)) if ends else ''


@screen(act=SCAN)
def launch(request, project):
    from reNgine.asm.monitoring import get_known_subdomains
    from scanEngine.models import EngineType
    from startScan.models import ScopePolicy
    from targetApp.models import Domain, Organization
    engines = list(EngineType.objects.order_by('engine_name'))
    known = next((e for e in engines if e.engine_name.strip().lower() == data.MONITOR.lower()), None)
    complete = actions.complete_engine()
    domains = list(Domain.objects.filter(project=project).order_by('name'))
    if request.method == 'POST':
        return _start(request, project, engines, domains, {'all': complete, 'known': known})
    picked = {number(x) for x in request.GET.getlist('domain')}
    if group := number(request.GET.get('group')):
        picked |= set(Organization.objects.filter(project=project, id=group).values_list('domains', flat=True))
    for d in domains:
        d.known = len(get_known_subdomains(d.id))
        d.on = d.id in picked or len(domains) == 1
    kinds = [{'key': key, 'label': label, 'text': text, 'usual': _usual(project, engine)} for key, label, text, engine in (
        ('all', 'Tout regarder', 'Cherche ce qui est nouveau, revérifie ce qui est connu et teste les failles.', complete),
        ('known', 'Vérifier le connu', 'Revérifie les adresses déjà connues et leurs failles. Ne cherche rien de nouveau.', known)) if engine]
    kinds.append({'key': 'one', 'label': 'Une seule adresse', 'text': 'Pour contrôler une correction, ou regarder une adresse de plus près.', 'usual': ''})
    kind = request.GET.get('kind') or ('other' if number(request.GET.get('engine')) else kinds[0]['key'])
    return show(request, 'scans.html', {
        'kinds': kinds, 'kind': kind, 'domains': domains, 'hows': HOW, 'tomorrow': timezone.localdate() + timedelta(days=1),
        'engines': [{'id': e.id, 'label': _(data.engine_label(e)), 'name': e.engine_name,
                     'tests': [data.TEST[t] for t in e.tasks if t in data.TEST]} for e in engines
                    if e not in (complete, known) and not e.engine_name.lower().startswith('subscan')],
        'groups': [{'name': g.name, 'ids': ' '.join(str(i) for i in g.domains.values_list('id', flat=True))}
                   for g in Organization.objects.filter(project=project).order_by('name')],
        'recent': _with_changes(list(data.scans(project)[:5])),
        'running': [_live(s) for s in data.scans(project).filter(scan_status__in=data.IN_PROGRESS).prefetch_related('scanactivity_set')],
        'strict': ScopePolicy.objects.filter(project=project, strict_mode=True).exists(),
        'chosen': request.GET.get('engine') or '', 'how': request.GET.get('how') if request.GET.get('how') in dict(HOW) else 'now',
        'names': data.hosts(project).filter(data.UP).order_by('name').values_list('name', flat=True)[:1500],
        'tests': [(k, label) for k, label, _name in actions.ONE_ADDRESS],
    }, 'scans')


def _live(scan):
    scan.done, scan.total, scan.percent, scan.step = data.progress(scan)
    return scan


def _one_address(request, project):
    """The third choice: tests on one address of the inventory."""
    name = (request.POST.get('address') or '').strip().lower()
    host = data.hosts(project).filter(name=name).select_related('target_domain').first()
    if host is None:
        messages.error(request, _('Cette adresse n’est pas dans l’inventaire. Choisissez-en une dans la liste.'))
        return go(project, 'scans', query='?kind=one')
    started, why = actions.test_address(host, request.POST.getlist('test'))
    if started:
        messages.success(request, counted(started, '{n} test lancé sur cette adresse.', '{n} tests lancés sur cette adresse.'))
        return go(project, 'asset', host.id, query='#tests')
    messages.error(request, _(why or 'Choisissez au moins un test.'))
    return go(project, 'scans', query='?kind=one')


def _start(request, project, engines, domains, usual):
    from reNgine.asm.scope import is_scan_allowed
    back, kind = go(project, 'scans'), request.POST.get('kind', 'other')
    if kind == 'one':
        return _one_address(request, project)
    engine = usual.get(kind) or next((e for e in engines if e.id == number(request.POST.get('engine'))), None)
    ids = {number(x) for x in request.POST.getlist('domain')}
    chosen = [d for d in domains if d.id in ids]
    how = request.POST.get('how', 'now')
    imported, excluded = _lines(request.POST.get('imported')), _lines(request.POST.get('excluded'))
    path = (request.POST.get('path') or '').strip()
    # These texts end up in the commands of the scanning tools: only plain names pass.
    wrong = [x for x in imported if not re.fullmatch(NAME, x)] + [x for x in excluded if not re.fullmatch(NAME, x)]
    if path and not re.fullmatch(r'/[\w\-./~%]*', path):
        wrong.append(path)
    if wrong:
        messages.error(request, _('Forme non reconnue : {name}.', name=', '.join(wrong)[:200]))
        return back
    if engine is None or not chosen:
        messages.error(request, _('Choisissez un scan et au moins un domaine.'))
        return back
    refused = [d.name for d in chosen if not is_scan_allowed(d)[0]]
    chosen = [d for d in chosen if d.name not in refused]
    if refused:
        messages.error(request, _('Hors du périmètre autorisé, non lancé : {names}.', names=', '.join(refused)))
        if not chosen:
            return back
    if how == 'now':
        for domain in chosen:
            scan = actions.start_scan(domain, engine, request.user, imported, excluded, path)
        if len(chosen) == 1:
            messages.success(request, _('Scan lancé.'))
            return go(project, 'scan', scan.id)
        messages.success(request, _('{n} scans lancés.', n=len(chosen)))
        return go(project, 'history')
    at = actions.parse_moment(request.POST.get('date'), request.POST.get('time'))
    if how not in dict(HOW) or at is None or (how == 'once' and at <= timezone.now()):
        messages.error(request, _('La date ou l’heure n’est pas valide.'))
        return back
    for domain in chosen:
        actions.plan_scan(domain, engine, request.user, how, at, imported, excluded)
    messages.success(request, counted(len(chosen), '{n} scan programmé.', '{n} scans programmés.'))
    return go(project, 'planned')


@screen(act=RESULTS)
def history(request, project):
    from startScan.models import SubScan
    if request.method == 'POST':
        rows = list(data.scans(project).filter(id__in=[number(x) for x in request.POST.getlist('id')]))
        done = [s for s in rows if s.scan_status not in data.IN_PROGRESS]
        for scan in done:
            actions.delete_scan(scan)
        if len(done) < len(rows):
            messages.warning(request, _('Un scan en cours doit d’abord être arrêté.'))
        if done:
            messages.success(request, counted(
                len(done), '{n} scan supprimé. Le registre des failles garde sa mémoire.', '{n} scans supprimés. Le registre des failles garde sa mémoire.'))
        return go(project, 'history')
    from targetApp.models import Domain
    rows = data.scans(project)
    if domain := number(request.GET.get('domain')):
        rows = rows.filter(domain_id=domain)
    if request.GET.get('state') in ('-1', '0', '1', '2', '3'):
        rows = rows.filter(scan_status=int(request.GET['state']))
    page = paginate(request, rows, 30)
    _with_changes(page.object_list)
    singles = (SubScan.objects.filter(scan_history__domain__project=project)
               .select_related('subdomain', 'engine', 'scan_history').order_by('-start_scan_date')[:30])
    return show(request, 'history.html', {
        'page': page, 'total': page.paginator.count, 'domains': Domain.objects.filter(project=project).order_by('name'),
        'states': [(k, v[0] if k else 'Échoué ou incomplet') for k, v in data.SCAN_STATE.items()], 'singles': singles, 'tests': data.TEST,
        'state': data_state(project),
    }, 'scans')


def data_state(project):
    """Same text as the live answer: the page reloads when it changes."""
    from startScan.models import SubScan
    ids = data.scans(project).filter(scan_status__in=data.IN_PROGRESS).values_list('id', flat=True)
    single = SubScan.objects.filter(scan_history__domain__project=project, status__in=data.IN_PROGRESS).count()
    return f"{'-'.join(str(i) for i in ids)}/{single}"


@screen()
def scan(request, project, scan_id):
    from startScan.models import Command, Subdomain, Vulnerability
    from reNgine.asm.twins import without_twins
    row = get_object_or_404(data.scans(project).prefetch_related('scanactivity_set'), pk=scan_id)
    _live(row)
    stages = data.steps(row)
    activities = sorted(data.own_activities(row), key=lambda a: a.time)
    for stage in stages:  # the time of a step is the one of its end: it began when the one before ended
        before = [x['time'] for x in stages if x['time'] and stage['time'] and x['time'] < stage['time']]
        stage['begin'] = max(before, default=row.start_scan_date)
    failed = [a for a in activities if a.status == 0]
    for a in failed:
        a.label = data.STEP.get(a.name) or data.DETAIL_STEP.get(a.name) or data.HIDDEN_STEP.get(a.name) or a.title
    failed = list({(a.label, a.error_message): a for a in failed}.values())  # Nuclei runs once per severity
    commands = Command.objects.filter(scan_history=row).order_by('time')
    vulns = Vulnerability.objects.filter(scan_history=row)
    subs = Subdomain.objects.filter(scan_history=row)
    before = data.scans(project).filter(domain=row.domain, scan_status=2, start_scan_date__lt=row.start_scan_date).first()
    changed = defaultdict(list)
    from reNgine.asm.lifecycle import changes_for_scan
    for kind, lcs in changes_for_scan(row.id).items():
        for lc in lcs:
            changed[kind].append(lc)
    names = set(subs.values_list('name', flat=True))
    old = set(Subdomain.objects.filter(target_domain=row.domain, scan_history_id__lt=row.id).values_list('name', flat=True))
    last = set(before.subdomain_set.values_list('name', flat=True)) if before and names and row.scan_status == 2 else set()
    tested = list(subs.order_by('name').prefetch_related('ip_addresses__ports')[:300])
    for host in tested:
        host.ports = data.ports_of(host)
    return show(request, 'scan.html', {
        'tested': tested, 'gone': sorted(last - names)[:30],
        'results': vulns.values('name', 'severity').annotate(n=Count('subdomain', distinct=True)).order_by('-severity', '-n', 'name')[:200],
        's': row, 'stages': stages, 'failed': failed, 'commands': commands.count(),
        'bad_commands': commands.exclude(return_code=0).exclude(return_code=None).count(),
        'changes': [{'label': data.STATUS[k][0], 'css': data.STATUS[k][1], 'rows': v[:20], 'more': max(0, len(v) - 20), 'kind': k}
                    for k, v in ((k, changed.get(k)) for k in ('new', 'reappeared', 'fixed', 'not_exposed')) if v],
        'silent': row.id in data.silent([row]), 'hosts': len(names), 'answered': subs.filter(http_status__gt=0).count(),
        'new_hosts': sorted(names - old)[:30] if old else [], 'pages': row.endpoint_set.count(),
        'by_severity': [(data.SEVERITY[k], n) for k, n in
                        vulns.order_by('-severity').values_list('severity').annotate(n=Count('id'))],
        'findings': vulns.count(), 'seen': len(without_twins(list(data.every(project).filter(events__scan=row, events__kind='seen').distinct()))),
        'before': before, 'busy': row.scan_status in data.IN_PROGRESS, 'state': data_state(project),
        'tests': [data.TEST[t] for t in (row.tasks or []) if t in data.TEST],
        'singles': row.subscan_set.select_related('subdomain', 'engine').order_by('-start_scan_date')[:20], 'test_names': data.TEST,
        'ai': ai.text_about(project, 'scan', row.id), 'alert': _alert(row),
    }, 'scans')


def _alert(row):
    """What happened to the message sent to the team after this scan, or None."""
    from reNgine.asm.alerting import NAMES
    diff = row.diff_as_current.order_by('-id').first()
    if diff is None or not diff.alert:
        return None
    return {'sent': ', '.join(NAMES.get(x, x) for x in diff.alert.get('sent', ())),
            'failed': ', '.join(f'{NAMES.get(k, k)} ({v})' for k, v in diff.alert.get('failed', {}).items())}


@screen(act=RESULTS)
def summarise(request, project, scan_id):
    """Ask the chosen AI model to sum up this scan."""
    from reNgine.asm.ai import writing
    row = get_object_or_404(data.scans(project), pk=scan_id)
    if request.method == 'POST' and row.diff_as_current.exists():
        writing.ask(project, 'scan', row.id, request.user, language(request), row.domain, row)
        messages.success(request, _('Demande envoyée à l’IA.'))
    return go(project, 'scan', scan_id, query='#resume')


@screen()
def journal(request, project, scan_id):
    """Every command the scan ran, with its output: what to read when a tool fails."""
    from startScan.models import Command
    row = get_object_or_404(data.scans(project), pk=scan_id)
    rows = Command.objects.filter(scan_history=row).order_by('time')
    if request.GET.get('bad'):
        rows = rows.exclude(return_code=0).exclude(return_code=None)
    if q := (request.GET.get('q') or '').strip():
        rows = rows.filter(command__icontains=q)
    page = paginate(request, rows, 40)
    for c in page.object_list:
        c.tool = next((w.rsplit('/', 1)[-1] for w in (c.command or '').split() if w not in ('sudo', 'cat', 'python3', '|')), '?')
        c.extract = (c.output or '')[-6000:]
        c.cut = len(c.output or '') > 6000
    return show(request, 'journal.html', {'s': row, 'page': page, 'total': page.paginator.count}, 'scans')


@screen()
def scan_list(request, project, scan_id):
    """Plain text lists for other tools: addresses, web sites that answer, or pages."""
    from startScan.models import EndPoint, Subdomain
    row, what = get_object_or_404(data.scans(project), pk=scan_id), request.GET.get('what')
    if what not in ('addresses', 'sites', 'pages'):
        raise Http404
    if what == 'addresses':
        lines = Subdomain.objects.filter(scan_history=row).order_by('name').values_list('name', flat=True)
    elif what == 'sites':
        lines = Subdomain.objects.filter(scan_history=row).exclude(http_url=None).exclude(http_url='').order_by('name').values_list('http_url', flat=True)
    else:
        lines = EndPoint.objects.filter(scan_history=row).order_by('http_url').values_list('http_url', flat=True)
    response = HttpResponse('\n'.join(dict.fromkeys(lines)), content_type='text/plain; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="{what}-scan-{row.id}.txt"'
    return response


@screen(act=SCAN)
def stop(request, project, scan_id):
    row = get_object_or_404(data.scans(project), pk=scan_id)
    if request.method == 'POST':
        if row.scan_status in data.IN_PROGRESS:
            actions.stop_scan(row, request.user)
            messages.success(request, _('Scan arrêté. Ce qu’il n’a pas vu n’est jamais compté comme corrigé.'))
        else:
            messages.warning(request, _('Ce scan est déjà terminé.'))
    return go(project, 'scan', scan_id)


@screen(act=RESULTS)
def delete(request, project, scan_id):
    row = get_object_or_404(data.scans(project), pk=scan_id)
    if request.method != 'POST':
        return go(project, 'scan', scan_id)
    if row.scan_status in data.IN_PROGRESS:
        messages.warning(request, _('Un scan en cours doit d’abord être arrêté.'))
        return go(project, 'scan', scan_id)
    actions.delete_scan(row)
    messages.success(request, _('Scan supprimé. Le registre des failles garde sa mémoire.'))
    return go(project, 'history')


@screen(act=RESULTS)
def single(request, project, single_id):
    """Stop or delete a test of one address."""
    from startScan.models import SubScan
    row = get_object_or_404(SubScan, pk=single_id, scan_history__domain__project=project)
    if request.method == 'POST':
        if row.status in data.IN_PROGRESS:
            actions.stop_subscan(row)
            messages.success(request, _('Test arrêté.'))
        else:
            row.delete()
            messages.success(request, _('Test supprimé.'))
    return go(project, 'history', query='#adresses')


@screen(act=SCAN)
def planned(request, project):
    rows = data.planned(project)
    if request.method == 'POST':
        task = next((t for t in rows if t.id == number(request.POST.get('id'))), None)
        do = request.POST.get('do')
        if task is None:
            messages.error(request, _('Ce scan programmé n’existe plus.'))
        elif do == 'delete':
            task.delete()
            messages.success(request, _('Scan programmé supprimé.'))
        elif do == 'toggle':
            task.enabled = not task.enabled
            if task.enabled and task.clocked:  # a past date would never start
                task.enabled = task.clocked.clocked_time > timezone.now()
            task.save()
            messages.success(request, _('Scan programmé activé.') if task.enabled else _('Scan programmé en pause.'))
        elif do == 'run' and task.engine:
            from reNgine.asm.scope import is_scan_allowed
            if is_scan_allowed(task.domain)[0]:
                row = actions.start_scan(task.domain, task.engine, request.user)
                messages.success(request, _('Scan lancé.'))
                return go(project, 'scan', row.id)
            messages.error(request, _('Ce domaine est hors du périmètre autorisé.'))
        return go(project, 'planned')
    from targetApp.models import Domain
    covered = {t.domain_id for t in rows if t.enabled and not t.clocked}
    for task in rows:
        task.words, task.next = data.rhythm(task), data.next_run(task)
    return show(request, 'planned.html', {
        'rows': rows, 'uncovered': Domain.objects.filter(project=project).exclude(id__in=covered).order_by('name'),
    }, 'scans')
