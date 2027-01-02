from collections import Counter
from datetime import timedelta

from django.contrib import messages
from django.core.cache import cache
from django.db.models import Count, Q
from django.http import HttpResponseRedirect
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import timezone

from dashboard.utils import get_current_project
from easm import data, stats
from easm.base import SCAN, as_json, frame, go, language, may, screen, show
from easm.i18n import _, counted
from easm.templatetags.easm import lasted


def door(request):
    """/easm/ : go to the project the user worked on last."""
    if not request.user.is_authenticated:
        return redirect(f"{reverse('login')}?next=/easm/")
    project = get_current_project(request)
    if project is None:
        return redirect('easm_welcome')
    return HttpResponseRedirect(reverse('easm_today', args=[project.slug]))


STEPS = {'scope': 'Écrire ce que l’outil a le droit de tester', 'domains': 'Ajouter vos domaines', 'scans': 'Lancer une première découverte'}


def _first_steps(project, known):
    """Shown until the project is set up, then never again."""
    from startScan.models import ScopeRule
    from targetApp.models import Domain
    done = {'scope': ScopeRule.objects.filter(project=project, is_active=True).exists(),
            'domains': Domain.objects.filter(project=project).exists(), 'scans': known > 0}
    return [] if all(done.values()) else [{'go': k, 'label': STEPS[k], 'done': done[k]} for k in STEPS]


def not_found(request, exception=None):
    """Page of the whole site for an unknown address (handler404)."""
    from django.http import HttpResponse
    from django.template import loader
    from django.utils import translation
    from django.views.defaults import page_not_found
    if not request.path_info.startswith('/easm/'):
        return page_not_found(request, exception)
    with translation.override(language(request)):
        return HttpResponse(loader.get_template('easm/not_found.html').render(frame(request)), status=404)


@screen()
def today(request, project):
    """The overview: every address, what to do first, what changed."""
    from easm import expositions, overview
    from easm.views.exposures import refresh
    from easm.views.scans import data_state
    from reNgine.asm.lifecycle import expire_due_decisions
    from reNgine.asm.threats import state
    from startScan.models import LEAD_WAITING, EndPoint, Lead
    from targetApp.models import Domain
    expire_due_decisions(domain__project=project)
    refresh(project)
    rows = overview.hosts(project)
    if not rows:
        return show(request, 'start.html', {
            'steps': _first_steps(project, 0), 'state': data_state(project),
            'running': data.scans(project).filter(scan_status__in=data.IN_PROGRESS).exists()}, 'today')
    exposures, go_to = expositions.dress(list(data.exposures_todo(project))), _to(project)
    lenses, groups, hidden, size = overview.surface(project, rows, exposures)
    seen, todo = data.exposure(project, rows), data.todo(project)
    severity = dict(todo.order_by().values('severity').annotate(n=Count('id')).values_list('severity', 'n'))
    ends, scans = stats.expirations(project), data.scans(project)
    ended = scans.filter(scan_status__in=(0, 2)).first()
    last = ended if ended and ended.scan_status == 2 else scans.filter(scan_status=2).first()
    plans = sorted(filter(None, (data.next_run(t) for t in data.planned(project))))
    links = {'ports': lambda x: f'?port={x.split(",")[0]}', 'tech': lambda x: f'?tech={x}', 'http': lambda x: f'?http={x}', 'ips': lambda x: f'?q={x}'}
    hit = Counter({h.name: h.waiting for h in rows if h.waiting})
    hit.update(Counter(x.host for x in exposures))
    return show(request, 'today.html', {
        'lenses': lenses, 'groups': groups, 'hidden': hidden, 'size': size, 'first': overview.first_things(project, exposures),
        'leads': Lead.objects.filter(project=project, answer=LEAD_WAITING).count(),
        'domains': Domain.objects.filter(project=project).count(),
        'domains_end': sum(x.kind == 'domain' for x in exposures), 'known': len(rows), 'up': seen['totals']['up'],
        'sites': sum(h.http_status > 0 for h in rows), 'pages': EndPoint.objects.filter(target_domain__project=project).order_by().values('http_url').distinct().count(),
        'todo': todo.count(), 'urgent': todo.filter(priority_tier__lte=2).count(),
        'exposed': len(exposures), 'services': sum(x.kind == 'service' for x in exposures),
        'scans': scans.count(), 'month': scans.filter(start_scan_date__gt=timezone.now() - timedelta(days=30)).count(),
        'weeks': data.weekly(project), 'kev': todo.filter(last_vuln__is_kev=True).count(), 'days': data.average(data.time_to_fix(project))[0],
        'severity': [{'label': _(data.SEVERITY[s]), 'n': severity.get(s, 0), 'url': go_to('findings', f'?severity={s}')} for s in (4, 3, 2, 1)],
        'moves': overview.moves(project, rows), 'countries': [{**r, 'iso': r['label']} for r in data.top(seen['country'], 6)], 'seen': seen,
        'ends': ends, 'soon': sorted((x for x in exposures if x.left is not None), key=lambda x: x.left)[:3],
        'bars': {k: [{**r, 'url': go_to('assets', link(str(r['label'])))} for r in data.top(seen[k], 6)] for k, link in links.items()},
        'hit': [{**r, 'url': go_to('assets', f'?q={r["label"]}')} for r in data.top(hit, 6)],
        'often': overview.frequent(project), 'feed': overview.activity(project),
        'last': last, 'next': plans[0] if plans else None, 'broken': ended if ended and ended.scan_status == 0 else None,
        'silent': bool(last and data.silent([last])), 'threats': state(project),
        'steps': _first_steps(project, len(rows)) if may(request.user, SCAN) else [],
        'to_confirm': data.findings(project).filter(data.TO_CONFIRM & data.UNDECIDED).count(),
        'review_due': data.findings(project).filter(data.ACTIVE & data.UNDECIDED).exclude(review_note='').count(),
    }, 'today')


@screen(act=SCAN)
def threats(request, project):
    """Button: download the KEV list and the EPSS scores, then give the register its new priorities."""
    from reNgine.asm.threats import update_now
    back = go(project, 'platform' if request.POST.get('back') == 'platform' else 'today')
    if request.method != 'POST':
        return back
    if not cache.add('easm-threats', 1, 180):
        messages.error(request, _('Une mise à jour est déjà en cours.'))
        return back
    try:
        done = update_now()
    finally:
        cache.delete('easm-threats')
    kev, (asked, answered) = done['kev'], done['epss']
    if kev:
        messages.success(request, _('Liste KEV à jour : {detail}', detail=counted(kev['total'], '{n} faille', '{n} failles') + ', ' + counted(
            kev['added'], '{n} nouvelle.', '{n} nouvelles.')))
    else:
        messages.error(request, _('La liste KEV n’a pas pu être téléchargée depuis www.cisa.gov. Celle que vous aviez reste utilisée.'))
    if answered < asked:
        messages.error(request, _('Le site des scores EPSS (api.first.org) n’a pas répondu. Les derniers scores connus restent utilisés.'))
    elif asked:
        messages.success(request, counted(asked, 'Score EPSS à jour pour {n} CVE.', 'Scores EPSS à jour pour {n} CVE.'))
    here = [(lc, before) for lc, before in done['changed'] if lc.domain.project_id == project.id]
    if here:
        urgent = [lc for lc, before in here if lc.priority_tier <= 2 < (before or 9)]
        text = counted(len(here), '{n} faille change de priorité.', '{n} failles changent de priorité.')
        if urgent:
            text += ' ' + counted(len(urgent), '{n} devient urgente : {name}.', '{n} deviennent urgentes, dont {name}.', name=urgent[0].name)
        messages.warning(request, text)
    elif kev or answered:
        messages.success(request, _('Aucune faille de ce projet ne change de priorité.'))
    return back


def _to(project):
    return lambda name, query='': reverse(f'easm_{name}', args=[project.slug]) + query


@screen()
def charts(request, project):
    """First group of charts: what has to be fixed, and how fast it is."""
    from reNgine.asm.threats import state
    from startScan.models import CveId, CweId, Vulnerability, VulnerabilityTags
    todo, go_to = data.todo(project), _to(project)
    current = Vulnerability.objects.filter(pk__in=todo.values('last_vuln'))
    times = data.time_to_fix(project)
    days, fixed = data.average(times)

    def common(model, field):
        rows = model.objects.filter(**{f'{field}__in': current}).annotate(n=Count(field, filter=Q(**{f'{field}__in': current})))
        return [{'label': r.name, 'n': r.n, 'url': go_to('search', f'?q={r.name}')} for r in rows.order_by('-n', 'name')[:8]]
    severity = dict(todo.order_by().values('severity').annotate(n=Count('id')).values_list('severity', 'n'))
    names = todo.order_by().values('name').annotate(n=Count('id')).order_by('-n', 'name')[:8]
    weeks, kev = data.weekly(project), stats.exploited(project)
    mean = {tier: sum(days) / len(days) for tier, days in times.items()}
    return show(request, 'charts.html', {
        'weeks': weeks, 'todo_total': todo.count(), 'urgent': todo.filter(priority_tier__lte=2).count(),
        'days': days, 'fixed': fixed, 'month': sum(w['fixed'] for w in weeks[-4:]),
        'kev': kev, 'kev_date': state(project)['kev_date'], 'ages': stats.ages(project),
        'speed': [{'label': f'P{tier} · {_(data.PRIORITY[tier])}', 'n': mean[tier], 'color': f'var(--c{1 if tier <= 2 else 2})',
                   'text': _('{a} j ({b})', a=f'{mean[tier]:.0f}' if mean[tier] >= 1 else '< 1', b=len(times[tier]))} for tier in sorted(times)],
        'severity': [{'label': _(data.SEVERITY[s]), 'n': severity[s], 'url': go_to('findings', f'?severity={s}')}
                     for s in (4, 3, 2, 1, 0, -1) if severity.get(s)],
        'names': [{'label': r['name'], 'n': r['n'], 'url': go_to('findings', f'?q={r["name"]}')} for r in names],
        'cves': common(CveId, 'cve_ids'), 'cwes': common(CweId, 'cwe_ids'), 'tags': common(VulnerabilityTags, 'vuln_tags'),
    }, 'today')


@screen()
def exposure(request, project):
    """Second group: what anyone can see of us from the Internet."""
    found, go_to = data.exposure(project), _to(project)
    days = 30 if request.GET.get('days') == '30' else 7
    services, touched = stats.sensitive(data.hosts(project).prefetch_related('ip_addresses__ports'))
    exposed = Counter({h['name']: h['waiting'] for h in data.hosts(project).values('name', 'waiting') if h['waiting']})
    links = {'ports': lambda x: f'?port={x.split(",")[0]}', 'tech': lambda x: f'?tech={x}', 'http': lambda x: f'?http={x}', 'ips': lambda x: f'?q={x}'}
    return show(request, 'exposure.html', {
        'assets': data.assets_by_week(project), 'totals': found['totals'], 'exposure': found, 'different': {k: len(v) for k, v in found.items()},
        'days': days, 'moves': stats.moves(project, days), 'ends': stats.expirations(project), 'touched': touched,
        'services': [{'label': f'{s["name"]}, {s["port"]}', 'sub': _(s['family']), 'n': s['n'], 'url': go_to('assets', f'?port={s["port"]}')} for s in services],
        'countries': [{**r, 'iso': r['label']} for r in data.top(found['country'])],
        'exposed': [{**r, 'url': go_to('assets', f'?q={r["label"]}')} for r in data.top(exposed)],
        **{kind: [{**r, 'url': go_to('assets', link(str(r['label'])))} for r in data.top(found[kind])] for kind, link in links.items()},
    }, 'today')


@screen()
def watch(request, project):
    """Third group: is the watch itself working?"""
    from startScan.models import EndPoint, SubScan
    from targetApp.models import Domain
    tested, go_to, month = stats.coverage(project), _to(project), timezone.now() - timedelta(days=30)
    scans = data.scans(project)
    week, total = len(tested['7']), sum(map(len, tested.values()))
    color = {'7': 'var(--c2)', '30': 'var(--c4)', 'old': 'var(--c1)', 'never': 'var(--c1)'}
    planned = [t for t in data.planned(project) if t.enabled]
    for task in planned:
        task.when = data.next_run(task)
    planned.sort(key=lambda t: (t.when is None, t.when))
    return show(request, 'watch.html', {
        'domains': Domain.objects.filter(project=project).count(), 'week': week, 'total': total,
        'percent': round(100 * week / total) if total else 0, 'ports_only': data.hosts(project).filter(data.UP).exclude(http_status__gt=0).count(), 'weeks': stats.scans_by_week(project),
        'scans': scans.filter(start_scan_date__gt=month).count(),
        'singles': SubScan.objects.filter(scan_history__domain__project=project, start_scan_date__gt=month).count(),
        'pages': EndPoint.objects.filter(target_domain__project=project).order_by().values('http_url').distinct().count(),
        'tested': [{'label': _(TESTED[k]), 'n': len(tested[k]), 'color': color[k]} for k in stats.TESTED if tested[k]],
        'late': tested['never'] + tested['old'] + tested['30'], 'all_url': go_to('assets', '?only=untested'),
        'planned': planned,
    }, 'today')


TESTED = {'7': 'Moins de 7 jours', '30': '7 à 30 jours', 'old': 'Plus de 30 jours', 'never': 'Jamais'}


@screen()
def live(request, project):
    """Small answer read every few seconds by the pages, while a scan runs."""
    from startScan.models import SubScan
    running = []
    for scan in data.scans(project).filter(scan_status__in=data.IN_PROGRESS).prefetch_related('scanactivity_set'):
        done, total, percent, step = data.progress(scan)
        running.append({'id': scan.id, 'mark': f'{scan.scan_status}/{done}', 'percent': percent, 'step': data._(step),
                        'count': counted(done, '{n} étape sur {b}', '{n} étapes sur {b}', b=total),
                        'since': lasted(scan.start_scan_date)})
    single = SubScan.objects.filter(scan_history__domain__project=project, status__in=data.IN_PROGRESS).count()
    summary = data.live_summary(project)
    return as_json({**summary, 'scans': running, 'state': f"{'-'.join(str(s['id']) for s in running)}/{single}"})
