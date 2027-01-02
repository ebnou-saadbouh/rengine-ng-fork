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
from easm import data, story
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


STEPS = {'scope': 'Écrire ce que l’outil a le droit de tester', 'domains': 'Ajouter vos domaines',
         'scans': 'Lancer une première découverte', 'planned': 'Programmer une surveillance chaque jour'}


def _first_steps(project, known):
    """Shown until the project is set up, then never again."""
    from startScan.models import ScopeRule
    from targetApp.models import Domain
    domains = Domain.objects.filter(project=project)
    done = {'scope': ScopeRule.objects.filter(project=project, is_active=True).exists(), 'domains': domains.exists(),
            'scans': known > 0, 'planned': any(t.enabled for t in data.planned(project))}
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
    from reNgine.asm.lifecycle import expire_due_decisions
    from reNgine.asm.threats import state
    from easm.models import CANDIDATE
    expire_due_decisions(domain__project=project)
    todo = data.todo(project)
    tiers = dict(todo.order_by().values('priority_tier').annotate(n=Count('id')).values_list('priority_tier', 'n'))
    most = max(tiers.values(), default=1)
    news, counts = story.news(project)
    hosts = data.hosts(project)
    known = hosts.count()
    waiting = hosts.filter(review=CANDIDATE)
    last = data.scans(project).filter(scan_status=2).first()
    ended = data.scans(project).filter(scan_status__in=(0, 2)).first()
    first = todo.select_related('last_vuln').order_by('priority_tier', '-severity', 'first_seen_date').first()
    exposure = data.exposure(project)
    urgent = sum(n for tier, n in tiers.items() if tier and tier <= 2)
    return show(request, 'today.html', {
        'first': first if first and (first.priority_tier or 9) <= 2 else None,
        'news': news, 'fresh': counts['new'] + counts['reappeared'], 'fixed': counts['fixed'],
        'urgent': urgent, 'others': urgent - 1,
        'tiers': [{'tier': i, 'n': tiers.get(i, 0) + (tiers.get(None, 0) if i == 3 else 0), 'label': data.PRIORITY[i],
                   'width': 100 * tiers.get(i, 0) / most} for i in (1, 2, 3, 4)],
        'to_confirm': data.findings(project).filter(data.TO_CONFIRM & data.UNDECIDED).count(),
        'review_due': data.findings(project).filter(data.ACTIVE & data.UNDECIDED).exclude(review_note='').count(),
        'waiting': waiting.count(), 'newest': list({h.name: h for h in waiting.order_by('first')}.values())[:-5:-1],
        'broken': ended if ended and ended.scan_status == 0 else None,
        'last': last, 'silent': bool(last and data.silent([last])), 'changes': data.scan_changes([last.id]).get(last.id) if last else None,
        'weeks': data.weekly(project), 'exposure': exposure, 'known': exposure['totals']['known'], 'up': exposure['totals']['up'],
        'steps': _first_steps(project, known) if may(request.user, SCAN) else [],
        'threats': state(project),
        'late_scan': bool(last and last.start_scan_date < timezone.now() - timedelta(days=2)),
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


@screen()
def charts(request, project):
    from startScan.models import CveId, CweId, Vulnerability, VulnerabilityTags
    todo = data.todo(project)
    current = Vulnerability.objects.filter(pk__in=todo.values('last_vuln'))
    exposure = data.exposure(project)
    days, fixed = data.time_to_fix(project)
    go = lambda name, query: reverse(f'easm_{name}', args=[project.slug]) + query  # noqa: E731

    def common(model, field):
        rows = model.objects.filter(**{f'{field}__in': current}).annotate(n=Count(field, filter=Q(**{f'{field}__in': current})))
        return [{'label': r.name, 'n': r.n, 'url': go('search', f'?q={r.name}')} for r in rows.order_by('-n', 'name')[:8]]
    exposed = Counter({h['name']: h['waiting'] for h in data.hosts(project).values('name', 'waiting') if h['waiting']})
    severity = dict(todo.order_by().values('severity').annotate(n=Count('id')).values_list('severity', 'n'))
    names = todo.order_by().values('name').annotate(n=Count('id')).order_by('-n', 'name')[:8]
    return show(request, 'charts.html', {
        'weeks': data.weekly(project), 'assets': data.assets_by_week(project),
        'todo_total': todo.count(), 'days': days, 'fixed': fixed, 'exposure': exposure,
        'totals': exposure['totals'],
        'severity': [{'label': data._(data.SEVERITY[s]), 'n': severity[s], 'url': go('findings', f'?severity={s}')}
                     for s in (4, 3, 2, 1, 0, -1) if severity.get(s)],
        'names': [{'label': r['name'], 'n': r['n'], 'url': go('findings', f'?q={r["name"]}')} for r in names],
        'ports': [{**r, 'url': go('assets', f'?port={str(r["label"]).split(",")[0]}')} for r in data.top(exposure['ports'])],
        'tech': [{**r, 'url': go('assets', f'?tech={r["label"]}')} for r in data.top(exposure['tech'])],
        'http': [{**r, 'url': go('assets', f'?http={r["label"]}')} for r in data.top(exposure['http'])],
        'ips': [{**r, 'url': go('assets', f'?q={r["label"]}')} for r in data.top(exposure['ips'])],
        'countries': [{**r, 'iso': r['label']} for r in data.top(exposure['country'])],
        'exposed': [{**r, 'url': go('assets', f'?q={r["label"]}')} for r in data.top(exposed)],
        'cves': common(CveId, 'cve_ids'), 'cwes': common(CweId, 'cwe_ids'), 'tags': common(VulnerabilityTags, 'vuln_tags'),
    }, 'today')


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
