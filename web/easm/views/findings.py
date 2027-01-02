import csv
from datetime import timedelta

from django.contrib import messages
from django.db.models import Case, Count, IntegerField, Max, Min, Q, When
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils import timezone
from django.utils.dateparse import parse_date

from easm import data, stats, story
from easm.base import DECIDE, RESULTS, SCAN, done, go, may, number, paginate, screen, show
from easm.i18n import _, counted, stored
from easm.templatetags.easm import AGE

TABS = (('todo', 'À traiter'), ('urgent', 'Urgentes'), ('kev', 'Liste KEV'), ('new', 'Nouvelles'), ('reappeared', 'Réapparues'), ('to_confirm', 'À confirmer'),
        ('review', 'Décisions à revoir'), ('unofficial', 'Tests non officiels'), ('info', 'Pour information'),
        ('fixed', 'Corrigées'), ('not_exposed', 'Plus exposées'), ('decided', 'Décidées'), ('all', 'Toutes'))
SORTS = {'priority': ('priority_tier', '-severity', '-last_seen_date'), 'recent': ('-first_seen_date',),
         'old': ('first_seen_date',), 'seen': ('-last_seen_date',), 'host': ('subdomain_name', 'port'), 'name': ('name', 'subdomain_name')}
CHOICES = ('remediate', 'risk_accepted', 'false_positive', 'not_ours')


def _unsigned(project):
    from reNgine.asm.recheck import unsigned_tests
    return list(unsigned_tests(data.every(project).filter(recheck_data__source='nuclei')
                               .values_list('recheck_data__template', flat=True).order_by().distinct()))


def _tab(name, unsigned, rows):
    active = data.ACTIVE & data.UNDECIDED
    return {
        'todo': lambda: rows.filter(active).exclude(data.INFO),
        'urgent': lambda: rows.filter(active, priority_tier__lte=2),
        'kev': lambda: rows.filter(active, last_vuln__is_kev=True),
        'info': lambda: rows.filter(active & data.INFO),
        'new': lambda: rows.filter(status='new').exclude(data.INFO),
        'reappeared': lambda: rows.filter(status='reappeared').exclude(data.INFO),
        'to_confirm': lambda: rows.filter(data.TO_CONFIRM & data.UNDECIDED),
        'review': lambda: rows.exclude(review_note=''),
        'unofficial': lambda: rows.filter(active, recheck_data__source='nuclei', recheck_data__template__in=unsigned),
        'fixed': lambda: rows.filter(status='fixed'),
        'not_exposed': lambda: rows.filter(status='not_exposed'),
        'decided': lambda: rows.exclude(disposition='remediate'),
        'all': lambda: rows,
    }[name]()


def _filtered(request, project):
    """Rows asked for by the address of the page: used by the list and the export."""
    from reNgine.asm.twins import one_line_each
    unsigned = _unsigned(project)
    tab = request.GET.get('status', 'todo')
    tab = tab if tab in dict(TABS) else 'todo'
    q, host = (request.GET.get('q') or '').strip(), request.GET.get('host')
    # An IP can be asked for: its rows are then looked at too, and put together after.
    rows = _tab(tab, unsigned, data.every(project) if q or host else data.findings(project))
    if q:
        rows = rows.filter(Q(name__icontains=q) | Q(subdomain_name__icontains=q) | Q(vuln_key__icontains=q)
                           | Q(last_vuln__cve_ids__name__iexact=q)).distinct()
    if request.GET.get('tier') == 'urgent':
        rows = rows.filter(priority_tier__lte=2)
    elif request.GET.get('tier') in ('1', '2', '3', '4'):
        tier = int(request.GET['tier'])
        rows = rows.filter(Q(priority_tier=tier) | (Q(priority_tier=None) if tier == 3 else Q(pk=None)))
    if request.GET.get('severity') in map(str, data.SEVERITY):
        rows = rows.filter(severity=int(request.GET['severity']))
    if request.GET.get('age') in stats.AGES:
        rows = rows.filter(stats.age_filter(request.GET['age']))
    if domain := number(request.GET.get('domain')):
        rows = rows.filter(domain_id=domain)
    if host:
        rows = rows.filter(subdomain_name=host)
    if q or host:
        rows = one_line_each(rows)
    # Closed findings go below the ones still there.
    rows = rows.annotate(closed=Case(When(data.ACTIVE, then=0), default=1, output_field=IntegerField()))
    rows = rows.order_by('closed', *SORTS.get(request.GET.get('sort'), SORTS['priority']), 'id')
    return tab, rows.select_related('domain'), unsigned


@screen(act=DECIDE)
def register(request, project):
    from reNgine.asm.lifecycle import expire_due_decisions
    from reNgine.asm.twins import also_by_ip
    from targetApp.models import Domain
    if request.method == 'POST':
        return _decide(request, project)
    expire_due_decisions(domain__project=project)
    tab, rows, unsigned = _filtered(request, project)
    group, lines = request.GET.get('group'), data.findings(project)
    context = {
        'tab': tab, 'group': group,
        'tabs': [{'key': key, 'label': label, 'n': _tab(key, unsigned, lines).count()} for key, label in TABS],
        'domains': Domain.objects.filter(project=project).order_by('name'),
        'severities': [(4, 'Critique'), (3, 'Élevée'), (2, 'Moyenne'), (1, 'Faible'), (0, 'Information'), (-1, 'Inconnue')],
        'choices': [(c, data.DECISION[c]) for c in CHOICES], 'ages': AGE.items(),
        'default_end': timezone.localdate() + timedelta(days=_acceptance_days()),
        'total': rows.count(),
    }
    if group in ('name', 'host'):
        field = {'name': 'name', 'host': 'subdomain_name'}[group]
        groups = (rows.order_by().values(field).annotate(n=Count('id', distinct=True), tier=Min('priority_tier'), seen=Max('last_seen_date'),
                                                         hosts=Count('subdomain_name', distinct=True), names=Count('name', distinct=True))
                  .order_by('tier', '-n', field))
        page = paginate(request, groups)
        for g in page.object_list:
            g['key'] = g[field]
        context['groups'] = page
        context['page'] = page
    else:
        page = paginate(request, rows)
        page.object_list = list(page.object_list)
        also = also_by_ip(page.object_list)
        for lc in page.object_list:
            lc.also = also.get(lc.pk)
            lc.check = story.last_check(lc)
            lc.unofficial = ((lc.recheck_data or {}).get('source') == 'nuclei'
                             and lc.recheck_data.get('template') in unsigned)
        context['page'] = page
    return show(request, 'findings.html', context, 'findings')


def _acceptance_days():
    from reNgine.asm.lifecycle import RISK_ACCEPTANCE_DAYS
    return RISK_ACCEPTANCE_DAYS


def _decide(request, project, lc_id=None):
    """Record one decision, for one finding or for the ticked ones. Same rules as the
    ASM register: a reason for everything but "À traiter", an end date for a risk."""
    from reNgine.asm.lifecycle import record_decision
    from reNgine.asm.twins import with_their_ip
    ids = [lc_id] if lc_id else [number(i) for i in request.POST.getlist('id')]
    rows = list(data.every(project).filter(pk__in=[i for i in ids if i]))
    if lc_id:
        back = go(project, 'finding', lc_id)
    else:
        back = go(project, 'findings', query=f"?{request.GET.urlencode()}" if request.GET else '')
    if request.POST.get('do') == 'recheck':
        return _recheck(request, project, rows, back)
    decision = request.POST.get('disposition')
    reason = (request.POST.get('reason') or '').strip()
    raw = request.POST.get('until') or ''
    try:
        until, valid = parse_date(raw), bool(not raw or parse_date(raw))
    except ValueError:
        until, valid = None, False
    if decision == 'remediate':
        until, valid = None, True
    if not rows:
        messages.error(request, _('Aucune faille sélectionnée.'))
    elif decision not in CHOICES:
        messages.error(request, _('Choix invalide.'))
    elif not valid or (until and until < timezone.localdate()):
        messages.error(request, _('La date de fin est invalide ou déjà passée.'))
    elif decision != 'remediate' and not reason:
        messages.error(request, _('Une raison est obligatoire.'))
    elif decision == 'risk_accepted' and not until:
        messages.error(request, _('Un risque accepté doit avoir une date de fin.'))
    else:
        fresh = decision != 'remediate' and all(lc.disposition == 'remediate' for lc in rows)
        for lc in with_their_ip(rows):
            record_decision(lc, request.user, decision, reason, until)
        done(request, counted(len(rows), 'Décision enregistrée pour {n} faille.', 'Décision enregistrée pour {n} failles.'),
             reverse('easm_findings', args=[project.slug]) if fresh else None, id=[lc.pk for lc in rows], disposition='remediate')
    return back


def _recheck(request, project, rows, back):
    """Ask for the same test again, in the background."""
    from reNgine.asm.twins import also_by_ip
    if not may(request.user, SCAN):
        messages.error(request, _('Votre rôle ne permet pas cette action.'))
        return back
    started, refused, also = 0, '', also_by_ip(rows)
    for lc in rows[:100]:
        why = _start_recheck(lc, request.user)
        refused, started = why or refused, started + (not why)
        for ip in also.get(lc.pk, ()):
            _start_recheck(ip, request.user)
    if started:
        messages.success(request, counted(
            started, 'Revérification lancée pour {n} faille. Le résultat arrive en quelques minutes.',
            'Revérification lancée pour {n} failles. Le résultat arrive en quelques minutes.'))
    if refused:
        messages.warning(request, refused if len(rows) == 1 else counted(
            len(rows) - started, '{n} faille non revérifiée. Raison : {why}',
            '{n} failles non revérifiées. Dernière raison : {why}', why=refused))
    return back


def _start_recheck(lc, user):
    """Returns why it could not start, '' if it did."""
    from reNgine.asm.recheck import IN_PROGRESS_MINUTES, refused_by_scope, why_not_recheckable
    from reNgine.tasks import recheck_finding
    from startScan.models import VulnerabilityLifecycle
    if why := stored(why_not_recheckable(lc)) or (refused_by_scope(lc) and _('Cette adresse est hors du périmètre autorisé.')):
        return why
    now, row = timezone.now(), VulnerabilityLifecycle.objects.filter(pk=lc.pk)
    if not row.filter(Q(check_requested_at=None) | Q(check_requested_at__lt=now - timedelta(minutes=IN_PROGRESS_MINUTES))
                      ).update(check_requested_at=now):
        return _('Une revérification est déjà en cours.')
    try:
        recheck_finding.delay(lc.pk, user.pk)
    except Exception:
        row.update(check_requested_at=None)
        return _('La revérification n’a pas pu être lancée.')
    return ''


@screen(act=DECIDE)
def finding(request, project, lc_id):
    from reNgine.asm.epss import last_answers
    from reNgine.asm.lifecycle import expire_due_decisions
    from reNgine.asm.recheck import IN_PROGRESS_MINUTES, can_be_confirmed, is_unsigned, why_not_recheckable
    from reNgine.asm.twins import also_by_ip, shown_under
    from scanEngine.models import EngineType
    from startScan.models import LLMVulnerabilityReport
    if request.method == 'POST':
        return _decide(request, project, lc_id)
    expire_due_decisions(pk=lc_id, domain__project=project)
    lc = get_object_or_404(data.every(project).select_related('domain', 'last_vuln__subdomain', 'last_vuln__endpoint'), pk=lc_id)
    v = lc.last_vuln
    also = also_by_ip([lc]).get(lc.pk, [])
    same = data.findings(project).filter(name=lc.name).exclude(pk=lc.pk).filter(data.ACTIVE & data.UNDECIDED).order_by('subdomain_name', 'port')
    others = data.todo(project).filter(subdomain_name=lc.subdomain_name).exclude(pk=lc.pk).order_by('priority_tier')
    host = data.hosts(project).filter(name=lc.subdomain_name, target_domain=lc.domain).first()
    generated = None
    if v is not None and v.is_llm_used:
        from urllib.parse import urlparse
        generated = LLMVulnerabilityReport.objects.filter(url_path=urlparse(v.http_url or '').path, title=v.name).first()
    kev = None
    if v is not None and v.is_kev:
        from startScan.models import KevCatalog
        kev = KevCatalog.objects.filter(cve_id__in=v.cve_ids.values('name')).order_by('due_date').first()
    cves = list(v.cve_ids.all()) if v else []
    answers = last_answers(c.name for c in cves)
    names = [_(data.engine_label(name)) for name in EngineType.objects.filter(id__in=lc.engines_seen or []).values_list('engine_name', flat=True)]
    return show(request, 'finding.html', {
        'lc': lc, 'v': v, 'also': also, 'under': shown_under(lc), 'test': lc.template_id or (v.source if v else ''), 'host': host, 'sentence': story.sentence(lc), 'history': story.history(lc),
        'unofficial': is_unsigned(lc), 'why_not': why_not_recheckable(lc),
        'checking': bool(lc.check_requested_at and lc.check_requested_at > timezone.now() - timedelta(minutes=IN_PROGRESS_MINUTES)),
        'confirmable': can_be_confirmed(lc), 'choices': [(c, data.DECISION[c]) for c in CHOICES],
        'decision': data.DECISION.get(lc.disposition), 'default_end': timezone.localdate() + timedelta(days=_acceptance_days()),
        'cves': cves, 'cwes': list(v.cwe_ids.all()) if v else [], 'tags': list(v.tags.all()) if v else [],
        'links': _links(v), 'same': same[:12], 'same_total': same.count(), 'others': others[:6],
        'engines': names, 'kev': kev, 'epss': round(100 * v.epss_score, 1) if v and v.epss_score is not None else None,
        'epss_date': max((a.score_date for a in answers.values() if a.epss is not None and a.score_date), default=None),
        'epss_waiting': bool(cves) and len(answers) < len(cves),
        'generated': generated, 'is_info': data.every(project).filter(data.ACTIVE & data.UNDECIDED & data.INFO, pk=lc.pk).exists(),
        'url': request.build_absolute_uri(request.path),
    }, 'findings')


def _links(v):
    """Reference links of the test: http(s) only, whatever the scanner stored."""
    import re
    return list(dict.fromkeys(re.findall(r'https?://[^\s\'",\]\[<>]+', (v.references or '') if v else '')))[:12]


@screen(act=DECIDE)
def confirm(request, project, lc_id):
    """A person checked on the server. Refused where the tool can tell by itself."""
    from reNgine.asm.lifecycle import confirm_fix
    from reNgine.asm.twins import with_their_ip
    lc = get_object_or_404(data.every(project), pk=lc_id)
    if request.method == 'POST':
        note = (request.POST.get('note') or '').strip()[:1000]
        both = with_their_ip([lc])
        if [confirm_fix(row, request.user, note) for row in both][0]:
            messages.success(request, _('Correction confirmée.'))
        else:
            messages.error(request, _('L’outil peut conclure lui-même sur cette faille : cliquez sur « Revérifier maintenant ».'))
    return go(project, 'finding', lc_id)


@screen(act=SCAN)
def recheck(request, project, lc_id):
    lc = get_object_or_404(data.every(project), pk=lc_id)
    back = go(project, 'finding', lc_id)
    return _recheck(request, project, [lc], back) if request.method == 'POST' else back


@screen(act=RESULTS)
def explain(request, project, lc_id):
    """Ask the chosen AI model what this finding means and how to fix it."""
    from reNgine.tasks import llm_vulnerability_report
    lc = get_object_or_404(data.every(project), pk=lc_id)
    back = go(project, 'finding', lc_id, query='#explication')
    if request.method != 'POST' or lc.last_vuln_id is None:
        return back
    try:
        answer = llm_vulnerability_report.apply_async(args=(lc.last_vuln_id, None, True)).get(timeout=240)
    except Exception:
        answer = {}
    if answer and answer.get('status'):
        messages.success(request, _('Explication écrite. Elle doit être relue par une personne.'))
    else:
        messages.error(request, _('Le modèle d’IA n’a pas répondu. Vérifiez Réglages, Services externes.'))
    return back


@screen()
def export(request, project):
    """The rows of the list, as a CSV file for a spreadsheet or a ticketing tool."""
    from reNgine.asm.twins import also_by_ip
    _tab_name, rows, _unsigned_list = _filtered(request, project)
    rows = list(rows.select_related('last_vuln').prefetch_related('last_vuln__cve_ids'))
    also = also_by_ip(rows)
    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="failles-{project.slug}-{timezone.localdate():%Y-%m-%d}.csv"'
    response.write('\ufeff')  # so that Excel reads the accents
    out = csv.writer(response, delimiter=';')
    out.writerow([_(h) for h in ('Priorité', 'Gravité', 'Faille', 'Adresse', 'Aussi par l’IP', 'Port', 'État', 'Décision', 'Raison', 'Valable jusqu’au',
                                 'Première vue', 'Dernière vue', 'Dernière revérification', 'CVE', 'Fiche')])
    for lc in rows:
        cves = ', '.join(c.name for c in lc.last_vuln.cve_ids.all()) if lc.last_vuln else ''
        out.writerow([_safe(x) for x in (
            f'P{lc.priority_tier or 3}', _(data.SEVERITY.get(lc.severity, '?')), lc.name, lc.subdomain_name,
            ', '.join(x.subdomain_name for x in also.get(lc.pk, ())), lc.port or '',
            _(data.STATUS.get(lc.status, (lc.status,))[0]), _(data.DECISION.get(lc.disposition, '')), lc.disposition_reason,
            lc.review_date or '', f'{lc.first_seen_date:%Y-%m-%d}' if lc.first_seen_date else '',
            f'{lc.last_seen_date:%Y-%m-%d}' if lc.last_seen_date else '', story.last_check(lc), cves,
            request.build_absolute_uri(go(project, 'finding', lc.id).url))])
    return response


def _safe(value):
    """A cell never starts like a formula: the names come from scanned sites."""
    text = str(value if value is not None else '')
    return "'" + text if text.startswith(('=', '+', '-', '@', '\t', '\r')) else text


@screen()
def finding_state(request, project, lc_id):
    from easm.base import as_json
    from reNgine.asm.recheck import IN_PROGRESS_MINUTES
    lc = get_object_or_404(data.every(project), pk=lc_id)
    busy = lc.check_requested_at and lc.check_requested_at > timezone.now() - timedelta(minutes=IN_PROGRESS_MINUTES)
    return as_json({**data.live_summary(project), 'state': 'checking' if busy else 'done'})
