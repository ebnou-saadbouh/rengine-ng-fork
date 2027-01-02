"""ASM UI section — polished screens built on the ASM data.

The vulnerability lifecycle register (the "cahier") is the single source of
truth; every screen here is a view/filter of it. Isolated from reNgine core
(own URLs/templates under /asm/), reusing the base theme for consistency.
"""

import logging

from django.contrib.auth.decorators import login_required
from django.db.models import F, Q
from django.shortcuts import render

logger = logging.getLogger(__name__)

TIER_LABEL = {1: 'KEV / exploité activement', 2: 'Exploitabilité élevée',
              3: 'Standard', 4: 'Faible'}
TIER_CLASS = {1: 'danger', 2: 'warning', 3: 'info', 4: 'secondary'}
STATUS_CLASS = {'new': 'primary', 'open': 'info', 'fixed': 'success',
                'not_exposed': 'secondary', 'reappeared': 'warning'}
SEVERITY_LABEL = {-1: 'Inconnue', 0: 'Info', 1: 'Faible',
                  2: 'Moyenne', 3: 'Élevée', 4: 'Critique'}
DISPOSITION_CLASS = {'remediate': 'light text-dark', 'false_positive': 'secondary',
                     'risk_accepted': 'warning', 'not_ours': 'dark', 'wont_fix': 'secondary'}
CHECK_CLASS = {'present': 'danger', 'absent': 'success',
               'unreachable': 'secondary', 'blocked': 'warning', 'inconclusive': 'light text-dark'}
# The last recheck was blocked and nothing was seen since: a person must look.
TO_CONFIRM = (Q(status__in=('new', 'open', 'reappeared'), last_check_result='blocked')
              & (Q(last_seen_date=None) | Q(last_seen_date__lt=F('last_checked_at'))))


def _authorized_project(request, slug):
    """Resolve the project named by the URL slug, RESTRICTED to the projects the
    user may access (OWASP ASVS v5 V8, object-level authorization, server-side).

    Returns the Project, or None if the slug is unknown or not authorized (the
    caller then returns 404). Deliberately does NOT trust request.current_project
    (which can come from a cookie and point to another project)."""
    from dashboard.utils import get_user_projects
    if not request.user.is_authenticated:
        return None
    return get_user_projects(request.user).filter(slug=slug).first()


def _may(user, permission):
    """Server-side role check, denied by default."""
    from rolepermissions.checkers import has_permission
    return bool(getattr(user, 'is_authenticated', False)
                and (user.is_superuser or has_permission(user, permission)))


def _can_decide_disposition(user):
    """Whether the user may RECORD a risk disposition (a write decision).

    reNgine has no dedicated 'risk approver' right, so an existing privileged
    permission is required: modify_scan_configurations (SysAdmin and
    PenetrationTester have it; Auditor and role-less users do not).
    TODO (arbitrage Ebnou): add a dedicated 'accept_risk' role/permission."""
    from reNgine.definitions import PERM_MODIFY_SCAN_CONFIGURATIONS
    return _may(user, PERM_MODIFY_SCAN_CONFIGURATIONS)


def _can_recheck(user):
    """A recheck sends traffic to the target: same right as starting a scan."""
    from reNgine.definitions import PERM_INITATE_SCANS_SUBSCANS
    return _may(user, PERM_INITATE_SCANS_SUBSCANS)


def _state_sentence(lc):
    """Why the finding is in this state, in one sentence."""
    from django.utils import timezone
    from reNgine.asm.recheck import can_be_confirmed, is_unsigned, why_not_recheckable

    def day(value):
        return timezone.localtime(value).strftime('%d/%m/%Y') if value else '?'
    if lc.status == 'fixed':
        by_hand = lc.events.filter(kind='confirmed').last()
        if by_hand and by_hand.occurred_at > max(filter(None, (
                lc.last_seen_date, lc.last_checked_at if lc.last_check_result == 'absent' else None,
                lc.first_seen_date))):
            return (f'Correction confirmée par {by_hand.author_name} le {day(by_hand.occurred_at)}. '
                    f'Si la faille est revue, elle redeviendra « Réapparue ».')
        if lc.fix_verified:
            return (f'Le même test a été refait le {day(lc.last_checked_at)} : '
                    f'le service répond et la faille n\'y est plus.'
                    if lc.last_check_result == 'absent' else
                    'Le même test a été refait : le service répondait et la faille n\'y était plus.')
        return ('Classée par l\'ancienne règle (absente de deux scans), jamais revérifiée.'
                + ('' if why_not_recheckable(lc) else ' Elle le sera au prochain scan.'))
    if lc.status == 'not_exposed':
        return (f'Le service ne répond plus depuis le {day(lc.unreachable_since)}. La faille n\'a pas été '
                f'corrigée : si le service est rallumé avec elle, elle redeviendra « Réapparue ».')
    if is_unsigned(lc):
        return ('Trouvée par un test non officiel, que l\'équipe de Nuclei n\'a pas validé : la faille n\'existe '
                'peut-être pas. À vérifier par une personne, puis choisir « Faux positif » ou « Confirmer la correction ».')
    if lc.unreachable_since:
        return (f'Non vérifiée : le service ne répond plus depuis le {day(lc.unreachable_since)}. '
                f'Elle passera « Plus exposée » si plusieurs contrôles le confirment.')
    if lc.last_check_result == 'blocked' and can_be_confirmed(lc):
        last = lc.events.filter(kind='check').last()
        return f'À confirmer. {(last.details or {}).get("reason", "") if last else ""}'
    if lc.last_check_result == 'inconclusive' and lc.last_checked_at > (lc.last_seen_date or lc.last_checked_at):
        return 'Non vérifiée : la dernière revérification n\'a pas permis de conclure (voir l\'historique).'
    if lc.consecutive_missing and why_not_recheckable(lc) and can_be_confirmed(lc):
        return (f'Vue pour la dernière fois le {day(lc.last_seen_date)}. L\'outil ne sait pas refaire ce test : '
                f'si elle est corrigée, une personne doit le confirmer.')
    if lc.status == 'reappeared':
        return f'Elle avait disparu, elle est de nouveau là depuis le {day(lc.last_seen_date)}.'
    if lc.status == 'new':
        return f'Vue pour la première fois le {day(lc.first_seen_date)}.'
    return f'Présente à la dernière observation, le {day(lc.last_seen_date)}.'


def _history(lc, limit=100):
    """The journal, most recent first. Consecutive scans that say the same thing
    are grouped on one line."""
    from django.utils.dateparse import parse_date
    from reNgine.asm.lifecycle import compute_state
    from startScan.models import DISPOSITION_CHOICES, VULN_STATUS_CHOICES
    dispositions, statuses = dict(DISPOSITION_CHOICES), dict(VULN_STATUS_CHOICES)
    events = list(lc.events.all())
    became = {event.pk: status for event, status in compute_state(events).transitions}
    lines = []
    for e in events:
        details, status = e.details or {}, became.get(e.pk)
        line = {'kind': e.kind, 'first': e.occurred_at, 'last': e.occurred_at, 'count': 1,
                'title': e.get_kind_display(), 'class': 'light text-dark', 'text': '',
                'scan_id': e.scan_id, 'author': e.author_name,
                'status': statuses.get(status), 'status_class': STATUS_CLASS.get(status)}
        if e.kind in ('seen', 'seen_alone', 'not_seen'):
            line['class'] = 'light text-dark' if e.kind == 'not_seen' else 'danger'
            line['text'] = details.get('engine') or ''
            previous = lines[-1] if lines else None
            if previous and previous['kind'] == e.kind and not status and previous['text'] == line['text']:
                previous.update(last=e.occurred_at, count=previous['count'] + 1, scan_id=e.scan_id)
                continue
        elif e.kind == 'check':
            line['title'] = f'Revérification : {e.get_result_display().lower()}'
            line['class'], line['text'] = CHECK_CLASS.get(e.result, 'light text-dark'), details.get('reason', '')
            if details.get('codes'):
                line['text'] += f' Réponse au test : {", ".join(map(str, details["codes"]))}.'
        elif e.kind == 'confirmed':
            line['class'], line['text'] = 'success', details.get('reason', '')
        elif e.kind == 'decision':
            until = parse_date(details.get('review_date') or '')
            line['title'] = f'Décision : {dispositions.get(details.get("disposition"), "?")}'
            line['class'] = 'primary'
            line['text'] = (details.get('reason') or '') + (f' (jusqu\'au {until:%d/%m/%Y})' if until else '')
        elif e.kind == 'expired':
            line['class'], line['text'] = 'warning', details.get('note', '')
        elif e.kind == 'priority':
            line['text'] = f'P{details.get("from")} devient P{details.get("to")} ({(details.get("why") or "").upper()})'
        elif e.kind == 'imported':
            line['text'] = f'État repris : {statuses.get(details.get("status"), "?")}'
        lines.append(line)
    return lines[::-1][:limit]


@login_required
def asm_register(request, slug):
    """The central screen: one row per logical vulnerability (the cahier),
    with filters (to-do / new / reappeared / fixed / all), tier and search."""
    from django.http import Http404
    from reNgine.asm.lifecycle import expire_due_decisions
    from reNgine.asm.recheck import unsigned_tests
    from reNgine.asm.twins import also_by_ip, one_line_each
    from startScan.models import (VulnerabilityEvent, VulnerabilityLifecycle, VULN_STATUS_ACTIVE,
                                   VULN_STATUS_CHOICES, DISPOSITION_REMEDIATE)

    project = _authorized_project(request, slug)
    if project is None:
        raise Http404('Projet inconnu ou non autorisé.')
    expire_due_decisions(domain__project=project)
    every = VulnerabilityLifecycle.objects.filter(domain__project=project)
    base = one_line_each(every)  # a flaw seen by the name and by the IP is one line
    todo = base.filter(status__in=VULN_STATUS_ACTIVE, disposition=DISPOSITION_REMEDIATE)

    status = request.GET.get('status', 'todo')
    # Still to be judged, found by a test that the nuclei team did not sign.
    unsigned = unsigned_tests(base.filter(recheck_data__source='nuclei')
                              .values_list('recheck_data__template', flat=True).order_by().distinct())
    unofficial = Q(status__in=VULN_STATUS_ACTIVE, disposition=DISPOSITION_REMEDIATE,
                   recheck_data__source='nuclei', recheck_data__template__in=list(unsigned))
    tier = (request.GET.get('tier') or '').strip()
    q = (request.GET.get('q') or '').strip()

    rows = every if q else base  # an IP can be searched: its lines are put together below
    if status == 'todo':
        # Actionable: still there AND nobody decided otherwise.
        rows = rows.filter(status__in=VULN_STATUS_ACTIVE, disposition=DISPOSITION_REMEDIATE)
    elif status == 'treated':
        rows = rows.exclude(disposition=DISPOSITION_REMEDIATE)
    elif status == 'review':
        rows = rows.exclude(review_note='')
    elif status == 'unofficial':
        rows = rows.filter(unofficial)
    elif status == 'to_confirm':
        rows = rows.filter(TO_CONFIRM)
    elif status in dict(VULN_STATUS_CHOICES):
        rows = rows.filter(status=status)
    # 'all' -> no filter

    if tier.isdigit():
        rows = rows.filter(priority_tier=int(tier))
    if q:
        rows = rows.filter(
            Q(name__icontains=q)
            | Q(subdomain_name__icontains=q)
            | Q(vuln_key__icontains=q)
        )
        rows = one_line_each(rows)

    rows = rows.select_related('domain').order_by('priority_tier', '-last_seen_date')

    to_confirm = set(base.filter(TO_CONFIRM).values_list('pk', flat=True))
    display, rows = [], list(rows[:500])
    also = also_by_ip(rows)
    for r in rows:
        display.append({
            'obj': r,
            'also': also.get(r.pk),
            'tier_label': TIER_LABEL.get(r.priority_tier, '—'),
            'tier_class': TIER_CLASS.get(r.priority_tier, 'secondary'),
            'status_label': r.get_status_display(),
            'status_class': STATUS_CLASS.get(r.status, 'secondary'),
            'severity_label': SEVERITY_LABEL.get(r.severity, '—'),
            'disposition_label': r.get_disposition_display(),
            'disposition_class': DISPOSITION_CLASS.get(r.disposition, 'secondary'),
            'is_treated': r.disposition != DISPOSITION_REMEDIATE,
            'to_confirm': r.pk in to_confirm,
            'is_unofficial': ((r.recheck_data or {}).get('source') == 'nuclei'
                              and r.recheck_data.get('template') in unsigned),
        })

    counts = {
        'todo': todo.count(),
        'new': base.filter(status='new').count(),
        'reappeared': base.filter(status='reappeared').count(),
        'fixed': base.filter(status='fixed').count(),
        'not_exposed': base.filter(status='not_exposed').count(),
        'review': base.exclude(review_note='').count(),
        'to_confirm': len(to_confirm),
        'unofficial': base.filter(unofficial).count(),
        'treated': base.exclude(disposition=DISPOSITION_REMEDIATE).count(),
        'all': base.count(),
    }

    ctx = {
        'project': project,
        'rows': display,
        'shown': len(display),
        'counts': counts,
        'silent_sites': (VulnerabilityEvent.objects.filter(
            lifecycle__in=to_confirm, kind='check', result='blocked', details__silent=True,
            occurred_at=F('lifecycle__last_checked_at'))
            .values('lifecycle__subdomain_name').distinct().count()),
        'f_status': status,
        'f_tier': tier,
        'f_q': q,
        'asm_register_active': 'active',
    }
    return render(request, 'asm/register.html', ctx)


@login_required
def asm_vuln_detail(request, slug, lc_id):
    """Drill-down for one register row: priority explained, technical sheet and
    lifecycle history."""
    from django.http import Http404
    from django.shortcuts import get_object_or_404
    from datetime import timedelta
    from django.utils import timezone
    from reNgine.asm.lifecycle import RISK_ACCEPTANCE_DAYS, expire_due_decisions
    from reNgine.asm.recheck import IN_PROGRESS_MINUTES, can_be_confirmed, why_not_recheckable
    from reNgine.asm.twins import also_by_ip, shown_under
    from scanEngine.models import EngineType
    from startScan.models import (VulnerabilityLifecycle, DISPOSITION_CHOICES,
                                   DISPOSITION_WONT_FIX)

    project = _authorized_project(request, slug)
    if project is None:
        raise Http404('Projet inconnu ou non autorisé.')
    expire_due_decisions(pk=lc_id, domain__project=project)
    lc = get_object_or_404(VulnerabilityLifecycle, pk=lc_id, domain__project=project)
    v = lc.last_vuln  # latest raw finding (may be None on legacy rows)

    engine_names = list(
        EngineType.objects
        .filter(id__in=(lc.engines_seen or []))
        .values_list('engine_name', flat=True)
    )

    cves, cwes, references_text = [], [], ''
    if v is not None:
        cves = list(v.cve_ids.values_list('name', flat=True))
        cwes = list(v.cwe_ids.values_list('name', flat=True))
        references_text = v.references or ''

    ctx = {
        'project': project,
        'lc': lc,
        'also': also_by_ip([lc]).get(lc.pk),
        'under': shown_under(lc),
        'v': v,
        'tier_label': TIER_LABEL.get(lc.priority_tier, '—'),
        'tier_class': TIER_CLASS.get(lc.priority_tier, 'secondary'),
        'status_label': lc.get_status_display(),
        'state_sentence': _state_sentence(lc),
        'history': _history(lc),
        'checking': bool(lc.check_requested_at and lc.check_requested_at
                         > timezone.now() - timedelta(minutes=IN_PROGRESS_MINUTES)),
        'can_recheck': _can_recheck(request.user),
        'can_decide': _can_decide_disposition(request.user),
        'why_not_recheckable': why_not_recheckable(lc),
        'can_confirm': _can_decide_disposition(request.user) and can_be_confirmed(lc),
        'default_end_date': timezone.localdate() + timedelta(days=RISK_ACCEPTANCE_DAYS),
        'status_class': STATUS_CLASS.get(lc.status, 'secondary'),
        'severity_label': SEVERITY_LABEL.get(lc.severity, '—'),
        'engine_names': engine_names,
        'cves': cves,
        'cwes': cwes,
        'references_text': references_text,
        'disposition_label': lc.get_disposition_display(),
        'disposition_class': DISPOSITION_CLASS.get(lc.disposition, 'secondary'),
        # "Ne pas corriger" is an accepted risk without an end date: no longer offered.
        'disposition_choices': [c for c in DISPOSITION_CHOICES
                                if c[0] != DISPOSITION_WONT_FIX or lc.disposition == c[0]],
        'asm_register_active': 'active',
    }
    return render(request, 'asm/vuln_detail.html', ctx)


@login_required
def asm_set_disposition(request, slug, lc_id):
    """Record a HUMAN decision on a finding, with a mandatory justification for
    anything other than 'to remediate' and an end date for an accepted risk.
    Never automatic: a person decides, and every decision stays in the journal."""
    from django.contrib import messages
    from django.http import Http404
    from django.shortcuts import get_object_or_404, redirect
    from django.utils import timezone
    from django.utils.dateparse import parse_date
    from reNgine.asm.lifecycle import record_decision
    from reNgine.asm.twins import with_their_ip
    from startScan.models import (VulnerabilityLifecycle, DISPOSITION_CHOICES,
                                   DISPOSITION_REMEDIATE, DISPOSITION_RISK_ACCEPTED,
                                   DISPOSITION_WONT_FIX)

    project = _authorized_project(request, slug)
    if project is None:
        raise Http404('Projet inconnu ou non autorisé.')
    lc = get_object_or_404(VulnerabilityLifecycle, pk=lc_id, domain__project=project)
    back = redirect('asm_vuln_detail', slug=slug, lc_id=lc.id)
    if request.method != 'POST':
        return back
    if not _can_decide_disposition(request.user):
        messages.error(request, "Vous n'êtes pas autorisé à décider sur ce projet.")
        return back

    disposition = request.POST.get('disposition')
    reason = (request.POST.get('disposition_reason') or '').strip()
    try:
        end_date = parse_date(request.POST.get('review_date') or '')
        valid_date = bool(end_date or not request.POST.get('review_date'))
    except ValueError:
        end_date, valid_date = None, False

    if disposition not in dict(DISPOSITION_CHOICES) or disposition == DISPOSITION_WONT_FIX:
        # An unknown value must NEVER silently reset an existing decision.
        messages.error(request, 'Choix invalide.')
    elif not valid_date or (end_date and end_date < timezone.localdate()):
        messages.error(request, 'La date de fin est invalide ou déjà passée.')
    elif disposition != DISPOSITION_REMEDIATE and not reason:
        messages.error(request, 'Une justification est obligatoire.')
    elif disposition == DISPOSITION_RISK_ACCEPTED and not end_date:
        messages.error(request, 'Un risque accepté doit avoir une date de fin.')
    else:
        for row in with_their_ip([lc]):
            record_decision(row, request.user, disposition, reason,
                            None if disposition == DISPOSITION_REMEDIATE else end_date)
        messages.info(request, 'Décision enregistrée.')
    return back


@login_required
def asm_confirm_fix(request, slug, lc_id):
    """Button "Confirmer la correction": a person checked on the server. Refused when
    the tool can tell by itself. Same right as a decision."""
    from django.contrib import messages
    from django.http import Http404
    from django.shortcuts import get_object_or_404, redirect
    from reNgine.asm.lifecycle import confirm_fix
    from reNgine.asm.twins import with_their_ip
    from startScan.models import VulnerabilityLifecycle

    project = _authorized_project(request, slug)
    if project is None:
        raise Http404('Projet inconnu ou non autorisé.')
    lc = get_object_or_404(VulnerabilityLifecycle, pk=lc_id, domain__project=project)
    back = redirect('asm_vuln_detail', slug=slug, lc_id=lc.id)
    if request.method != 'POST':
        return back
    if not _can_decide_disposition(request.user):
        messages.error(request, "Vous n'êtes pas autorisé à confirmer une correction sur ce projet.")
        return back
    note = (request.POST.get('note') or '').strip()[:1000]
    both = with_their_ip([lc])
    if [confirm_fix(row, request.user, note) for row in both][0]:
        messages.info(request, 'Correction confirmée.')
    else:
        messages.error(request, "L'outil peut conclure lui-même sur cette faille : cliquez sur « Revérifier ».")
    return back


@login_required
def asm_recheck(request, slug, lc_id):
    """Button "Revérifier": run the same test again on this finding (background task)."""
    from datetime import timedelta
    from django.contrib import messages
    from django.http import Http404
    from django.shortcuts import get_object_or_404, redirect
    from django.utils import timezone
    from reNgine.asm.recheck import IN_PROGRESS_MINUTES, refused_by_scope, why_not_recheckable
    from reNgine.asm.twins import with_their_ip
    from reNgine.tasks import recheck_finding
    from startScan.models import VulnerabilityLifecycle

    project = _authorized_project(request, slug)
    if project is None:
        raise Http404('Projet inconnu ou non autorisé.')
    lc = get_object_or_404(VulnerabilityLifecycle, pk=lc_id, domain__project=project)
    back = redirect('asm_vuln_detail', slug=slug, lc_id=lc.id)
    if request.method != 'POST':
        return back
    if not _can_recheck(request.user):
        messages.error(request, "Vous n'êtes pas autorisé à lancer une vérification.")
        return back
    refusal = why_not_recheckable(lc) or refused_by_scope(lc)
    if refusal:
        messages.error(request, refusal)
        return back

    now = timezone.now()
    for one in with_their_ip([lc]):
        if one.pk != lc.pk and (why_not_recheckable(one) or refused_by_scope(one)):
            continue
        row = VulnerabilityLifecycle.objects.filter(pk=one.pk)
        free = row.filter(Q(check_requested_at=None)
                          | Q(check_requested_at__lt=now - timedelta(minutes=IN_PROGRESS_MINUTES)))
        if not free.update(check_requested_at=now):
            if one.pk == lc.pk:
                messages.info(request, 'Une vérification est déjà en cours.')
            continue
        try:
            recheck_finding.delay(one.pk, request.user.pk)
        except Exception as e:
            logger.error('ASM recheck of finding %s could not be queued: %s', one.pk, e)
            row.update(check_requested_at=None)
            messages.error(request, "La vérification n'a pas pu être lancée.")
    return back
