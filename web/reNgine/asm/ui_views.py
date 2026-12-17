"""ASM UI section — polished screens built on the ASM data.

The vulnerability lifecycle register (the "cahier") is the single source of
truth; every screen here is a view/filter of it. Isolated from reNgine core
(own URLs/templates under /asm/), reusing the base theme for consistency.
"""

import logging

from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.shortcuts import render

logger = logging.getLogger(__name__)

TIER_LABEL = {1: 'KEV / exploité activement', 2: 'Exploitabilité élevée',
              3: 'Standard', 4: 'Faible'}
TIER_CLASS = {1: 'danger', 2: 'warning', 3: 'info', 4: 'secondary'}
STATUS_LABEL = {'new': 'Nouvelle', 'open': 'Ouverte',
                'fixed': 'Corrigée', 'reappeared': 'Réapparue'}
STATUS_CLASS = {'new': 'primary', 'open': 'info',
                'fixed': 'success', 'reappeared': 'warning'}
SEVERITY_LABEL = {-1: 'Inconnue', 0: 'Info', 1: 'Faible',
                  2: 'Moyenne', 3: 'Élevée', 4: 'Critique'}
DISPOSITION_LABEL = {'remediate': 'À corriger', 'false_positive': 'Faux positif',
                     'risk_accepted': 'Risque accepté', 'wont_fix': 'Ne pas corriger'}
DISPOSITION_CLASS = {'remediate': 'light', 'false_positive': 'secondary',
                     'risk_accepted': 'warning', 'wont_fix': 'secondary'}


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


def _can_decide_disposition(user):
    """Whether the user may RECORD a risk disposition (a write decision).

    reNgine has no dedicated 'risk approver' right, so we DEFAULT-DENY and require
    an existing privileged permission: modify_scan_configurations (SysAdmin and
    PenetrationTester have it; Auditor and role-less users do not).
    TODO (arbitrage Ebnou): add a dedicated 'accept_risk' role/permission."""
    from rolepermissions.checkers import has_permission
    from reNgine.definitions import PERM_MODIFY_SCAN_CONFIGURATIONS
    return bool(
        getattr(user, 'is_authenticated', False)
        and (user.is_superuser or has_permission(user, PERM_MODIFY_SCAN_CONFIGURATIONS))
    )


@login_required
def asm_register(request, slug):
    """The central screen: one row per logical vulnerability (the cahier),
    with filters (to-do / new / reappeared / fixed / all), tier and search."""
    from django.http import Http404
    from startScan.models import (VulnerabilityLifecycle, VULN_STATUS_FIXED,
                                   DISPOSITION_REMEDIATE)

    project = _authorized_project(request, slug)
    if project is None:
        raise Http404('Projet inconnu ou non autorisé.')
    base = VulnerabilityLifecycle.objects.filter(domain__project=project)

    status = request.GET.get('status', 'todo')
    tier = (request.GET.get('tier') or '').strip()
    q = (request.GET.get('q') or '').strip()

    rows = base
    if status == 'todo':
        # Actionable: not fixed AND still to remediate (no human disposition).
        rows = rows.exclude(status=VULN_STATUS_FIXED).filter(disposition=DISPOSITION_REMEDIATE)
    elif status == 'treated':
        rows = rows.exclude(disposition=DISPOSITION_REMEDIATE)
    elif status in ('new', 'open', 'fixed', 'reappeared'):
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

    rows = rows.select_related('domain').order_by('priority_tier', '-last_seen_date')

    display = []
    for r in rows[:500]:
        display.append({
            'obj': r,
            'tier_label': TIER_LABEL.get(r.priority_tier, '—'),
            'tier_class': TIER_CLASS.get(r.priority_tier, 'secondary'),
            'status_label': STATUS_LABEL.get(r.status, r.status),
            'status_class': STATUS_CLASS.get(r.status, 'secondary'),
            'severity_label': SEVERITY_LABEL.get(r.severity, '—'),
            'disposition_label': DISPOSITION_LABEL.get(r.disposition, r.disposition),
            'disposition_class': DISPOSITION_CLASS.get(r.disposition, 'secondary'),
            'is_treated': r.disposition != DISPOSITION_REMEDIATE,
        })

    counts = {
        'todo': base.exclude(status=VULN_STATUS_FIXED).filter(disposition=DISPOSITION_REMEDIATE).count(),
        'new': base.filter(status='new').count(),
        'reappeared': base.filter(status='reappeared').count(),
        'fixed': base.filter(status='fixed').count(),
        'treated': base.exclude(disposition=DISPOSITION_REMEDIATE).count(),
        'all': base.count(),
    }

    ctx = {
        'project': project,
        'rows': display,
        'shown': len(display),
        'counts': counts,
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
    from scanEngine.models import EngineType
    from startScan.models import VulnerabilityLifecycle, DISPOSITION_CHOICES

    project = _authorized_project(request, slug)
    if project is None:
        raise Http404('Projet inconnu ou non autorisé.')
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
        'v': v,
        'tier_label': TIER_LABEL.get(lc.priority_tier, '—'),
        'tier_class': TIER_CLASS.get(lc.priority_tier, 'secondary'),
        'status_label': STATUS_LABEL.get(lc.status, lc.status),
        'status_class': STATUS_CLASS.get(lc.status, 'secondary'),
        'severity_label': SEVERITY_LABEL.get(lc.severity, '—'),
        'engine_names': engine_names,
        'cves': cves,
        'cwes': cwes,
        'references_text': references_text,
        'disposition_label': DISPOSITION_LABEL.get(lc.disposition, lc.disposition),
        'disposition_class': DISPOSITION_CLASS.get(lc.disposition, 'secondary'),
        'disposition_choices': DISPOSITION_CHOICES,
        'asm_register_active': 'active',
    }
    return render(request, 'asm/vuln_detail.html', ctx)


@login_required
def asm_set_disposition(request, slug, lc_id):
    """Record a HUMAN risk disposition on a register row (false positive /
    risk accepted / won't fix / remediate), with a mandatory justification for
    anything other than 'remediate'. Never automatic — a person decides."""
    from django.contrib import messages
    from django.http import Http404
    from django.shortcuts import get_object_or_404, redirect
    from django.utils import timezone
    from django.utils.dateparse import parse_date
    from startScan.models import (VulnerabilityLifecycle, DISPOSITION_CHOICES,
                                   DISPOSITION_REMEDIATE)

    project = _authorized_project(request, slug)
    if project is None:
        raise Http404('Projet inconnu ou non autorisé.')
    lc = get_object_or_404(VulnerabilityLifecycle, pk=lc_id, domain__project=project)
    if request.method == 'POST':
        if not _can_decide_disposition(request.user):
            messages.error(request, "Vous n'êtes pas autorisé à décider d'une disposition sur ce projet.")
            return redirect('asm_vuln_detail', slug=slug, lc_id=lc.id)
        disp = request.POST.get('disposition')
        if disp not in {k for k, _ in DISPOSITION_CHOICES}:
            # An unknown value must NEVER silently reset an existing decision.
            messages.error(request, "Disposition invalide.")
            return redirect('asm_vuln_detail', slug=slug, lc_id=lc.id)
        reason = (request.POST.get('disposition_reason') or '').strip()
        if disp != DISPOSITION_REMEDIATE and not reason:
            messages.error(request, "Une justification est obligatoire pour traiter une vulnérabilité.")
        else:
            lc.disposition = disp
            lc.disposition_reason = reason or None
            lc.disposition_by = request.user if request.user.is_authenticated else None
            lc.disposition_at = timezone.now()
            lc.review_date = parse_date(request.POST.get('review_date') or '') or None
            lc.updated_at = timezone.now()
            lc.save()
            messages.info(request, "Disposition enregistrée.")
    return redirect('asm_vuln_detail', slug=slug, lc_id=lc.id)
