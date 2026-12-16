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


def _current_project(request):
    """Resolve the active project (same fallback as the context processor:
    superusers are not in a project's users M2M)."""
    from dashboard.utils import get_user_projects
    from dashboard.models import Project
    p = getattr(request, 'current_project', None)
    if p is None and request.user.is_authenticated:
        p = get_user_projects(request.user).first()
    if p is None:
        p = Project.objects.first()
    return p


@login_required
def asm_register(request, slug):
    """The central screen: one row per logical vulnerability (the cahier),
    with filters (to-do / new / reappeared / fixed / all), tier and search."""
    from startScan.models import VulnerabilityLifecycle, VULN_STATUS_FIXED

    project = _current_project(request)
    base = VulnerabilityLifecycle.objects.filter(domain__project=project) \
        if project else VulnerabilityLifecycle.objects.none()

    status = request.GET.get('status', 'todo')
    tier = (request.GET.get('tier') or '').strip()
    q = (request.GET.get('q') or '').strip()

    rows = base
    if status == 'todo':
        rows = rows.exclude(status=VULN_STATUS_FIXED)
    elif status in ('new', 'open', 'fixed', 'reappeared'):
        rows = rows.filter(status=status)
    # 'all' -> no status filter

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
        })

    counts = {
        'todo': base.exclude(status=VULN_STATUS_FIXED).count(),
        'new': base.filter(status='new').count(),
        'reappeared': base.filter(status='reappeared').count(),
        'fixed': base.filter(status='fixed').count(),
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
    from django.shortcuts import get_object_or_404
    from scanEngine.models import EngineType
    from startScan.models import VulnerabilityLifecycle

    project = _current_project(request)
    lc = get_object_or_404(VulnerabilityLifecycle, pk=lc_id)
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
        'asm_register_active': 'active',
    }
    return render(request, 'asm/vuln_detail.html', ctx)
