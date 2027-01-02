"""Object-level access control: which rows may this user see or change?

=== ASM fork ===
Single place that ties every model to the project it belongs to, used by the API,
the HTML pages (through ProjectAccessMiddleware) and the ASM screens, so that the
rule is written once (OWASP ASVS v5, V8: server-side, object-level authorization).

- Superusers and sys_admins see every project (same rule as get_user_projects).
- Everybody else sees only the rows of the projects they are a member of.
- A model that is not declared here raises LookupError: forgetting to declare a
  new model denies access instead of silently exposing it.

This module answers "which rows?". "Which actions?" is answered by the roles:
see api/permissions.py for the API and has_permission_decorator for the pages.
"""
import json

from django.apps import apps
from django.db.models import Q


def _by(*paths):
    """Row belongs to a project through the first of these foreign keys that is set."""
    def build(ids):
        condition, previous_unset = Q(pk__in=[]), Q()
        for path in paths:
            condition |= previous_unset & Q(**{f'{path}__in': ids})
            previous_unset &= Q(**{f'{path.split("__")[0]}__isnull': True})
        return condition
    return build


def _through(label, field):
    """Row is shared between projects (IP, technology...): visible if one of the
    user's own rows of model `label` points to it through `field`."""
    def build(ids):
        parents = apps.get_model(label).objects.filter(_RULES[label](ids))
        return Q(pk__in=parents.values(field))
    return build


_SCAN = 'scan_history__domain__project'
_TARGET_OR_SCAN = _by('target_domain__project', _SCAN)

_RULES = {
    'dashboard.Project': _by('pk'),
    'targetApp.Domain': _by('project'),
    'targetApp.Organization': _by('project'),
    'recon_note.TodoNote': _by('project'),
    'easm.AssetNote': _by('project'),
    'startScan.ScanHistory': _by('domain__project'),
    'startScan.SubScan': _by(_SCAN),
    'startScan.ScanActivity': _by('scan_of__domain__project'),
    'startScan.Command': _by(_SCAN, 'activity__scan_of__domain__project'),
    'startScan.ScanDiff': _by('domain__project'),
    'startScan.VulnerabilityLifecycle': _by('domain__project'),
    'startScan.VulnerabilityEvent': _by('lifecycle__domain__project'),
    'startScan.Exposure': _by('domain__project'),
    'startScan.AIText': _by('project'),
    'startScan.Lead': _by('project'),
    'startScan.Subdomain': _TARGET_OR_SCAN,
    'startScan.EndPoint': _TARGET_OR_SCAN,
    'startScan.Vulnerability': _TARGET_OR_SCAN,
    'startScan.MetaFinderDocument': _TARGET_OR_SCAN,
    'startScan.IpAddress': _through('startScan.Subdomain', 'ip_addresses'),
    'startScan.Port': _through('startScan.Subdomain', 'ip_addresses__ports'),
    'startScan.Technology': _through('startScan.Subdomain', 'technologies'),
    'startScan.DirectoryScan': _through('startScan.Subdomain', 'directories'),
    'startScan.DirectoryFile': _through('startScan.Subdomain', 'directories__directory_files'),
    'startScan.Email': _through('startScan.ScanHistory', 'emails'),
    'startScan.Employee': _through('startScan.ScanHistory', 'employees'),
    'startScan.Dork': _through('startScan.ScanHistory', 'dorks'),
}


def _project_ids(user):
    """Ids of the user's projects, or None when the user may see every project.
    Kept on the user object, i.e. for the duration of one request."""
    from dashboard.utils import get_user_projects, has_all_projects
    if not getattr(user, 'is_authenticated', False):
        return []
    if not hasattr(user, '_authorized_project_ids'):
        user._authorized_project_ids = (
            None if has_all_projects(user)
            else list(get_user_projects(user).values_list('pk', flat=True))
        )
    return user._authorized_project_ids


def restrict(user, queryset):
    """Keep only the rows of `queryset` that the user is allowed to access."""
    label = queryset.model._meta.label
    if label not in _RULES:
        raise LookupError(f'{label} has no project rule in reNgine/access.py')
    ids = _project_ids(user)
    return queryset if ids is None else queryset.filter(_RULES[label](ids))


def authorized(user, model):
    """Every row of `model` that the user is allowed to access."""
    return restrict(user, model.objects.all())


def authorized_scheduled_scans(user):
    """Scheduled scans (celery-beat tasks) of the user's projects. The target is
    only stored in the JSON arguments of the task, so it is read from there."""
    from django_celery_beat.models import PeriodicTask
    from targetApp.models import Domain

    tasks = PeriodicTask.objects.exclude(name__in=('celery.backend_cleanup', 'close-interrupted-scans'))
    if _project_ids(user) is None:
        return tasks
    domain_ids = set(authorized(user, Domain).values_list('pk', flat=True))
    mine = []
    for pk, raw in tasks.filter(task='initiate_scan').values_list('pk', 'kwargs'):
        try:
            if int(json.loads(raw or '{}').get('domain_id')) in domain_ids:
                mine.append(pk)
        except (AttributeError, TypeError, ValueError):
            continue
    return tasks.filter(pk__in=mine)


# Pages under /<slug>/ that receive the id of an object: URL name -> (argument, model).
# ProjectAccessMiddleware checks the object itself, not only the project in the URL.
_PAGE_OBJECTS = {
    'detail_scan': ('id', 'startScan.ScanHistory'),
    'create_report': ('id', 'startScan.ScanHistory'),
    'delete_scan': ('id', 'startScan.ScanHistory'),
    'stop_scan': ('id', 'startScan.ScanHistory'),
    'visualise': ('id', 'startScan.ScanHistory'),
    'detail_vuln_scan': ('id', 'startScan.ScanHistory'),
    'export_endpoints': ('scan_id', 'startScan.ScanHistory'),
    'export_subdomains': ('scan_id', 'startScan.ScanHistory'),
    'export_http_urls': ('scan_id', 'startScan.ScanHistory'),
    'change_vuln_status': ('id', 'startScan.Vulnerability'),
    'start_scan': ('domain_id', 'targetApp.Domain'),
    'start_asm_monitoring': ('domain_id', 'targetApp.Domain'),
    'schedule_scan': ('host_id', 'targetApp.Domain'),
    'delete_target': ('id', 'targetApp.Domain'),
    'target_summary': ('id', 'targetApp.Domain'),
    'update_target': ('id', 'targetApp.Domain'),
    'start_organization_scan': ('id', 'targetApp.Organization'),
    'schedule_organization_scan': ('id', 'targetApp.Organization'),
    'delete_organization': ('id', 'targetApp.Organization'),
    'update_organization': ('id', 'targetApp.Organization'),
    'delete_scheduled_task': ('id', 'django_celery_beat.PeriodicTask'),
    'change_scheduled_task_status': ('id', 'django_celery_beat.PeriodicTask'),
    'asm_vuln_detail': ('lc_id', 'startScan.VulnerabilityLifecycle'),
    'asm_set_disposition': ('lc_id', 'startScan.VulnerabilityLifecycle'),
    'asm_recheck': ('lc_id', 'startScan.VulnerabilityLifecycle'),
    'asm_confirm_fix': ('lc_id', 'startScan.VulnerabilityLifecycle'),
    # EASM interface (web/easm)
    **{f'easm_{name}': ('lc_id', 'startScan.VulnerabilityLifecycle') for name in (
        'finding', 'finding_confirm', 'finding_recheck', 'finding_explain', 'finding_state')},
    **{f'easm_{name}': ('host_id', 'startScan.Subdomain') for name in (
        'asset', 'asset_test', 'asset_advise', 'asset_forget')},
    **{f'easm_{name}': ('scan_id', 'startScan.ScanHistory') for name in (
        'scan', 'scan_stop', 'scan_delete', 'journal', 'scan_list')},
    **{f'easm_{name}': ('exposure_id', 'startScan.Exposure') for name in (
        'exposition', 'exposition_recheck', 'exposition_state', 'exposition_confirm')},
    'easm_ai_state': ('text_id', 'startScan.AIText'),
    'easm_range': ('lead_id', 'startScan.Lead'),
    'easm_range_state': ('lead_id', 'startScan.Lead'),
    'easm_scan_summary': ('scan_id', 'startScan.ScanHistory'),
    'easm_single': ('single_id', 'startScan.SubScan'),
    'easm_domain': ('domain_id', 'targetApp.Domain'),
    'easm_engine': ('engine_id', 'scanEngine.EngineType'),
}

# Used by every project: they have no project rule, the role decides (see the page).
_SHARED = {'scanEngine.EngineType'}


def can_open_page_object(user, url_name, kwargs):
    """True if the object named in a /<slug>/ URL belongs to the user's projects.
    A page that receives an id without being declared above is refused."""
    arguments = {k: v for k, v in kwargs.items() if k != 'slug'}
    if not arguments:
        return True
    argument, label = _PAGE_OBJECTS.get(url_name, (None, None))
    if set(arguments) != {argument}:
        return False
    if label in _SHARED:
        rows = apps.get_model(label).objects.all()
    elif label == 'django_celery_beat.PeriodicTask':
        rows = authorized_scheduled_scans(user)
    else:
        rows = authorized(user, apps.get_model(label))
    try:
        return rows.filter(pk=int(arguments[argument])).exists()
    except (TypeError, ValueError):
        return False
