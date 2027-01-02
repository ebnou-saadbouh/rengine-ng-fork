"""What every screen shares: who may open it, in which project, in which language."""
import json
from functools import wraps

from django.contrib import messages
from django.core.paginator import Paginator
from django.http import Http404, HttpResponse, HttpResponseNotAllowed, HttpResponseRedirect
from django.middleware.csrf import get_token
from django.template import loader
from django.urls import reverse
from django.utils import translation
from rolepermissions.checkers import has_permission

from dashboard.utils import get_user_groups, get_user_projects
from easm.i18n import LANGUAGES, _
from reNgine.definitions import (
    PERM_INITATE_SCANS_SUBSCANS, PERM_MODIFY_INTERESTING_LOOKUP, PERM_MODIFY_SCAN_CONFIGURATIONS,
    PERM_MODIFY_SCAN_REPORT, PERM_MODIFY_SCAN_RESULTS, PERM_MODIFY_SYSTEM_CONFIGURATIONS,
    PERM_MODIFY_TARGETS, PERM_MODIFY_WORDLISTS)

SCAN = PERM_INITATE_SCANS_SUBSCANS
CONFIG = PERM_MODIFY_SCAN_CONFIGURATIONS
SYSTEM = PERM_MODIFY_SYSTEM_CONFIGURATIONS
TARGETS = PERM_MODIFY_TARGETS
RESULTS = PERM_MODIFY_SCAN_RESULTS
REPORT = PERM_MODIFY_SCAN_REPORT
WORDS = PERM_MODIFY_WORDLISTS
LOOKUP = PERM_MODIFY_INTERESTING_LOOKUP
# Recording a decision: same rule as the ASM register (reNgine/asm/ui_views.py).
DECIDE = CONFIG
_CAN = {'scan': SCAN, 'config': CONFIG, 'system': SYSTEM, 'targets': TARGETS, 'results': RESULTS,
        'report': REPORT, 'words': WORDS, 'lookup': LOOKUP, 'decide': DECIDE}

ROLES = {'sys_admin': 'Administrateur', 'penetration_tester': 'Analyste sécurité',
         'auditor': 'Auditeur', 'unknown': 'Aucun rôle'}


def may(user, permission):
    return bool(user.is_authenticated and (user.is_superuser or has_permission(user, permission)))


def language(request):
    lang = request.COOKIES.get('easm_lang')
    return lang if lang in LANGUAGES else 'fr'


def _choice(request, name, allowed):
    value = request.COOKIES.get(f'easm_{name}')
    return value if value in allowed else allowed[0]


def frame(request):
    """What the outer frame needs, with or without a project."""
    return {
        'lang': language(request),
        'theme': _choice(request, 'theme', ('light', 'dark')),
        'nav': _choice(request, 'nav', ('full', 'mini')),
        'user': request.user,
        'csrf_token': get_token(request),
        'params': request.GET,
        'path': request.path,
        # The former interface greets every login in English: not here.
        'messages': [m for m in messages.get_messages(request)
                     if not str(m).startswith(('Hi @', 'You have been successfully logged out'))],
    }


def show(request, template, context=None, section='', status=200):
    """Render without Django's context processors: one of them calls an outside
    website, which would slow every page down when the network is closed."""
    from easm import data
    from easm.menu import SIDE, menu, page_of
    page, side = page_of(request), request.headers.get('X-Side') == '1'
    if side and page not in SIDE and status == 200:
        # A form sent from a record leads to another page: the browser goes there, and
        # the messages wait for it.
        return HttpResponse(status=204, headers={'X-Go': request.get_full_path()})
    ctx = frame(request)
    ctx.update(base='easm/side.html' if side else 'easm/base.html', page=page)
    project = getattr(request, 'easm_project', None)
    if side:
        ctx.update(project=project, can={name: may(request.user, permission) for name, permission in _CAN.items()})
    elif project is not None:
        can = {name: may(request.user, permission) for name, permission in _CAN.items()}
        ctx.update(
            project=project,
            projects=get_user_projects(request.user).order_by('name'),
            role=ROLES.get(get_user_groups(request.user), ROLES['unknown']),
            can=can, menu=menu(request, project, can), live=data.live_summary(project),
        )
    ctx['section'] = section
    ctx.update(context or {})
    response = HttpResponse(loader.get_template(f'easm/{template}').render(ctx), status=status)
    response['Vary'] = 'X-Side, Cookie'  # the same address gives a page or a record alone
    return response


def screen(see=None, act=None):
    """Wrap a view(request, project, ...).

    - The project comes from the address and must be one of the user's projects.
    - `see`: right needed to open the page. None: every member of the project.
    - `act`: right needed to send a form. None: the page accepts no form at all.
      'self': every member, for what only concerns themselves."""
    def decorate(view):
        @wraps(view)
        def wrapper(request, slug, *args, **kwargs):
            if not request.user.is_authenticated:
                return HttpResponseRedirect(f"{reverse('login')}?next={request.path}")
            project = get_user_projects(request.user).filter(slug=slug).first()
            if project is None:
                raise Http404
            project.easm_memo = {}  # see data.findings
            request.easm_project = project
            with translation.override(language(request)):
                if request.method not in ('GET', 'HEAD', 'POST'):
                    return HttpResponseNotAllowed(['GET', 'POST'])
                if see and not may(request.user, see):
                    return show(request, 'refused.html', status=403)
                if request.method == 'POST':
                    if act is None:
                        return HttpResponseNotAllowed(['GET'])
                    if act != 'self' and not may(request.user, act):
                        messages.error(request, _('Votre rôle ne permet pas cette action.'))
                        return HttpResponseRedirect(request.path)
                response = view(request, project, *args, **kwargs)
            if request.COOKIES.get('currentProjectId') != str(project.id):
                # Same cookie as the former interface: both stay on the same project.
                response.set_cookie('currentProjectId', project.id, path='/', samesite='Strict',
                                    httponly=True, secure=request.is_secure())
            return response
        return wrapper
    return decorate


def done(request, text, back=None, **fields):
    """Say that a decision is recorded. `back`: address that takes it back, with the
    fields to send there. The browser then shows « Annuler » beside the message."""
    undo = json.dumps({'url': back, 'fields': fields}) if back else ''
    messages.success(request, text, extra_tags=undo)


def go(project, name, *args, query=''):
    return HttpResponseRedirect(reverse(f'easm_{name}', args=[project.slug, *args]) + query)


def paginate(request, rows, per_page=50):
    return Paginator(rows, per_page).get_page(request.GET.get('page'))


def number(value):
    """An id typed in a form or an address, or None."""
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    return value if 0 < value < 2 ** 31 else None


def as_json(payload):
    return HttpResponse(json.dumps(payload), content_type='application/json')
