"""Menu of the interface, and the place of each page in it.

Every page is reachable in one click from any other: the groups unfold in place."""
from django.urls import reverse

from easm.i18n import _

# (key of the group, label, icon, [(page, label, right needed)])
GROUPS = (
    ('todo', 'À traiter', 'findings', (('findings', 'Failles', ''), ('expositions', 'Expositions', ''), ('settled', 'Réglées et acceptées', ''))),
    ('inventory', 'Inventaire', 'assets', (
        ('assets', 'Adresses', ''), ('domains', 'Domaines', ''), ('certificates', 'Certificats', ''), ('ports', 'Ports et services', ''),
        ('pages', 'Pages', ''), ('shots', 'Captures', ''), ('map', 'Carte', ''), ('traces', 'Traces publiques', ''))),
    ('discovery', 'Découverte', 'scans', (('leads', 'À examiner', ''), ('lookalikes', 'Noms ressemblants', ''), ('scans', 'Lancer un scan', ''), ('rhythm', 'Rythme', ''), ('history', 'Historique', ''))),
    ('stats', 'Statistiques', 'stats', (('charts', 'Correction', ''), ('exposure', 'Exposition', ''), ('watch', 'Surveillance', ''))),
    ('reports', 'Rapports', 'reports', None),
    ('settings', 'Réglages', 'settings', (
        ('scope', 'Périmètre', ''), ('engines', 'Moteurs', ''), ('lists', 'Listes et tests', 'words'), ('configs', 'Réglages des programmes', 'config'),
        ('services', 'Services externes', 'config'), ('programs', 'Programmes de scan', 'system'), ('platform', 'Plateforme', 'system'),
        ('users', 'Utilisateurs', 'system'), ('projects', 'Projets', 'system'))),
)
# Pages that belong to an entry of the menu without being one.
UNDER = {'finding': 'findings', 'exposition': 'expositions', 'asset': 'assets', 'domain': 'domains', 'scan': 'history', 'journal': 'history',
         'scan_list': 'history', 'single': 'history', 'planned': 'rhythm', 'range': 'leads', 'engine': 'engines', 'engine_new': 'engines', 'summary': 'reports',
         'threats': 'platform', 'settings': 'scope'}
# Pages shown beside a list when they are opened from it.
SIDE = ('finding', 'exposition', 'asset', 'domain')
OPEN = 'todo.inventory.discovery'  # unfolded until the person decides otherwise


def page_of(request):
    match = getattr(request, 'resolver_match', None)
    return (match.url_name or '').removeprefix('easm_') if match else ''


def counts(project):
    """Numbers beside the entries. Each one is a simple count."""
    from easm import data
    from startScan.models import LEAD_WAITING, Lead
    from targetApp.models import Domain
    return {'findings': data.todo(project).count(), 'expositions': data.exposures_todo(project).count(),
            'leads': Lead.objects.filter(project=project, answer=LEAD_WAITING).count(),
            'assets': data.count_hosts(project), 'domains': Domain.objects.filter(project=project).count()}


def menu(request, project, can):
    page = page_of(request)
    here, numbers = UNDER.get(page, page), counts(project)
    unfolded = (request.COOKIES.get('easm_open') or OPEN).split('.')

    def entry(name, label):
        return {'name': name, 'label': label, 'url': reverse(f'easm_{name}', args=[project.slug]), 'here': name == here, 'n': numbers.get(name)}
    out = [{**entry('today', 'Vue d’ensemble'), 'icon': 'today'}]
    for key, label, icon, pages in GROUPS:
        if pages is None:
            out.append({**entry(key, label), 'icon': icon})
            continue
        kids = [entry(name, text) for name, text, right in pages if not right or can.get(right)]
        inside = any(k['here'] for k in kids)
        out.append({'name': key, 'label': label, 'icon': icon, 'kids': kids, 'here': inside, 'open': inside or key in unfolded,
                    'hot': key == 'discovery' and numbers['leads']})
    return out


def titles(items):
    """[(name, address)] for the quick search: « Inventaire, Certificats »"""
    out = []
    for item in items:
        for kid in item.get('kids') or [item]:
            out.append({'label': _(kid['label']), 'group': _(item['label']) if item.get('kids') else '', 'url': kid['url']})
    return out
