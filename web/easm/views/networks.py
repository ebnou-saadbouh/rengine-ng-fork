"""One range of IP addresses: who has it, is it ours, and which machines answer in it."""
from ipaddress import ip_network

from django.contrib import messages
from django.shortcuts import get_object_or_404
from django.utils import timezone

from easm import actions, data
from easm.base import CONFIG, SCAN, TARGETS, as_json, go, may, screen, show
from easm.i18n import _, counted
from easm.models import APPROVED, CANDIDATE, DEPENDENCY, AssetNote

PROBLEMS = {'tool': 'Naabu, le programme qui cherche les machines, n’a pas terminé. Ce qu’il a trouvé avant est gardé. Regardez Réglages, Programmes de scan, puis cherchez de nouveau.',
            'scope': 'La recherche n’est pas partie : cette plage n’est pas à vous, ou elle est hors du périmètre autorisé.'}
# A machine that says yes to more doors than this is a firewall that answers for everybody.
TOO_OPEN = 25


def mark(request, project, name, state):
    """What a person said of an address of the inventory."""
    row, _new = AssetNote.objects.get_or_create(project=project, name=name)
    row.state, row.updated_by, row.updated_by_name = state, request.user, request.user.username
    row.save()


def after_answer(request, project, row, answer):
    """The answer given for a range is the one of its addresses, except for those a person
    already answered about one by one."""
    from reNgine.asm import leads, networks
    from startScan.models import LEAD_WAITING, Lead, Subdomain
    ips = list(networks.hosts_of(project, row.name))
    told = set(Lead.objects.filter(project=project, kind='ip', name__in=ips).exclude(answer=LEAD_WAITING).values_list('name', flat=True))
    rows = Subdomain.objects.filter(target_domain__project=project, name__in=ips).exclude(name__in=told)
    for name in rows.order_by().values_list('name', flat=True).distinct():
        mark(request, project, name, {'ours': APPROVED, 'provider': DEPENDENCY}.get(answer, CANDIDATE))
    leads.sync(project)


def add_typed(request, project, text):
    """A range that the person knows. Returns it, or None with the reason in a message."""
    from reNgine.asm import networks
    from reNgine.asm.leads import reply
    from startScan.models import Lead
    try:
        net = ip_network((text or '').strip(), strict=False)
    except ValueError:
        messages.error(request, _('Écrivez une plage comme 203.0.113.0/24.'))
        return None
    if net.prefixlen < networks.WIDEST[net.version]:
        messages.error(request, _('Cette plage est trop grande. Le maximum est /16 en IPv4 et /32 en IPv6.'))
        return None
    if not networks.public(net.network_address):
        messages.error(request, _('Cette plage n’existe pas sur Internet : c’est une plage privée ou réservée.'))
        return None
    now = timezone.now()
    row, _new = Lead.objects.get_or_create(project=project, name=str(net), defaults={
        'kind': 'range', 'strength': 3, 'first_seen': now, 'last_seen': now, 'reasons': [{'why': 'typed', 'via': request.user.username, 'strength': 3}]})
    reply(row, 'ours', request.user)
    after_answer(request, project, row, 'ours')
    return row


def _change(request, project, row):
    from reNgine.asm import networks
    from reNgine.asm.scope import is_host_allowed
    from startScan.models import NetworkSearch, ScopeRule
    from targetApp.models import Domain, Organization
    do, back = request.POST.get('do'), go(project, 'range', row.id)
    if do in ('search', 'stop') and not may(request.user, SCAN):
        messages.error(request, _('Votre rôle ne permet pas de lancer un test.'))
    elif do == 'stop':
        if NetworkSearch.objects.filter(lead=row, done_at=None).update(done_at=timezone.now()):
            messages.success(request, _('Recherche arrêtée. Ce qui était trouvé est gardé.'))
    elif do == 'search':
        if row.answer != 'ours':
            messages.error(request, _('Répondez d’abord que cette plage est à vous.'))
        elif not networks.can_sweep(row.name):
            messages.error(request, _('Cette plage est trop grande pour une seule recherche.'))
        elif not is_host_allowed(project, row.name)[0]:
            messages.error(request, _('Cette plage est hors du périmètre autorisé.'))
        else:
            networks.ask(project, request.user, row)
    elif do == 'allow':
        if not may(request.user, CONFIG):
            messages.error(request, _('Votre rôle ne permet pas de changer le périmètre.'))
        elif row.answer == 'ours':
            ScopeRule.objects.update_or_create(project=project, pattern=row.name, defaults={'is_active': True, 'mandate_reference': _(
                'Confirmé à nous par {name} le {day}', name=request.user.username, day=f'{timezone.localdate():%Y-%m-%d}')})
            messages.success(request, _('Plage ajoutée au périmètre autorisé.'))
    elif do == 'add' and row.answer == 'ours':
        last = row.searches.order_by('-id').first()
        found = {m['ip'] for m in (last.machines if last else [])}
        ips = [ip for ip in request.POST.getlist('ip') if ip in found]  # only what the search found
        group = Organization.objects.filter(name=row.name).first()
        if group is None and ips:
            group = Organization.objects.create(name=row.name, project=project, insert_date=timezone.now())
        elif group and group.project_id != project.id:
            group = None
        added, refused = actions.add_domains(project, ' '.join(ips), group=group) if ips else ([], [])
        if not ips:
            messages.error(request, _('Aucune ligne sélectionnée.'))
        if refused:
            messages.warning(request, _('Non ajouté : {names}.', names=' ; '.join(f'{n} ({_(why)})' for n, why in refused[:20])))
        if added:
            actions.extend_rhythm(project, request.user)
            messages.success(request, counted(len(added), '{n} machine ajoutée. Choisissez maintenant comment la regarder.', '{n} machines ajoutées. Choisissez maintenant comment les regarder.'))
            if may(request.user, SCAN):
                ids = Domain.objects.filter(project=project, name__in=added).values_list('id', flat=True)
                return go(project, 'scans', query='?' + (f'group={group.id}' if group and len(ids) > 50 else '&'.join(f'domain={i}' for i in ids)))
    else:
        messages.error(request, _('Choix invalide.'))
    return back


@screen(act=TARGETS)
def ip_range(request, project, lead_id):
    from easm.views.discovery import ANSWERS, LINK, reasons
    from reNgine.asm import networks
    from reNgine.asm.exposures import SENSITIVE
    from reNgine.asm.scope import is_host_allowed
    from startScan.models import Lead
    from targetApp.models import Domain
    row = get_object_or_404(Lead, pk=lead_id, project=project, kind='range')
    if request.method == 'POST':
        return _change(request, project, row)
    net = ip_network(row.name)
    known = networks.hosts_of(project, row.name)
    followed = set(Domain.objects.filter(project=project).values_list('name', flat=True))
    last = row.searches.order_by('-id').first()
    machines = [{**m, 'here': m['ip'] in known or m['ip'] in followed, 'all': len(m['ports']) > TOO_OPEN,
                 'doors': [{'n': n, 'label': data.SERVICE.get(n, ''), 'bad': n in SENSITIVE} for n in m['ports']]} for m in (last.machines if last else [])]
    count = len(networks.doors())
    return show(request, 'range.html', {
        'x': row, 'whys': reasons(row), 'word': dict(ANSWERS).get(row.answer, 'À examiner'), 'link': LINK.get(row.strength, ''), 'answers': ANSWERS,
        'net': networks.owners([net.network_address]).get(str(net.network_address)), 'size': net.num_addresses, 'known': known.items(),
        'last': last, 'running': networks.running(project, row), 'machines': machines, 'fresh': sum(not m['here'] for m in machines),
        'problem': PROBLEMS.get(last.problem, '') if last else '', 'sweepable': networks.can_sweep(row.name), 'doors': count,
        'minutes': max(1, round(net.num_addresses * count * networks.WAIT / networks.RATE / 60)) if networks.can_sweep(row.name) else 0,
        'allowed': is_host_allowed(project, row.name)[0]}, 'scans')


@screen()
def range_state(request, project, lead_id):
    from reNgine.asm import networks
    from startScan.models import Lead
    now = networks.running(project, get_object_or_404(Lead, pk=lead_id, project=project, kind='range'))
    return as_json({'state': f'busy{now.asked}' if now else 'idle'})


@screen()
def registries_state(request, project):
    from reNgine.asm import networks
    return as_json({'state': 'busy' if networks.running(project) else 'idle'})
