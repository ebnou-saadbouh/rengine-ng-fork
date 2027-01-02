"""Discovery: names found around ours that nobody has recognised yet, and the rhythm."""
from django.contrib import messages
from django.urls import reverse
from django.utils import timezone

from easm import actions, data
from easm.base import CONFIG, SCAN, TARGETS, as_json, done, go, may, number, paginate, screen, show
from easm.i18n import _, counted
from easm.models import APPROVED, CANDIDATE, DEPENDENCY
from easm.views.exposures import refresh
from easm.views.networks import add_typed, after_answer, mark

WHY = {'certificate': 'Nommé dans le même certificat que {via}.', 'shared_certificate': 'Nommé dans un certificat partagé avec beaucoup d’autres domaines, dont {via}.',
       'extension': 'Même nom que {via}, avec une autre extension.', 'whois': 'Enregistré par le même titulaire que {via}, d’après le registre des domaines.',
       'address': 'Le serveur de {via} répond à cette adresse.',
       'range': 'Le registre des adresses IP la donne à « {via} », un nom comme le vôtre.', 'range_inside': 'Contient des adresses derrière vos noms : {via}.',
       'range_many': 'Plusieurs de vos adresses sont dans cette petite plage, donnée à « {via} ».',
       'range_owner': 'Donnée au même titulaire, « {via} », d’après le registre des adresses IP.',
       'range_as': 'Annoncée sur Internet par le réseau {via}, un nom comme le vôtre.', 'typed': 'Ajoutée par {via}.'}
LINK = {3: 'Lien fort', 2: 'Lien moyen', 1: 'Lien faible'}
ANSWERS = (('ours', 'À nous'), ('provider', 'Prestataire'), ('not_ours', 'Pas à nous'))


def reasons(row):
    return [_(WHY.get(r['why'], ''), via=r.get('via') or '?') for r in row.reasons]


@screen(act=TARGETS)
def leads(request, project):
    from reNgine.asm import networks
    from reNgine.asm.leads import reply
    from startScan.models import LEAD_WAITING, Lead, NetworkSearch
    from targetApp.models import Domain
    mine = Lead.objects.filter(project=project)
    if request.method == 'POST':
        if request.POST.get('do') == 'registries':
            networks.ask(project, request.user)
            return go(project, 'leads')
        if request.POST.get('do') == 'range':
            row = add_typed(request, project, request.POST.get('range'))
            return go(project, 'range', row.id) if row else go(project, 'leads', query='?view=ranges')
        ids, answer = request.POST.getlist('id'), request.POST.get('answer')
        if ':' in request.POST.get('one', ''):  # the buttons of one line
            one, answer = request.POST['one'].split(':', 1)
            ids = [one]
        rows = list(mine.filter(pk__in=[i for i in map(number, ids) if i]))
        back = go(project, 'leads', query=f'?{request.GET.urlencode()}' if request.GET else '')
        if not rows:
            messages.error(request, _('Aucune ligne sélectionnée.'))
        elif answer == 'add':
            _follow(request, project, rows, allow=may(request.user, CONFIG))
        elif answer not in dict(ANSWERS) and answer != LEAD_WAITING:
            messages.error(request, _('Choix invalide.'))
        else:
            for row in rows:
                reply(row, answer, request.user)
                if row.kind == 'ip':  # the address is already in the inventory: same answer there
                    mark(request, project, row.name, {'ours': APPROVED, 'provider': DEPENDENCY}.get(answer, CANDIDATE))
                elif row.kind == 'range':
                    after_answer(request, project, row, answer)
            if answer == LEAD_WAITING:
                messages.success(request, _('La question est posée de nouveau.'))
            elif answer == 'ours' and any(r.kind == 'domain' for r in rows):
                _follow(request, project, [r for r in rows if r.kind == 'domain'])
            else:
                text = rows[0].name if len(rows) == 1 else counted(len(rows), '{n} élément', '{n} éléments')
                done(request, f'{text} : {_(dict(ANSWERS)[answer]).lower()}.', reverse('easm_leads', args=[project.slug]), id=[r.pk for r in rows], answer=LEAD_WAITING)
                if answer == 'ours' and len(rows) == 1 and rows[0].kind == 'range':
                    return go(project, 'range', rows[0].pk)  # the next step is there
        return back
    refresh(project)
    answered, ranges = request.GET.get('view') == 'answered', request.GET.get('view') == 'ranges'
    ours = mine.filter(kind='range', answer='ours')
    rows = ours.order_by('name') if ranges else mine.exclude(answer=LEAD_WAITING).order_by('-answered_at', 'name') if answered else mine.filter(answer=LEAD_WAITING).order_by('-strength', 'kind', 'name')
    followed = set(Domain.objects.filter(project=project).values_list('name', flat=True))
    page = paginate(request, rows)
    owners = networks.owners([r.name for r in page.object_list if r.kind == 'ip'])
    for row in page.object_list:
        row.whys, row.net = reasons(row), owners.get(row.name)
        row.link, row.word = LINK.get(row.strength, ''), dict(ANSWERS).get(row.answer, '')
        row.missing = row.answer == 'ours' and row.kind == 'domain' and row.name not in followed
    return show(request, 'leads.html', {
        'page': page, 'total': page.paginator.count, 'answered': answered or ranges, 'ranges': ranges, 'n_ranges': ours.count(),
        'asking': networks.running(project), 'asked': NetworkSearch.objects.filter(project=project, lead=None).order_by('-id').first(),
        'has_ips': bool(networks.addresses(project)), 'waiting': mine.filter(answer=LEAD_WAITING).count(),
        'n_answered': mine.exclude(answer=LEAD_WAITING).count(), 'answers': ANSWERS, 'scanned': data.scans(project).filter(scan_status=2).exists()}, 'scans')


def _follow(request, project, rows, allow=False):
    """Put domains that are ours in the list of domains. The scope stays a separate
    decision: « à nous » is not yet « we may test it »."""
    from reNgine.asm.scope import is_host_allowed
    from startScan.models import ScopeRule
    from targetApp.models import Domain
    outside = [r.name for r in rows if not is_host_allowed(project, r.name)[0]]
    if outside and allow:
        for name in outside:
            ScopeRule.objects.update_or_create(project=project, pattern=name, defaults={
                'is_active': True, 'mandate_reference': _('Confirmé à nous par {name} le {day}', name=request.user.username, day=f'{timezone.localdate():%Y-%m-%d}')})
        outside = []
    names = [r.name for r in rows if r.name not in outside]
    added, refused = actions.add_domains(project, ' '.join(names)) if names else ([], [])
    refused = [(n, why) for n, why in refused if not Domain.objects.filter(project=project, name=n).exists()]
    if added:
        actions.extend_rhythm(project, request.user)
        messages.success(request, _('Ajouté aux domaines : {names}. Le prochain scan les regardera.', names=', '.join(added)))
    if outside:
        messages.warning(request, _('À nous, mais hors du périmètre autorisé : {names}. Retrouvez-les dans « Déjà répondues » pour les ajouter.', names=', '.join(outside)))
    if refused:
        messages.warning(request, _('Non ajouté : {names}.', names=' ; '.join(f'{n} ({_(why)})' for n, why in refused[:20])))


# ------------------------------------------------------------------ look-alikes

HOW = {'same': 'Une lettre qui se ressemble', 'ending': 'Une autre extension', 'word': 'Un mot ajouté', 'missing': 'Une lettre oubliée', 'double': 'Une lettre en double',
       'swap': 'Deux lettres inversées', 'hyphen': 'Un tiret ajouté', 'near': 'Une touche voisine du clavier'}
VERDICTS = (('bad', 'Suspect'), ('ours', 'À nous'), ('harmless', 'Sans danger'))
PROBLEMS = {'liar': 'Le réseau de ce serveur donne une réponse pour tous les noms, même inventés. Rien ne peut être conclu d’ici.',
            'silent': 'La plupart des questions sont restées sans réponse. Vérifiez la connexion du serveur, puis cherchez de nouveau.'}


@screen(act=TARGETS)
def lookalikes(request, project):
    """Registered domains that look like ours. The DNS is asked, never the domains."""
    from reNgine.asm import lookalikes as finder
    from startScan.models import Lookalike, LookalikeSearch
    from targetApp.models import Domain
    mine = Lookalike.objects.filter(project=project)
    if request.method == 'POST':
        back = go(project, 'lookalikes', query=f'?{request.GET.urlencode()}' if request.GET else '')
        if request.POST.get('do') == 'search':
            finder.ask(project, request.user)
            return back
        ids, answer = request.POST.getlist('id'), request.POST.get('answer')
        if ':' in request.POST.get('one', ''):  # the buttons of one line
            one, answer = request.POST['one'].split(':', 1)
            ids = [one]
        rows = mine.filter(pk__in=[i for i in map(number, ids) if i])
        if answer != '' and answer not in dict(VERDICTS):
            messages.error(request, _('Choix invalide.'))
        elif n := rows.update(answer=answer, answered_by_name=request.user.username, answered_at=timezone.now()):
            messages.success(request, counted(n, '{n} nom classé.', '{n} noms classés.'))
        else:
            messages.error(request, _('Aucune ligne sélectionnée.'))
        return back
    view = request.GET.get('view') if request.GET.get('view') in dict(VERDICTS) else ''
    page = paginate(request, mine.filter(answer=view).order_by('-mail', '-site', 'root', 'name'))
    for row in page.object_list:
        row.why = _(HOW.get(row.how, ''))
    last = LookalikeSearch.objects.filter(project=project).order_by('-id').first()
    return show(request, 'lookalikes.html', {
        'page': page, 'total': page.paginator.count, 'view': view, 'verdicts': VERDICTS, 'last': last, 'running': finder.running(project),
        'picks': [('', 'À classer', mine.filter(answer='').count())] + [(k, label, mine.filter(answer=k).count()) for k, label in VERDICTS],
        'problem': PROBLEMS.get(last.problem, '') if last else '', 'suspects': '\n'.join(mine.filter(answer='bad').order_by('name').values_list('name', flat=True)),
        'has_domains': Domain.objects.filter(project=project).exists()}, 'scans')


@screen()
def lookalikes_state(request, project):
    from reNgine.asm import lookalikes as finder
    return as_json({'state': 'busy' if finder.running(project) else 'idle'})


# ---------------------------------------------------------------------- rhythm

PACES = (('week', 'Chaque semaine', 'Le rythme conseillé par Microsoft pour la découverte.'),
         ('month', 'Chaque mois', 'Pour une surface qui change peu.'),
         ('hand', 'Seulement quand je lance', 'Rien d’automatique. La vue d’ensemble rappelle la date du dernier scan.'))


@screen(act=SCAN)
def rhythm(request, project):
    from targetApp.models import Domain
    if request.method == 'POST':
        pace, day, hour = request.POST.get('pace'), request.POST.get('day', ''), request.POST.get('hour', '')
        if pace not in {p[0] for p in PACES} or (pace != 'hand' and not (day in list('0123456') and hour.isdigit() and int(hour) < 24)):
            messages.error(request, _('Choix invalide.'))
        elif pace != 'hand' and actions.complete_engine() is None:
            messages.error(request, _('Le moteur « Tout regarder » n’existe plus. Recréez-le dans Réglages, Moteurs.'))
        else:
            actions.set_rhythm(project, request.user, pace, int(day or 1), int(hour or 2))
            messages.success(request, _('Rythme enregistré.'))
        return go(project, 'rhythm')
    planned = data.planned(project)
    mine = [t for t in planned if t.description == actions.RHYTHM]
    for t in planned:
        t.words, t.next = data.rhythm(t), data.next_run(t)
    pace, day, hour = actions.rhythm_of(mine)
    domains = Domain.objects.filter(project=project).order_by('name')
    return show(request, 'rhythm.html', {
        'paces': PACES, 'pace': pace, 'day': str(day), 'hour': hour, 'hours': range(24), 'days': [(str(i), data.WEEK[i]) for i in (1, 2, 3, 4, 5, 6, 0)],
        'mine': sorted((t for t in mine if t.enabled), key=lambda t: (t.next is None, t.next)), 'others': [t for t in planned if t not in mine],
        'domains': domains.count(), 'last': data.scans(project).filter(scan_status=2).first(),
    }, 'scans')
