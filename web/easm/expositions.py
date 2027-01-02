"""The words of an exposure: its name, why it matters, what to do, and its history.
The register itself is in reNgine/asm/exposures.py."""
from django.utils import timezone
from django.utils.dateparse import parse_date

from easm import data
from easm.i18n import _, counted
from easm.templatetags.easm import day
from reNgine.asm.exposures import DATABASE, FILES, INSIDE, REMOTE, SENSITIVE

KINDS = {'service': 'Service sensible', 'certificate': 'Certificat', 'domain': 'Nom de domaine'}
STATUS = {'open': ('Présente', ''), 'reappeared': ('Réapparue', 'warn'), 'fixed': ('Réglée', 'ok'), 'not_exposed': ('Plus visible', 'off')}
CHECK = {'present': ('Toujours là', 'bad'), 'absent': ('Plus là', 'ok'), 'silent': ('Pas de réponse', 'warn'),
         'offline': ('Notre propre connexion est coupée', 'off'), 'refused': ('Hors du périmètre autorisé', 'off')}
# What a person can answer besides « À traiter »
ACCEPT = {'certificate': 'let_expire', 'domain': 'let_expire'}
ANSWER = {'remediate': 'À traiter', 'intended': 'C’est voulu', 'let_expire': 'À laisser expirer'}

NAME = {
    ('certificate', 'expired'): 'Certificat expiré', ('certificate', 'expiring'): 'Certificat à renouveler',
    ('certificate', 'self_signed'): 'Certificat signé par lui-même', ('certificate', 'mismatched'): 'Certificat fait pour un autre nom',
    ('domain', 'expired'): 'Nom de domaine expiré', ('domain', 'expiring'): 'Nom de domaine à renouveler'}
WHY = {
    REMOTE: 'Ce service permet de prendre la main sur un serveur. Ouvert à tout Internet, n’importe qui peut y essayer des mots de passe.',
    DATABASE: 'Une base de données ne devrait répondre qu’aux serveurs qui l’utilisent. Ouverte à tout Internet, une erreur de réglage suffit pour que ses données soient lues.',
    FILES: 'Ce service sert à échanger des fichiers, souvent sans chiffrement. Il est fait pour l’intérieur d’un réseau.',
    INSIDE: 'Ce service est fait pour l’intérieur d’un réseau. Il peut donner des informations sur vos machines.',
    ('certificate', 'expired'): 'Les navigateurs affichent une alerte à chaque visiteur, et les applications qui appellent ce site peuvent refuser la connexion.',
    ('certificate', 'expiring'): 'Après cette date, les navigateurs afficheront une alerte à chaque visiteur.',
    ('certificate', 'self_signed'): 'Aucune autorité ne garantit que ce site est bien le vôtre. Les navigateurs affichent une alerte, et vos visiteurs s’habituent à l’ignorer.',
    ('certificate', 'mismatched'): 'Le certificat est fait pour un autre nom que cette adresse. Les navigateurs affichent une alerte.',
    ('domain', 'expired'): 'Une autre personne peut acheter ce nom, puis recevoir vos e-mails et imiter votre site.',
    ('domain', 'expiring'): 'Si ce nom n’est pas renouvelé, une autre personne peut l’acheter, recevoir vos e-mails et imiter votre site.'}
FIX = {
    REMOTE: 'Fermer ce port sur Internet et passer par un VPN. Si ce n’est pas possible, le limiter à quelques adresses IP connues.',
    DATABASE: 'Fermer ce port sur Internet et n’autoriser que les serveurs qui en ont besoin.',
    FILES: 'Fermer ce port sur Internet. Pour échanger avec l’extérieur, utiliser SFTP ou HTTPS.',
    INSIDE: 'Fermer ce port sur Internet.',
    ('certificate', 'expired'): 'Installer un certificat renouvelé sur ce serveur, ou éteindre le site s’il ne sert plus.',
    ('certificate', 'expiring'): 'Renouveler le certificat et l’installer avant cette date.',
    ('certificate', 'self_signed'): 'Installer un certificat signé par une autorité reconnue, ou retirer ce site d’Internet.',
    ('certificate', 'mismatched'): 'Demander un certificat qui contient ce nom, ou retirer cette adresse.',
    ('domain', 'expired'): 'Le renouveler tout de suite chez votre bureau d’enregistrement.',
    ('domain', 'expiring'): 'Le renouveler chez votre bureau d’enregistrement, et activer le renouvellement automatique.'}


def _key(row):
    return SENSITIVE.get(row.port, INSIDE) if row.kind == 'service' else (row.kind, row.problem)


def name(row, problem=None):
    if row.kind == 'service':
        return _('{name} ouvert à Internet', name=data.SERVICE.get(row.port, _('Port {n}', n=row.port)))
    return _(NAME.get((row.kind, problem or row.problem), 'Exposition'))


def days_left(row):
    return (row.end - timezone.now()).days if row.end else None


def weight(row):
    """Order of the lists: what is already broken, what opens a door, then the end dates."""
    left = days_left(row)
    if row.problem == 'expired':
        return 0, left
    if row.kind == 'service':
        return {REMOTE: 1, DATABASE: 1}.get(_key(row), 3), row.first_seen.timestamp()
    return 2 if left is not None and left < 15 else 4, left if left is not None else 9999


def dress(rows):
    """Add to each row what the lists show."""
    for row in rows:
        row.name, row.left, row.hosts = name(row), days_left(row), row.facts.get('hosts') or [row.host]
        row.more, row.label, row.css = len(row.hosts) - 1, *STATUS[row.status]
        row.answer = '' if row.disposition == 'remediate' else ANSWER[row.disposition]
    return rows


def why(row):
    return _(WHY.get(_key(row), ''))


def fix(row):
    return _(FIX.get(_key(row), ''))


def sentence(row):
    """State of the row, in one sentence."""
    if row.status == 'fixed':
        by = row.events.filter(kind='confirmed').last()
        if by and row.closed_at == by.at:
            return _('Réglée, d’après {name}, le {day}.', name=by.author_name, day=day(row.closed_at))
        return {'service': _('Le port a été regardé de nouveau le {day} : il est fermé.', day=day(row.closed_at)),
                'certificate': _('Un autre certificat est en place depuis le {day}.', day=day(row.closed_at)),
                'domain': _('Le nom est renouvelé, constaté le {day}.', day=day(row.closed_at))}.get(row.kind, _('Réglée le {day}.', day=day(row.closed_at)))
    if row.status == 'not_exposed':
        return _('Le site ne montre plus ce certificat depuis le {day}. Personne n’a vu de certificat de remplacement.', day=day(row.closed_at))
    if row.status == 'reappeared':
        return _('Elle était réglée, elle est de nouveau là depuis le {day}.', day=day(row.last_seen))
    return _('Constatée le {first}, toujours là le {last}.', first=day(row.first_seen), last=day(row.last_seen))


def told(event):
    """One event in the activity of the first page."""
    label = {'seen': 'Exposition : {name}', 'back': 'Réapparue : {name}', 'worse': 'Exposition : {name}'}.get(event.kind, 'Réglée : {name}')
    return _(label, name=f'{name(event.exposure)}, {event.exposure.host}')


def history(row):
    """The journal, most recent first: [{'when', 'title', 'text', 'css', 'who'}]"""
    out = []
    for e in row.events.order_by('at', 'id'):
        d, line = e.details or {}, {'when': e.at, 'who': e.author_name, 'text': '', 'css': ''}
        if e.kind == 'check':
            label, line['css'] = CHECK.get(e.details.get('result'), ('?', ''))
            line['title'] = _('Revérifiée : {result}', result=_(label).lower())
        elif e.kind == 'decision':
            until = parse_date(d.get('until') or '')
            line['title'] = _('Décision : {what}', what=_(ANSWER.get(d.get('disposition'), '?')))
            line['text'] = (d.get('reason') or '') + (' (' + _('Jusqu’au {day}', day=day(until)) + ')' if until else '')
        elif e.kind == 'due':
            line.update(title=_('Décision arrivée à sa date de fin'), css='warn')
        elif e.kind == 'confirmed':
            line.update(title=_('Une personne confirme que c’est réglé'), css='ok', text=d.get('reason', ''))
        elif e.kind == 'closed':
            line.update(title=_(STATUS.get(d.get('status'), STATUS['fixed'])[0]), css='ok')
        elif e.kind == 'worse':
            line.update(title=name(row, d.get('problem')), css='bad', text=_('Avant : {what}.', what=name(row, d.get('before')).lower()))
        else:
            line['title'] = _('De nouveau là') if e.kind == 'back' else _('Vue pour la première fois')
        out.append(line)
    return out[::-1]


def left_text(row):
    """« dans 12 jours », « expiré depuis 3 jours » or nothing."""
    from easm.templatetags.easm import remaining
    return remaining(row.left) if row.left is not None else ''


def total(rows):
    return counted(len(rows), '{n} exposition', '{n} expositions')
