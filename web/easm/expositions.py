"""The words of an exposure: its name, why it matters, what to do, and its history.
The register itself is in reNgine/asm/exposures.py."""
from django.utils import timezone
from django.utils.dateparse import parse_date

from easm import data
from easm.i18n import _, counted
from easm.templatetags.easm import day
from reNgine.asm.exposures import DATABASE, FILES, INSIDE, REMOTE, SENSITIVE

KINDS = {'service': 'Service sensible', 'certificate': 'Certificat', 'domain': 'Nom de domaine', 'email': 'Protection e-mail', 'abandoned': 'Nom abandonné'}
STATUS = {'open': ('Présente', ''), 'reappeared': ('Réapparue', 'warn'), 'fixed': ('Réglée', 'ok'), 'not_exposed': ('Plus visible', 'off')}
CHECK = {'present': ('Toujours là', 'bad'), 'absent': ('Plus là', 'ok'), 'silent': ('Pas de réponse', 'warn'),
         'offline': ('Notre propre connexion est coupée', 'off'), 'refused': ('Hors du périmètre autorisé', 'off')}
# What a person can answer besides « À traiter »
ACCEPT = {'certificate': 'let_expire', 'domain': 'let_expire'}
ANSWER = {'remediate': 'À traiter', 'intended': 'C’est voulu', 'let_expire': 'À laisser expirer'}

NAME = {
    ('certificate', 'expired'): 'Certificat expiré', ('certificate', 'expiring'): 'Certificat à renouveler',
    ('certificate', 'self_signed'): 'Certificat signé par lui-même', ('certificate', 'mismatched'): 'Certificat fait pour un autre nom',
    ('domain', 'expired'): 'Nom de domaine expiré', ('domain', 'expiring'): 'Nom de domaine à renouveler',
    ('email', 'spf_open'): 'SPF ouvert à tout le monde', ('email', 'no_dmarc'): 'Aucune règle DMARC', ('email', 'no_spf'): 'Aucune règle SPF',
    ('email', 'spf_many'): 'Plusieurs règles SPF', ('email', 'spf_weak'): 'SPF sans règle de refus', ('email', 'dmarc_none'): 'DMARC sans effet',
    ('abandoned', 'claimable'): 'Nom que quelqu’un peut reprendre', ('abandoned', 'unregistered'): 'Nom qui mène à un domaine absent',
    ('abandoned', 'dead_end'): 'Nom qui ne mène plus à rien'}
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
    ('domain', 'expiring'): 'Si ce nom n’est pas renouvelé, une autre personne peut l’acheter, recevoir vos e-mails et imiter votre site.',
    ('email', 'spf_open'): 'La règle SPF de ce domaine autorise tous les serveurs du monde à envoyer des e-mails en votre nom.',
    ('email', 'no_dmarc'): 'Rien ne dit aux messageries quoi faire d’un faux e-mail envoyé avec ce domaine. Un faux message peut arriver chez vos clients avec votre nom.',
    ('email', 'no_spf'): 'Aucune liste ne dit quels serveurs ont le droit d’envoyer des e-mails pour ce domaine.',
    ('email', 'spf_many'): 'Ce domaine publie plusieurs règles SPF. Les messageries n’en acceptent qu’une : elles les ignorent toutes.',
    ('email', 'spf_weak'): 'La règle SPF ne dit pas quoi faire des serveurs qui ne sont pas dans la liste. Elle n’arrête donc rien.',
    ('email', 'dmarc_none'): 'La règle DMARC observe seulement (p=none). Un faux e-mail envoyé avec ce domaine n’est pas bloqué.',
    ('abandoned', 'claimable'): 'Ce nom vous appartient, mais il mène à un service en ligne supprimé. Un inconnu peut recréer ce service : il déciderait alors de ce que votre nom affiche.',
    ('abandoned', 'unregistered'): 'Ce nom vous appartient, mais il mène à un domaine absent du DNS public. S’il est à vendre, celui qui l’achète décide de ce que votre nom affiche.',
    ('abandoned', 'dead_end'): 'Ce nom vous appartient, mais il mène à une adresse qui n’existe plus. C’est souvent un oubli après la fin d’un service.'}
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
    ('domain', 'expiring'): 'Le renouveler chez votre bureau d’enregistrement, et activer le renouvellement automatique.',
    ('email', 'spf_open'): 'Remplacer « +all » par « -all » dans la règle SPF, après avoir listé vos vrais serveurs d’envoi.',
    ('email', 'no_dmarc'): 'Publier une règle DMARC. Commencer par « p=none » avec une adresse de rapport, puis passer à « p=quarantine » et « p=reject » quand vos vrais envois sont reconnus.',
    ('email', 'no_spf'): 'Publier une règle SPF qui liste vos serveurs d’envoi et finit par « -all ».',
    ('email', 'spf_many'): 'Réunir toutes les règles SPF en une seule.',
    ('email', 'spf_weak'): 'Finir la règle SPF par « -all ».',
    ('email', 'dmarc_none'): 'Lire les rapports DMARC, corriger les envois légitimes qui échouent, puis passer à « p=quarantine » et « p=reject ».',
    ('abandoned', 'claimable'): 'Supprimer ce nom de votre DNS, ou recréer vous-même le service.',
    ('abandoned', 'unregistered'): 'Supprimer ce nom de votre DNS, ou acheter ce domaine si vous en avez besoin.',
    ('abandoned', 'dead_end'): 'Supprimer ce nom de votre DNS s’il ne sert plus.'}
PARKED = ('Ce domaine ne reçoit aucun e-mail. S’il n’en envoie pas non plus, deux règles suffisent : SPF « v=spf1 -all » et DMARC « v=DMARC1; p=reject ».')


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
    if row.kind in ('email', 'abandoned'):
        return {'claimable': 0, 'unregistered': 0, 'spf_open': 1, 'dmarc_none': 5, 'dead_end': 5}.get(row.problem, 3), row.first_seen.timestamp()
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
    if row.kind == 'email' and not row.facts.get('mx') and not row.facts.get('spf'):
        return _(PARKED)
    return _(FIX.get(_key(row), ''))


def also(row):
    """The other problems of the same domain: one exposure, several things to fix."""
    return [{'name': name(row, p), 'fix': _(FIX.get((row.kind, p), ''))} for p in row.facts.get('problems') or [] if p != row.problem]


def sentence(row):
    """State of the row, in one sentence."""
    if row.status == 'fixed':
        by = row.events.filter(kind='confirmed').last()
        if by and row.closed_at == by.at:
            return _('Réglée, d’après {name}, le {day}.', name=by.author_name, day=day(row.closed_at))
        return {'service': _('Le port a été regardé de nouveau le {day} : il est fermé.', day=day(row.closed_at)),
                'certificate': _('Un autre certificat est en place depuis le {day}.', day=day(row.closed_at)),
                'email': _('Les règles du domaine ont été relues le {day} : elles sont bonnes.', day=day(row.closed_at)),
                'abandoned': _('Revérifié le {day} : ce nom mène quelque part, ou il n’est plus dans le DNS.', day=day(row.closed_at)),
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
