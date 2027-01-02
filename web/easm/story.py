"""The state and the history of a finding, told in the language of the page."""
from django.utils.dateparse import parse_date

from easm import data
from easm.i18n import _, stored
from easm.templatetags.easm import day

CHECK = {'present': ('Toujours présente', 'bad'), 'absent': ('Plus présente', 'ok'),
         'unreachable': ('Service injoignable', 'off'), 'blocked': ('Test bloqué', 'warn'),
         'inconclusive': ('Impossible à vérifier', '')}
# Why a priority changed: {source: {more urgent?: sentence}}
PRIORITY_WHY = {'kev': {True: 'Ajoutée à la liste KEV de la CISA : des attaquants l’exploitent déjà.', False: 'Retirée de la liste KEV de la CISA.'},
                'epss': {True: 'Son score EPSS a augmenté.', False: 'Son score EPSS a baissé.'}}


def last_check(lc):
    """Short text for the lists: what the last recheck said."""
    if lc.disposition != 'remediate':
        return _('Jusqu’au {day}', day=day(lc.review_date)) if lc.review_date else _('Décision de l’équipe')
    if not lc.last_check_result:
        return _('Pas encore revérifiée')
    return _(CHECK[lc.last_check_result][0])


def sentence(lc):
    """Why the finding is in this state, in one or two sentences. Same rules as the
    ASM register (reNgine/asm/ui_views.py)."""
    from reNgine.asm.recheck import can_be_confirmed, is_unsigned, why_not_recheckable
    if lc.status == 'fixed':
        by_hand = lc.events.filter(kind='confirmed').last()
        if by_hand and by_hand.occurred_at > max(filter(None, (
                lc.last_seen_date, lc.last_checked_at if lc.last_check_result == 'absent' else None,
                lc.first_seen_date))):
            return _('Correction confirmée par {name} le {day}. Si la faille est revue, elle redeviendra « Réapparue ».',
                     name=by_hand.author_name, day=day(by_hand.occurred_at))
        if lc.fix_verified:
            if lc.last_check_result == 'absent':
                return _('Le même test a été refait le {day} : le service répond et la faille n’y est plus.',
                         day=day(lc.last_checked_at))
            return _('Le même test a été refait : le service répondait et la faille n’y était plus.')
        return _('Classée par l’ancienne règle (absente de deux scans), jamais revérifiée.')
    if lc.status == 'not_exposed':
        return _('Le service ne répond plus depuis le {day}. La faille n’a pas été corrigée : si le service est '
                 'rallumé avec elle, elle redeviendra « Réapparue ».', day=day(lc.unreachable_since))
    if is_unsigned(lc):
        return _('Trouvée par un test non officiel, que l’équipe de Nuclei n’a pas validé : la faille n’existe '
                 'peut-être pas. Une personne doit vérifier, puis choisir « Faux positif » ou « Confirmer la correction ».')
    if lc.unreachable_since:
        return _('Non vérifiée : le service ne répond plus depuis le {day}. Elle passera « Plus exposée » si '
                 'plusieurs contrôles le confirment.', day=day(lc.unreachable_since))
    if lc.last_check_result == 'blocked' and can_be_confirmed(lc):
        last = lc.events.filter(kind='check').last()
        return _('À confirmer par une personne.') + ' ' + stored((last.details or {}).get('reason', '') if last else '')
    if lc.last_check_result == 'inconclusive' and lc.last_checked_at > (lc.last_seen_date or lc.last_checked_at):
        return _('Non vérifiée : la dernière revérification n’a pas permis de conclure (voir l’historique).')
    if lc.consecutive_missing and why_not_recheckable(lc) and can_be_confirmed(lc):
        return _('Vue pour la dernière fois le {day}. L’outil ne sait pas refaire ce test : si elle est corrigée, '
                 'une personne doit le confirmer.', day=day(lc.last_seen_date))
    if lc.status == 'reappeared':
        return _('Elle avait disparu, elle est de nouveau là depuis le {day}.', day=day(lc.last_seen_date))
    if lc.status == 'new':
        return _('Vue pour la première fois le {day}.', day=day(lc.first_seen_date))
    return _('Présente à la dernière observation, le {day}.', day=day(lc.last_seen_date))


def history(lc, limit=100):
    """The journal, most recent first. Scans that say the same thing one after the
    other share one line."""
    from reNgine.asm.lifecycle import compute_state
    events = list(lc.events.all())
    became = {event.pk: status for event, status in compute_state(events).transitions}
    lines = []
    for e in events:
        details, status = e.details or {}, became.get(e.pk)
        line = {'kind': e.kind, 'first': e.occurred_at, 'last': e.occurred_at, 'count': 1, 'css': '', 'text': '',
                'scan_id': e.scan_id, 'who': e.author_name, 'became': data.STATUS.get(status)}
        if e.kind in ('seen', 'seen_alone', 'not_seen'):
            line['title'] = _({'seen': 'Vue par un scan', 'not_seen': 'Non vue par un scan'}.get(e.kind, 'Vue par un test d’une seule adresse'))
            line['text'] = _(data.engine_label(details.get('engine') or ''))
            before = lines[-1] if lines else None
            if before and before['kind'] == e.kind and not status and before['text'] == line['text']:
                before.update(last=e.occurred_at, count=before['count'] + 1, scan_id=e.scan_id)
                continue
        elif e.kind == 'check':
            title, line['css'] = CHECK.get(e.result, ('?', ''))
            line['title'] = _('Revérifiée : {result}', result=_(title).lower())
            line['text'] = stored(details.get('reason', ''))
            if details.get('codes'):
                line['text'] += ' ' + _('Réponse au test : {codes}.', codes=', '.join(map(str, details['codes'])))
        elif e.kind == 'confirmed':
            line.update(title=_('Correction confirmée'), css='ok', text=details.get('reason', ''))
        elif e.kind == 'decision':
            until = parse_date(details.get('review_date') or '')
            line['title'] = _('Décision : {what}', what=_(data.DECISION.get(details.get('disposition'), '?')))
            line['text'] = (details.get('reason') or '') + (' (' + _('Jusqu’au {day}', day=day(until)) + ')' if until else '')
        elif e.kind == 'expired':
            line.update(title=_('Décision arrivée à sa date de fin'), css='warn', 
                        text=_('« {what} » est arrivé à sa date de fin. À décider de nouveau.', what=_(data.DECISION.get(details.get('disposition'), '?'))))
        elif e.kind == 'priority':
            urgent = (details.get('to') or 9) < (details.get('from') or 9)
            line.update(title=_('Priorité : P{a} devient P{b}', a=details.get('from') or '?', b=details.get('to')), css='bad' if urgent else '',
                        text=_(PRIORITY_WHY.get(details.get('why'), {}).get(urgent, '')))
        else:
            line['title'] = _('Reprise de l’ancien registre')
        lines.append(line)
    return lines[::-1][:limit]


def news(project, days=7, limit=9):
    """What changed lately: the same change on several addresses is one line."""
    from datetime import timedelta
    from django.utils import timezone
    from reNgine.asm.lifecycle import compute_state
    from startScan.models import VulnerabilityEvent
    since = timezone.now() - timedelta(days=days)
    rows = {lc.pk: lc for lc in data.findings(project).exclude(data.INFO)}
    recent = (VulnerabilityEvent.objects.filter(lifecycle__in=rows, occurred_at__gte=since)
              .order_by().values_list('lifecycle', flat=True).distinct())
    journals = {}
    for event in VulnerabilityEvent.objects.filter(lifecycle__in=list(recent)):
        journals.setdefault(event.lifecycle_id, []).append(event)
    groups = {}
    for pk, events in journals.items():
        lc = rows[pk]
        moves = [(e, s) for e, s in compute_state(events).transitions if e.occurred_at >= since and s != 'open']
        if not moves or (moves[-1][1] in ('new', 'reappeared') and lc.disposition != 'remediate'):
            continue
        event, status = moves[-1]
        g = groups.setdefault((status, lc.name), {'status': status, 'name': lc.name, 'rows': [], 'when': event.occurred_at,
                                                  'tier': lc.priority_tier})
        g['rows'].append(lc)
        g['when'] = max(g['when'], event.occurred_at)
        g['tier'] = min(g['tier'] or 9, lc.priority_tier or 9)
    for g in groups.values():
        g['label'], g['css'] = data.STATUS[g['status']]
        g['lc'] = g['rows'][0]
        g['more'] = len(g['rows']) - 1
    order = {'new': 0, 'reappeared': 0, 'fixed': 1, 'not_exposed': 1}
    out = sorted(groups.values(), key=lambda g: (order[g['status']], g['tier'] or 9, -g['when'].timestamp()))
    return out[:limit], {s: sum(len(g['rows']) for g in out if g['status'] == s) for s in data.STATUS}
