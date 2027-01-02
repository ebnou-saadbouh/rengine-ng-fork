"""One message to the team when a scan brought something new to look at.

Each channel turned on is tried (Slack, Discord, Telegram, Lark, e-mail) and its real
answer is read: a message that did not arrive is never written « sent ». ScanDiff.alert
keeps what happened per channel, so a new attempt only concerns the ones that failed.
Nothing here can break a scan.
"""
import logging

import requests
from django.utils import timezone

logger = logging.getLogger(__name__)

TIMEOUT = 15
NAMES = {'slack': 'Slack', 'discord': 'Discord', 'telegram': 'Telegram', 'lark': 'Lark', 'email': 'E-mail'}


# --------------------------------------------------------------- is it worth it?

def new_exposures(diff):
    """Exposures that appeared, came back or got worse since this scan began."""
    from startScan.models import EXPOSURE_ACTIVE, TO_HANDLE, Exposure
    scan = diff.current_scan
    return list(Exposure.objects.filter(
        domain=diff.domain, status__in=EXPOSURE_ACTIVE, disposition=TO_HANDLE, events__kind__in=('seen', 'back', 'worse'),
        events__at__gte=scan.start_scan_date).distinct().order_by('kind', 'host'))


def is_notable(diff):
    """True if this scan deserves a message: a finding really new or back, a new exposure,
    a new port or a new address.

    The first scan of a target has nothing to be compared with: all its addresses and
    ports are new, so only urgent findings (P1, P2) and exposures count."""
    from reNgine.asm.lifecycle import changes_for_scan
    changes = changes_for_scan(diff.current_scan_id)
    found = changes['new'] + changes['reappeared']
    if new_exposures(diff):
        return True
    if not diff.previous_scan_id:
        return any((lc.priority_tier or 3) <= 2 for lc in found)
    return bool(found or diff.ports_opened or diff.subdomains_added)


# ------------------------------------------------------------------ the message

def scan_address(scan):
    from django.conf import settings
    from django.urls import reverse
    name = getattr(settings, 'DOMAIN_NAME', '')
    return f"https://{name}{reverse('easm_scan', args=[scan.domain.project.slug, scan.id])}" if name and scan.domain.project_id else ''


def _some(title, lines, most=5):
    if not lines:
        return []
    more = [f'- et {len(lines) - most} de plus'] if len(lines) > most else []
    return ['', f'{title} ({len(lines)}) :', *(f'- {x}' for x in lines[:most]), *more]


def build_alert_message(diff):
    """Facts first, from the register. The words of the AI come after, named as such."""
    from django.utils import translation
    from easm import expositions
    from reNgine.asm.diff import INCOMPLETE, is_incomplete
    from reNgine.asm.lifecycle import changes_for_scan
    changes = changes_for_scan(diff.current_scan_id)

    def name(lc):
        kev = ', liste KEV : déjà exploitée ailleurs' if lc.last_vuln and lc.last_vuln.is_kev else ''
        return f"P{lc.priority_tier or 3} {lc.name or lc.vuln_key}, {lc.subdomain_name or '?'}{f':{lc.port}' if lc.port else ''}{kev}"
    lines = [f"{diff.domain.name} : {'premier scan' if not diff.previous_scan_id else 'changements depuis le scan précédent'}."]
    if is_incomplete(diff):
        lines.append(INCOMPLETE)
    lines += _some('Failles nouvelles', [name(x) for x in changes['new']])
    lines += _some('Failles de retour', [name(x) for x in changes['reappeared']])
    with translation.override('fr'):
        lines += _some('Expositions nouvelles', [f'{expositions.name(x)}, {x.host}' for x in new_exposures(diff)])
    if diff.previous_scan_id and (diff.ports_opened or diff.subdomains_added):
        lines += ['', f'Nouveaux ports : {diff.ports_opened}. Nouvelles adresses : {diff.subdomains_added}.']
    if changes['fixed'] or changes['not_exposed']:
        lines += ['', f"Corrigées : {len(changes['fixed'])}. Plus exposées : {len(changes['not_exposed'])}."]
    if diff.ai_digest:
        lines += ['', 'Avis de l’IA, à relire :', diff.ai_digest]
    if address := scan_address(diff.current_scan):
        lines += ['', address]
    return '\n'.join(lines)


# ------------------------------------------------------------------- the sending

def _slack(row, text):
    return requests.post(row.slack_hook_url, json={'text': text}, timeout=TIMEOUT)


def _discord(row, text):
    return requests.post(row.discord_hook_url, json={'content': text[:2000]}, timeout=TIMEOUT)


def _telegram(row, text):
    return requests.post(f'https://api.telegram.org/bot{row.telegram_bot_token}/sendMessage',
                         json={'chat_id': row.telegram_bot_chat_id, 'text': text[:4096]}, timeout=TIMEOUT)


def _lark(row, text):
    return requests.post(row.lark_hook_url, timeout=TIMEOUT, json={
        'msg_type': 'interactive', 'card': {'elements': [{'tag': 'div', 'text': {'content': text, 'tag': 'lark_md'}}]}})


def channels():
    """{name: function that sends a text} for what an administrator turned on."""
    from django.conf import settings
    from django.core.mail import send_mail
    from scanEngine.models import Notification
    row, out = Notification.objects.first(), {}
    for name, send, needed in (('slack', _slack, ('slack_hook_url',)), ('discord', _discord, ('discord_hook_url',)),
                               ('telegram', _telegram, ('telegram_bot_token', 'telegram_bot_chat_id')), ('lark', _lark, ('lark_hook_url',))):
        if row and getattr(row, f'send_to_{name}') and all(getattr(row, f) for f in needed):
            out[name] = lambda title, text, send=send: send(row, f'{title}\n{text}')
    people = getattr(settings, 'ASM_ALERT_EMAIL_RECIPIENTS', None)
    if people and getattr(settings, 'EMAIL_HOST', ''):
        out['email'] = lambda title, text: send_mail(subject=title, message=text, from_email=settings.DEFAULT_FROM_EMAIL, recipient_list=people)
    return out


def deliver(title, text, skip=()):
    """Try every channel turned on. Returns (names that got it, {name: reason of the failure}).
    The reason never contains the address of the channel: it is a secret."""
    sent, failed = [], {}
    for name, send in channels().items():
        if name in skip:
            continue
        try:
            answer = send(title, text)
            # E-mail has no answer to read: no error means that the mail server took it.
            if name != 'email' and answer.status_code >= 300:
                failed[name] = f'HTTP {answer.status_code}'
            elif name == 'lark' and answer.json().get('code'):  # Lark answers 200 to a refusal
                failed[name] = f"code {answer.json()['code']}"
            else:
                sent.append(name)
        except Exception as e:
            failed[name] = type(e).__name__
    return sent, failed


def send_alert_for_diff(scan_diff_id):
    """Tell the team about one scan, once per channel. Returns what remains to be sent:
    {'sent': [...], 'failed': {...}}, or {'reason': ...} when there is nothing to do."""
    from startScan.models import ScanDiff
    diff = ScanDiff.objects.select_related('domain__project', 'current_scan__domain__project').filter(pk=scan_diff_id).first()
    if diff is None or diff.notified:
        return {'reason': 'already sent' if diff else 'deleted'}
    if not channels():
        return {'reason': 'no channel'}
    if not is_notable(diff):
        return {'reason': 'nothing new'}
    before = diff.alert or {}
    sent, failed = deliver(f'EASM : du nouveau sur {diff.domain.name}', build_alert_message(diff), skip=before.get('sent', ()))
    diff.alert = {'sent': [*before.get('sent', ()), *sent], 'failed': failed, 'at': timezone.now().isoformat()}
    diff.notified = not failed
    diff.save(update_fields=['alert', 'notified'])
    (logger.warning if failed else logger.info)('ASM alert for diff %s: sent %s, failed %s', diff.id, sent, failed)
    return diff.alert
