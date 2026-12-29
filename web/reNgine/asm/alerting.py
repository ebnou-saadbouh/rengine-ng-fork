"""ASM alerting: notify on notable attack-surface changes.

Reuses reNgine's native notification task (Discord/Slack/Telegram/Lark) via
send_notif. One alert per notable diff (new vulns / open ports / subdomains),
using the AI digest as the body when available, with a factual one-line
fallback. Idempotent through ScanDiff.notified. Fail-soft: never raises, never
breaks a scan. If no notification channel is configured in reNgine, the native
send functions simply do nothing.
"""

import logging

logger = logging.getLogger(__name__)

TIER_LABEL = {1: 'KEV', 2: 'Exploitable', 3: 'Standard', 4: 'Faible'}


def build_alert_message(diff):
    """Build the alert text: the AI digest if present, plus a factual line.

    Vulnerability counts come from the lifecycle register (reliable: truly new /
    reappeared / fixed / no longer exposed), not the raw diff; ports/subdomains
    come from the diff.
    """
    from reNgine.asm.diff import INCOMPLETE, is_incomplete
    from reNgine.asm.lifecycle import changes_for_scan

    domain = diff.domain.name if diff.domain_id else ''
    ch = changes_for_scan(diff.current_scan_id)
    n_new, n_reap = len(ch['new']), len(ch['reappeared'])
    n_fixed, n_gone = len(ch['fixed']), len(ch['not_exposed'])

    lines = []
    if diff.ai_digest:
        lines.append(diff.ai_digest)
        lines.append('')
        lines.append('—')
    lines.append(
        f"Surface {domain} : {n_new} vulns vraiment nouvelles, {n_reap} réapparues, "
        f"{n_fixed} corrigées, {n_gone} plus exposées ; +{diff.ports_opened} ports, "
        f"+{diff.subdomains_added} sous-domaines."
    )
    tiers = [lc.priority_tier for lc in ch['new'] if lc.priority_tier]
    if tiers:
        lines.append(
            f"Priorité max des nouvelles vulns : {TIER_LABEL.get(min(tiers), '?')}."
        )
    if is_incomplete(diff):
        lines.append(INCOMPLETE)
    return '\n'.join(lines)


def send_email_alert(subject, body):
    """Send the alert by email via Django's SMTP backend.

    No-op (not an error) when EMAIL_HOST or ASM_ALERT_EMAIL_RECIPIENTS are not
    configured in the environment. Fail-soft.
    """
    from django.conf import settings
    from django.core.mail import send_mail

    recipients = getattr(settings, 'ASM_ALERT_EMAIL_RECIPIENTS', []) or []
    if not recipients or not getattr(settings, 'EMAIL_HOST', ''):
        return {'sent': False, 'reason': 'email not configured'}
    try:
        send_mail(
            subject=f'[ASM] {subject}',
            message=body,
            from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', None),
            recipient_list=recipients,
            fail_silently=False,
        )
        logger.info('ASM email alert sent to %s', recipients)
        return {'sent': True, 'recipients': recipients}
    except Exception as e:
        logger.error('ASM email alert failed: %s', e)
        return {'sent': False, 'reason': f'error: {e}'}


def send_alert_for_diff(scan_diff_id, force=False):
    """Send a notification for a notable diff, once. Returns a small status dict.

    force=True re-sends even if already notified (for testing). Fail-soft.
    """
    from reNgine.asm.ai.digest import is_notable
    from startScan.models import ScanDiff
    from reNgine.tasks.notification import send_notif

    diff = ScanDiff.objects.filter(pk=scan_diff_id).first()
    if diff is None:
        return {'sent': False, 'reason': 'diff not found'}
    if not force and diff.notified:
        return {'sent': False, 'reason': 'already notified'}
    if not is_notable(diff):
        return {'sent': False, 'reason': 'not notable'}

    domain = diff.domain.name if diff.domain_id else ''
    title = f'ASM — changements détectés sur {domain}'
    message = build_alert_message(diff)

    channels = []
    # Native reNgine channels (Discord/Slack/Telegram/Lark); no-op if unset.
    try:
        send_notif.delay(message, scan_history_id=diff.current_scan_id, title=title)
        channels.append('native')
    except Exception as e:
        logger.error('ASM alert (native) failed for diff %s: %s', diff.id, e)
    # Email channel; no-op if SMTP/recipients unset.
    if send_email_alert(title, message).get('sent'):
        channels.append('email')

    if not channels:
        return {'sent': False, 'reason': 'no channel delivered'}

    diff.notified = True
    diff.save(update_fields=['notified'])
    logger.info('ASM alert sent for diff %s (%s) via %s', diff.id, domain, channels)
    return {'sent': True, 'channels': channels, 'title': title}
