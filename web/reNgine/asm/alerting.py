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
    """Build the alert text: the AI digest if present, plus a factual line."""
    domain = diff.domain.name if diff.domain_id else ''
    lines = []
    if diff.ai_digest:
        lines.append(diff.ai_digest)
        lines.append('')
        lines.append('—')
    lines.append(
        f"Surface {domain} : +{diff.vulns_added} vulns, "
        f"+{diff.ports_opened} ports, +{diff.subdomains_added} sous-domaines "
        f"(vs scan #{diff.previous_scan_id})."
    )
    if diff.max_new_priority_tier:
        lines.append(
            f"Priorité max des nouvelles vulns : "
            f"{TIER_LABEL.get(diff.max_new_priority_tier, '?')}."
        )
    return '\n'.join(lines)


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
    try:
        send_notif.delay(message, scan_history_id=diff.current_scan_id, title=title)
    except Exception as e:
        logger.error('ASM alert send failed for diff %s: %s', diff.id, e)
        return {'sent': False, 'reason': f'error: {e}'}

    diff.notified = True
    diff.save(update_fields=['notified'])
    logger.info('ASM alert sent for diff %s (%s)', diff.id, domain)
    return {'sent': True, 'title': title}
