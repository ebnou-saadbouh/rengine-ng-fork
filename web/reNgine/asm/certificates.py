"""TLS certificate of each website, read while httpx visits it (option -tls-grab).

httpx gives the certificate it has just received with the page, so nothing more is
sent to the site. Only websites are concerned, not the mail servers nor the others.
"""
import logging
from ipaddress import ip_address

from django.utils import timezone
from django.utils.dateparse import parse_datetime

logger = logging.getLogger(__name__)


def _when(value):
    try:
        return parse_datetime(value or '')
    except (TypeError, ValueError):
        return None


def _is_ip(name):
    try:
        return bool(ip_address(name))
    except ValueError:
        return False  # a certificate is made for a name, not for an IP


def save_certificate(subdomain, tls):
    """Keep the certificate found in one httpx line. Never stops the scan."""
    from startScan.models import Certificate
    try:
        # After a redirect, the certificate is the one of the last site.
        if not tls or (tls.get('host') or '').lower() != subdomain.name.lower():
            return None
        end = _when(tls.get('not_after'))
        if end is None:
            return None
        organisation = tls.get('issuer_org') or []
        names = [str(n)[:300] for n in tls.get('subject_an') or []][:100]
        row, _created = Certificate.objects.update_or_create(subdomain=subdomain, port=int(tls.get('port') or 443), defaults={
            'not_before': _when(tls.get('not_before')), 'not_after': end,
            'subject': (tls.get('subject_cn') or (names[0] if names else ''))[:300], 'names': names,
            'issuer': (', '.join(organisation) if isinstance(organisation, list) else str(organisation))[:300]
                      or (tls.get('issuer_cn') or '')[:300],
            'fingerprint': ((tls.get('fingerprint_hash') or {}).get('sha256') or '')[:64],
            'self_signed': bool(tls.get('self_signed')), 'mismatched': bool(tls.get('mismatched')) and not _is_ip(subdomain.name),
            'seen_at': timezone.now()})
        return row
    except Exception as e:
        logger.warning('Certificate of %s not saved: %s', subdomain, e)
        return None
