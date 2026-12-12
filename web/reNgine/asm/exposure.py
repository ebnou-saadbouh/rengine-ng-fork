"""Asset exposure derivation.

Exposure is used as the *volume filter* in triage: a critical finding on a
publicly reachable asset matters more than the same finding on something that
is not exposed. This mirrors the reachability/exposure idea without claiming
full reachability analysis.

reNgine performs external reconnaissance, so most findings are internet-facing.
We classify conservatively:

    'internet' - the finding is tied to a reachable HTTP(S) URL / live endpoint
    'internal' - explicitly marked as internal (reserved for future tagging)
    'unknown'  - no URL / cannot be determined

This heuristic is intentionally simple for Phase 1 and documented so it can be
refined later (e.g. private-IP checks, CDN/WAF awareness, asset tagging).
"""

EXPOSURE_INTERNET = 'internet'
EXPOSURE_INTERNAL = 'internal'
EXPOSURE_UNKNOWN = 'unknown'

# RFC1918 / loopback / link-local prefixes considered non-exposed when the
# finding's host is a bare private IP.
_PRIVATE_PREFIXES = (
    '10.', '192.168.', '127.', '169.254.', '0.',
) + tuple(f'172.{i}.' for i in range(16, 32))


def _host_is_private(host):
    host = (host or '').strip().lower()
    return any(host.startswith(p) for p in _PRIVATE_PREFIXES)


def get_exposure(vuln):
    """Return the exposure label for a Vulnerability instance.

    Args:
        vuln (Vulnerability).

    Returns:
        str: one of EXPOSURE_INTERNET / EXPOSURE_INTERNAL / EXPOSURE_UNKNOWN.
    """
    from urllib.parse import urlparse

    url = getattr(vuln, 'http_url', None)
    if not url:
        return EXPOSURE_UNKNOWN

    try:
        host = urlparse(url).hostname
    except (ValueError, AttributeError):
        host = None

    if host and _host_is_private(host):
        return EXPOSURE_INTERNAL

    # Discovered via external recon with a usable URL -> treat as exposed.
    return EXPOSURE_INTERNET
