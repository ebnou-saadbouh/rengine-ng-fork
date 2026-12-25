"""Scope guardrail: block scans whose target is outside the authorized scope.

Per project, a ScopePolicy can turn on strict mode. In strict mode a target is
scanned only if its name matches an active ScopeRule (the written-mandate
allowlist). Projects without strict mode (the default) are unaffected, so the
operator's own assets scan normally.

Checked for full scans, subscans and the WAF/CMS detection tools.

Fail-closed: this is an authorization control, so if the policy cannot be read
the target is refused, with the reason logged and shown to the operator.

What is NOT checked: the IP addresses and third-party hosts a subdomain resolves
to. A rule covers names, not the infrastructure behind them.
"""

import logging
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def _normalize(host):
    return (host or '').strip().lower().rstrip('.')


def matches(name, pattern):
    """True if a domain name is covered by a scope pattern.

    - 'example.com'    matches 'example.com' and any '*.example.com' subdomain.
    - '*.example.com'  matches 'example.com' and its subdomains (leading '*.' stripped).
    """
    name = _normalize(name)
    pattern = _normalize(pattern)
    if not name or not pattern:
        return False
    if pattern.startswith('*.'):
        pattern = pattern[2:]
    return name == pattern or name.endswith('.' + pattern)


def is_host_allowed(project, host):
    """Return (allowed: bool, reason: str) for sending traffic to `host` on behalf
    of `project`."""
    from startScan.models import ScopePolicy, ScopeRule

    try:
        if project is None:
            # Nothing ties the target to a mandate: only acceptable on an instance
            # where nobody has asked for strict mode.
            if ScopePolicy.objects.filter(strict_mode=True).exists():
                return False, (
                    f'target "{host}" belongs to no project, so its scope cannot be '
                    f'verified (strict mode is in use). Attach it to a project first.')
            return True, 'no project attached and strict mode not in use'

        policy = ScopePolicy.objects.filter(project=project).first()
        if not policy or not policy.strict_mode:
            return True, 'scope enforcement disabled for this project'

        for rule in ScopeRule.objects.filter(project=project, is_active=True):
            if matches(host, rule.pattern):
                return True, f'target matches authorized scope rule "{rule.pattern}"'

        return False, (
            f'target "{host or "?"}" is not in the authorized scope of project '
            f'"{project.name}" (strict mode). Add a scope rule with the written '
            f'mandate to allow it.'
        )
    except Exception as e:  # fail-closed: no proof of authorization, no scan
        logger.error('Scope check failed, target refused: %s', e)
        return False, 'the authorized scope could not be verified (see logs), target refused'


def is_scan_allowed(domain):
    """Full scan of a Domain."""
    return is_host_allowed(getattr(domain, 'project', None), getattr(domain, 'name', ''))


def is_subscan_allowed(subdomain):
    """Subscan of a Subdomain: the subdomain itself is what receives the traffic,
    so its own name is checked, against the policy of its target's project."""
    domain = subdomain.target_domain or getattr(subdomain.scan_history, 'domain', None)
    return is_host_allowed(getattr(domain, 'project', None), subdomain.name)


def is_url_allowed(project, url):
    """One-off tool run against a URL typed by the user."""
    try:
        host = urlparse(url if '://' in url else f'//{url}').hostname
    except ValueError:
        host = None
    return is_host_allowed(project, host or '')
