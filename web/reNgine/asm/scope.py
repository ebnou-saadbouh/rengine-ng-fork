"""Scope guardrail: block scans whose target is outside the authorized scope.

Per project, a ScopePolicy can turn on strict mode. In strict mode a scan is
allowed only if its target domain matches an active ScopeRule (the written-
mandate allowlist). Projects without strict mode (the default) are unaffected,
so the operator's own assets scan normally.

Fail-open by design: an unexpected error here never blocks a scan (we do not
want a bug to halt all scanning). Only a *confirmed* out-of-scope target in
strict mode is blocked.
"""

import logging

logger = logging.getLogger(__name__)


def _normalize(host):
    return (host or '').strip().lower().rstrip('.')


def matches(name, pattern):
    """True if a domain name is covered by a scope pattern.

    - 'bpm.mr'    matches 'bpm.mr' and any '*.bpm.mr' subdomain.
    - '*.bpm.mr'  matches 'bpm.mr' and its subdomains (leading '*.' stripped).
    """
    name = _normalize(name)
    pattern = _normalize(pattern)
    if not name or not pattern:
        return False
    if pattern.startswith('*.'):
        pattern = pattern[2:]
    return name == pattern or name.endswith('.' + pattern)


def is_scan_allowed(domain):
    """Return (allowed: bool, reason: str) for scanning a Domain instance."""
    from startScan.models import ScopePolicy, ScopeRule

    try:
        project = getattr(domain, 'project', None)
        if project is None:
            return True, 'no project attached (scope enforcement skipped)'

        policy = ScopePolicy.objects.filter(project=project).first()
        if not policy or not policy.strict_mode:
            return True, 'scope enforcement disabled for this project'

        name = _normalize(getattr(domain, 'name', ''))
        rules = ScopeRule.objects.filter(project=project, is_active=True)
        for rule in rules:
            if matches(name, rule.pattern):
                return True, f'target matches authorized scope rule "{rule.pattern}"'

        return False, (
            f'target "{getattr(domain, "name", "?")}" is not in the authorized '
            f'scope of project "{project.name}" (strict mode). Add a scope rule '
            f'with the written mandate to allow it.'
        )
    except Exception as e:  # fail-open: never block a scan because of a bug here
        logger.error('Scope check failed, allowing scan by default: %s', e)
        return True, f'scope check error (allowed by default): {e}'
