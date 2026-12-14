"""Risk-based triage: assign a priority tier to a vulnerability.

Methodology (aligned with FIRST / CISA guidance):
    1. KEV first   - a CVE in the CISA KEV catalog is actively exploited and
                     takes top priority regardless of its EPSS score.
    2. EPSS next   - orders the remaining CVEs by likelihood of exploitation.
    3. Exposure    - used as a volume filter, not a multiplier.
    4. CVSS        - used only for impact / tie-breaking, never multiplied by
                     EPSS (FIRST states EPSS*CVSS is not an interpretable score).

Tiers (see startScan.models):
    1 PRIORITY_TIER_KEV         - KEV, actively exploited
    2 PRIORITY_TIER_EXPLOITABLE - high EPSS, or High/Critical severity, while
                                  internet-exposed
    3 PRIORITY_TIER_STANDARD    - real severity, everything else
    4 PRIORITY_TIER_LOW         - informational or non-exposed
"""

from reNgine.definitions import EPSS_HIGH_THRESHOLD
from reNgine.asm.exposure import EXPOSURE_INTERNET, EXPOSURE_INTERNAL


def compute_priority(is_kev, epss_score, severity, exposure):
    """Compute (priority_tier, priority_reason).

    Args:
        is_kev (bool): CVE present in CISA KEV.
        epss_score (float|None): EPSS probability 0..1.
        severity (int): reNgine severity (-1 unknown, 0 info, 1 low .. 4 critical).
        exposure (str): one of the EXPOSURE_* labels.

    Returns:
        tuple[int, str]: (tier, human-readable reason).
    """
    # Lazy import to avoid circular import with models at module load.
    from startScan.models import (
        PRIORITY_TIER_KEV,
        PRIORITY_TIER_EXPLOITABLE,
        PRIORITY_TIER_STANDARD,
        PRIORITY_TIER_LOW,
    )

    epss = epss_score or 0.0
    exposed = exposure == EXPOSURE_INTERNET

    # 1) Actively exploited -> top priority, regardless of EPSS/CVSS.
    if is_kev:
        return PRIORITY_TIER_KEV, 'CISA KEV: actively exploited in the wild'

    # 2) Likely to be exploited soon AND reachable.
    if epss >= EPSS_HIGH_THRESHOLD and exposed:
        return (
            PRIORITY_TIER_EXPLOITABLE,
            f'High EPSS ({epss:.0%}) on an internet-exposed asset',
        )

    # 2b) High-impact finding that is internet-exposed -> elevate even without
    #     EPSS/KEV data. Aligned with CISA SSVC (Exploitation -> Exposure ->
    #     Technical Impact): a High/Critical finding reachable from the internet
    #     warrants action regardless of available exploitation data.
    if severity is not None and severity >= 3 and exposed:
        sev_label = 'Critical' if severity >= 4 else 'High'
        return (
            PRIORITY_TIER_EXPLOITABLE,
            f'{sev_label} severity on an internet-exposed asset',
        )

    # 4) Informational findings, or findings on non-exposed assets, deprioritized.
    if severity is not None and severity <= 0:
        return PRIORITY_TIER_LOW, 'Informational / no actionable severity'
    if exposure == EXPOSURE_INTERNAL:
        return PRIORITY_TIER_LOW, 'Asset not internet-exposed'

    # 3) Everything else with a real severity.
    reason = 'Standard severity'
    if epss:
        reason = f'Standard (EPSS {epss:.0%})'
    return PRIORITY_TIER_STANDARD, reason
