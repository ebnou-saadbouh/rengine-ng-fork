"""Risk-based triage: assign a priority tier to a vulnerability.

Methodology — CISA SSVC (Stakeholder-Specific Vulnerability Categorization),
using the exploitation / exposure / technical-impact decision points, fed by:
    - CISA KEV   : is the CVE actively exploited in the wild? (Exploitation)
    - FIRST EPSS : probability the CVE will be exploited soon.
    - Exposure   : is the asset reachable from the internet?
    - CVSS sev.  : technical impact, used for tie-breaking (never multiplied by
                   EPSS — FIRST states EPSS*CVSS is not an interpretable score).

Decision -> tier mapping (SSVC Act / Attend / Track* / Track):
    1 PRIORITY_TIER_KEV         (Act)     - actively exploited
    2 PRIORITY_TIER_EXPLOITABLE (Attend)  - likely exploited or high impact,
                                            internet-exposed
    3 PRIORITY_TIER_STANDARD    (Track*)  - real impact, monitor
    4 PRIORITY_TIER_LOW         (Track)   - low impact / not internet-exposed

Full decision table:
    KEV (any severity)                          -> KEV
    internet + EPSS >= threshold                -> Exploitable
    internet + High/Critical                    -> Exploitable
    internet + Medium                           -> Standard
    internet + Low/Info/Unknown                 -> Low
    internal|unknown + High/Critical            -> Standard
    internal|unknown + Medium/Low/Info/Unknown  -> Low
"""

from reNgine.definitions import EPSS_HIGH_THRESHOLD
from reNgine.asm.exposure import EXPOSURE_INTERNET


# reNgine severity codes: -1 unknown, 0 info, 1 low, 2 medium, 3 high, 4 critical
SEVERITY_HIGH = 3
SEVERITY_MEDIUM = 2


def compute_priority(is_kev, epss_score, severity, exposure):
    """Compute (priority_tier, priority_reason).

    Args:
        is_kev (bool): CVE present in CISA KEV.
        epss_score (float|None): EPSS probability 0..1.
        severity (int): reNgine severity (-1 unknown, 0 info, 1 low, 2 medium,
            3 high, 4 critical).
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
    high_impact = severity is not None and severity >= SEVERITY_HIGH
    medium_impact = severity == SEVERITY_MEDIUM

    # 1) Active exploitation -> top priority, regardless of EPSS/CVSS.
    if is_kev:
        return PRIORITY_TIER_KEV, 'CISA KEV: actively exploited in the wild'

    # 2) Internet-exposed findings.
    if exposed:
        # Likely to be exploited soon.
        if epss >= EPSS_HIGH_THRESHOLD:
            return (
                PRIORITY_TIER_EXPLOITABLE,
                f'High EPSS ({epss:.0%}) on an internet-exposed asset',
            )
        # High technical impact reachable from the internet.
        if high_impact:
            sev = 'Critical' if severity >= 4 else 'High'
            return (
                PRIORITY_TIER_EXPLOITABLE,
                f'{sev} severity on an internet-exposed asset',
            )
        # Moderate impact, exposed.
        if medium_impact:
            return (
                PRIORITY_TIER_STANDARD,
                'Medium severity on an internet-exposed asset',
            )
        # Low / informational / unknown severity, exposed.
        return PRIORITY_TIER_LOW, 'Low / informational finding'

    # 3) Not confirmed internet-exposed (internal or unknown exposure).
    #    High-impact findings still warrant tracking; the rest are low priority.
    if high_impact:
        return (
            PRIORITY_TIER_STANDARD,
            'High/Critical severity, not internet-exposed',
        )
    return PRIORITY_TIER_LOW, 'Low impact or not internet-exposed'
