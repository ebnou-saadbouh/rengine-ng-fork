"""AI digest of a ScanDiff.

Turns a ScanDiff into a short, actionable, natural-language summary: what
changed since the previous scan and what to act on first. Defensive only:
it prioritizes, it never suggests exploitation. Fail-soft (never raises).
"""

import logging

from reNgine.asm.ai.client import chat

logger = logging.getLogger(__name__)

TIER_LABEL = {
    1: 'KEV/exploité activement',
    2: 'Exploitabilité élevée (non KEV)',
    3: 'Standard',
    4: 'Faible',
}

SYSTEM_PROMPT = (
    "Tu es un analyste ASM (gestion de surface d'attaque) DÉFENSIF. On te fournit "
    "le résumé FACTUEL du diff entre deux scans. Rédige en français un résumé court "
    "orienté REMÉDIATION : (1) ce qui a changé, (2) ce qu'il faut CORRIGER en "
    "priorité et dans quel ordre.\n"
    "RÈGLES STRICTES :\n"
    "- N'utilise QUE les chiffres et éléments fournis. N'invente aucun nombre, "
    "aucune vulnérabilité, aucune CVE. Si une info n'est pas donnée, ne la cite pas.\n"
    "- Tu PRIORISES et tu proposes des CORRECTIONS uniquement. Tu ne proposes "
    "JAMAIS d'exploiter, d'attaquer ni de tester une faille ; les mots 'exploiter', "
    "'exploit' et 'attaquer' sont INTERDITS dans ta réponse.\n"
    "- Priorise selon : KEV (exploité activement) > EPSS élevé > sévérité, et "
    "l'exposition Internet. Si un PoC/exploit public est signalé, présente-le comme "
    "un facteur d'URGENCE DE CORRECTION.\n"
    "- N'affirme qu'une vuln est 'exploitée activement' / 'activement exploitée' QUE "
    "si 'KEV oui' est indiqué pour elle. Si 'KEV non', ne la décris JAMAIS comme "
    "exploitée : dis au plus qu'elle est 'à corriger en priorité'.\n"
    "- Si la couverture a chuté (moins d'actifs trouvés qu'avant), signale que "
    "c'est probablement un changement de configuration de scan, PAS une vraie "
    "remédiation.\n"
    "Sois concis (environ 150 mots maximum)."
)


def _fmt_vuln(d):
    label = TIER_LABEL.get(d.get('priority_tier'), 'n/a')
    cves = ', '.join(d.get('cves') or []) or 'aucun CVE'
    kev = 'oui' if d.get('is_kev') else 'non'
    epss = d.get('epss_score')
    epss_s = f'{epss:.2f}' if isinstance(epss, (int, float)) else 'n/a'
    url = d.get('http_url') or ''
    return f"- [{label}] {d.get('name', '?')} | {cves} | EPSS {epss_s} | KEV {kev} | {url}"


def _fmt_lc(lc):
    """Format a lifecycle row as a fact line, using its latest raw finding."""
    label = TIER_LABEL.get(lc.priority_tier, 'n/a')
    v = lc.last_vuln
    cves = ', '.join(v.cve_ids.values_list('name', flat=True)) if v else ''
    cves = cves or 'aucun CVE'
    kev = 'oui' if (v and v.is_kev) else 'non'
    epss = v.epss_score if v else None
    epss_s = f'{epss:.2f}' if isinstance(epss, (int, float)) else 'n/a'
    return f"- [{label}] {lc.name or lc.vuln_key} | {cves} | EPSS {epss_s} | KEV {kev} | {lc.subdomain_name or ''}"


def build_facts(diff):
    """Build the factual summary handed to the model.

    Vulnerabilities come from the lifecycle register (the cahier): only the
    RELIABLE changes of this scan (truly new / reappeared / fixed or no longer
    exposed after a recheck), so flapping never appears as a change. Ports and subdomains still come from the diff.
    """
    from reNgine.asm.diff import INCOMPLETE, is_incomplete
    from reNgine.asm.lifecycle import changes_for_scan

    domain = diff.domain.name if diff.domain_id else '?'
    baseline = not diff.previous_scan_id
    ch = {'new': [], 'reappeared': [], 'fixed': [], 'not_exposed': []} if baseline \
        else changes_for_scan(diff.current_scan_id)
    new, reap, fixed, gone = ch['new'], ch['reappeared'], ch['fixed'], ch['not_exposed']

    lines = [
        f"Domaine: {domain}",
        ("Scan de référence (aucun scan précédent du même moteur à comparer)."
         if baseline else
         "Scan comparé au précédent scan réussi du même moteur."),
        f"Vulnérabilités: {len(new)} vraiment nouvelles, {len(reap)} réapparues, "
        f"{len(fixed)} corrigées, {len(gone)} plus exposées",
        f"Ports: +{diff.ports_opened} ouverts, -{diff.ports_closed} fermés",
        f"Sous-domaines: +{diff.subdomains_added} ajoutés, -{diff.subdomains_removed} retirés",
    ]

    if is_incomplete(diff):
        lines.append(INCOMPLETE)
    if new:
        lines.append("")
        lines.append("Nouvelles vulnérabilités (top 10 par priorité):")
        lines.extend(_fmt_lc(lc) for lc in new[:10])
    if reap:
        lines.append("")
        lines.append("Vulnérabilités réapparues (étaient corrigées, de retour):")
        lines.extend(_fmt_lc(lc) for lc in reap[:10])
    if fixed:
        lines.append("")
        lines.append(f"Vulnérabilités corrigées (confirmé par un nouveau test): {len(fixed)}")
    if gone:
        lines.append("")
        lines.append(f"Vulnérabilités plus exposées (le service ne répond plus, "
                     f"la faille n'a pas été corrigée): {len(gone)}")

    opened = (diff.ports_detail or {}).get('opened') or []
    if opened:
        lines.append("")
        lines.append("Nouveaux ports ouverts: " + ', '.join(f'{ip}:{p}' for ip, p in opened[:15]))

    new_subs = (diff.subdomains_detail or {}).get('added') or []
    if new_subs:
        lines.append("Nouveaux sous-domaines: " + ', '.join(new_subs[:15]))

    return '\n'.join(lines)


def build_diff_digest(scan_diff_id=None, provider=None):
    """Generate an AI digest for a ScanDiff (latest if id omitted).

    Returns the client result dict augmented with 'facts' and 'scan_diff_id'.
    Fail-soft: always returns a dict, never raises.
    """
    from startScan.models import ScanDiff

    if scan_diff_id is not None:
        diff = ScanDiff.objects.filter(pk=scan_diff_id).first()
    else:
        diff = ScanDiff.objects.order_by('-created_at').first()

    if diff is None:
        return {'status': False, 'text': '', 'error': 'no ScanDiff found',
                'facts': '', 'scan_diff_id': None}

    facts = build_facts(diff)
    result = chat(prompt=facts, system=SYSTEM_PROMPT, provider=provider)
    result['facts'] = facts
    result['scan_diff_id'] = diff.id
    return result


def is_notable(diff):
    """True if the scan brought something worth a digest/alert: reliably new or
    reappeared vulns (from the lifecycle register), or new open ports / new
    subdomains (from the diff). A baseline scan (no previous) is not notable, and
    'fixed' alone is good news that does not raise an alert."""
    if not diff.previous_scan_id:
        return False
    from reNgine.asm.lifecycle import changes_for_scan
    ch = changes_for_scan(diff.current_scan_id)
    return bool(
        ch['new'] or ch['reappeared']
        or (diff.ports_opened or 0) > 0
        or (diff.subdomains_added or 0) > 0
    )


def generate_and_store_digest(scan_diff_id, provider=None, only_if_notable=True):
    """Generate the AI digest for a ScanDiff and store it on the row.

    By default only runs when the diff is notable (avoids calling the LLM for
    'nothing changed'). Returns the client result dict (with 'stored': bool).
    Fail-soft: always returns a dict, never raises.
    """
    from django.utils import timezone
    from startScan.models import ScanDiff

    diff = ScanDiff.objects.filter(pk=scan_diff_id).first()
    if diff is None:
        return {'status': False, 'text': '', 'error': 'ScanDiff not found', 'stored': False}

    if only_if_notable and not is_notable(diff):
        logger.info('ASM digest skipped for diff %s (nothing notable)', diff.id)
        return {'status': True, 'text': '', 'error': None, 'stored': False,
                'skipped': 'not notable', 'scan_diff_id': diff.id}

    result = build_diff_digest(scan_diff_id=diff.id, provider=provider)
    if result.get('status') and result.get('text'):
        diff.ai_digest = result['text']
        diff.ai_digest_at = timezone.now()
        diff.save(update_fields=['ai_digest', 'ai_digest_at'])
        result['stored'] = True
    else:
        result['stored'] = False
    return result
