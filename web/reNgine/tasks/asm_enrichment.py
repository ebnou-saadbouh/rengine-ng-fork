"""Celery tasks for the ASM fork: KEV catalog refresh and vuln enrichment.

- refresh_kev_catalog: same update as the button of the interface (KEV, EPSS, priorities).
- enrich_vulnerabilities: re-run enrichment/triage for a scan on demand
  (the vulnerability scan already calls the enrichment logic inline at the end).
- recheck_finding: run the same test again for one finding of the register.
- recheck_exposure: look again at one exposure (port, certificate, domain).
- close_interrupted_scans: every 10 minutes, end the scans cut by a restart.
- write_ai_text: text asked to the AI by a person (explanation, advice, report).
- tell_about_scan: summary of a scan by the AI, then the message to the team.
- look_networks: ask the public registries who owns our addresses.
- sweep_network: look for the machines of a range that a person said is ours.
"""

from celery.utils.log import get_task_logger

from reNgine.celery import app
from reNgine.asm.enrichment import enrich_scan
from reNgine.asm.diff import build_diff

logger = get_task_logger(__name__)


@app.task(name='refresh_kev_catalog', queue='io_queue')
def refresh_kev_catalog():
    """Update the KEV list, the EPSS scores and the priorities of the register."""
    from reNgine.asm.threats import update_now
    done = update_now()
    return {'kev': done['kev'], 'epss': done['epss'], 'changed': len(done['changed'])}


@app.task(name='enrich_vulnerabilities', queue='io_queue')
def enrich_vulnerabilities(scan_history_id):
    """Enrich + triage all vulnerabilities of a scan (EPSS/KEV/exposure)."""
    return enrich_scan(scan_history_id)


@app.task(name='build_scan_diff', queue='io_queue')
def build_scan_diff(scan_history_id):
    """Compare a finished scan with the previous successful scan of the same
    domain and record the deltas into a ScanDiff row."""
    return build_diff(scan_history_id)


@app.task(name='recheck_finding', queue='io_queue')
def recheck_finding(lifecycle_id, user_id=None):
    """Recheck one finding of the register, asked by a user (button)."""
    from django.contrib.auth import get_user_model
    from reNgine.asm.recheck import recheck
    from startScan.models import VulnerabilityLifecycle
    rows = (VulnerabilityLifecycle.objects.filter(pk=lifecycle_id)
            .select_related('domain__project', 'last_seen_scan__scan_type'))
    return recheck(rows, author=get_user_model().objects.filter(pk=user_id).first())


@app.task(name='recheck_exposure', queue='io_queue')
def recheck_exposure(exposure_id, user_id=None):
    """Look again at one exposure of the register, asked by a user (button)."""
    from django.contrib.auth import get_user_model
    from reNgine.asm.exposures import recheck
    from startScan.models import Exposure
    row = Exposure.objects.select_related('domain__project', 'domain__domain_info').filter(pk=exposure_id).first()
    return recheck(row, author=get_user_model().objects.filter(pk=user_id).first()) if row else None


@app.task(name='close_interrupted_scans', queue='report_queue')
def close_interrupted_scans():
    """Close the scans that a restart cut in the middle (see reNgine/asm/interrupted.py)."""
    from reNgine.asm.interrupted import close_interrupted
    return close_interrupted()


@app.task(name='write_ai_text', queue='io_queue')
def write_ai_text(text_id):
    """Let the chosen AI model write one text (see reNgine/asm/ai/writing.py)."""
    from reNgine.asm.ai.writing import write
    return write(text_id)


@app.task(name='tell_about_scan', queue='io_queue')
def tell_about_scan(diff_id, attempt=1):
    """After a scan that brought something new: the summary by the AI, then the message to
    the team. A channel that did not answer is tried again 5 then 10 minutes later."""
    from reNgine.asm import alerting
    from reNgine.asm.ai import writing
    if attempt == 1:
        writing.summarise_scan(diff_id)
    done = alerting.send_alert_for_diff(diff_id)
    if done.get('failed') and attempt < 3:
        tell_about_scan.apply_async(args=[diff_id, attempt + 1], countdown=300 * attempt)
    return done


@app.task(name='search_lookalikes', queue='io_queue')
def search_lookalikes(search_id):
    """Ask the DNS which names that look like ours exist (button)."""
    from reNgine.asm.lookalikes import search
    return search(search_id)


@app.task(name='look_networks', queue='io_queue')
def look_networks(search_id):
    """Ask the public registries who owns our addresses (after a scan, or button)."""
    from reNgine.asm.networks import look
    return look(search_id)


@app.task(name='sweep_network', queue='io_queue')
def sweep_network(search_id):
    """Look for the machines of a range of ours (button)."""
    from reNgine.asm.networks import sweep
    return sweep(search_id)
