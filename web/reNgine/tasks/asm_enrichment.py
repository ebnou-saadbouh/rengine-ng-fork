"""Celery tasks for the ASM fork: KEV catalog refresh and vuln enrichment.

- refresh_kev_catalog: schedule periodically (Celery beat) to keep the local
  CISA KEV mirror fresh.
- enrich_vulnerabilities: re-run enrichment/triage for a scan on demand
  (the vulnerability scan already calls the enrichment logic inline at the end).
"""

from celery.utils.log import get_task_logger

from reNgine.celery import app
from reNgine.asm.kev import refresh_catalog
from reNgine.asm.enrichment import enrich_scan

logger = get_task_logger(__name__)


@app.task(name='refresh_kev_catalog', queue='io_queue')
def refresh_kev_catalog():
    """Download and cache the CISA KEV catalog locally."""
    return refresh_catalog()


@app.task(name='enrich_vulnerabilities', queue='io_queue')
def enrich_vulnerabilities(scan_history_id):
    """Enrich + triage all vulnerabilities of a scan (EPSS/KEV/exposure)."""
    return enrich_scan(scan_history_id)
