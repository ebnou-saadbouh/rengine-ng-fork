from celery.utils.log import get_task_logger
from django.utils import timezone

from reNgine.celery import app
from reNgine.definitions import (
    ABORTED_TASK,
    FAILED_TASK,
    SUCCESS_TASK,
)
from reNgine.tasks.notification import send_scan_notif
from startScan.models import ScanActivity, ScanHistory, SubScan

logger = get_task_logger(__name__)


@app.task(name='report', bind=False, queue='report_queue')
def report(ctx=None, description=None):
    """Report task running after all other tasks.
    Mark ScanHistory or SubScan object as completed and update with final
    status, log run details and send notification.

    Args:
        description (str, optional): Task description shown in UI.
    """
    if ctx is None:
        ctx = {}
    # Get objects
    subscan_id = ctx.get('subscan_id')
    scan_id = ctx.get('scan_history_id')
    engine_id = ctx.get('engine_id')
    scan = ScanHistory.objects.filter(pk=scan_id).first()
    subscan = SubScan.objects.filter(pk=subscan_id).first()

    # Check if scan exists
    if not scan:
        logger.error(f'ScanHistory with ID {scan_id} not found')
        return
    if subscan_id and not subscan:  # ASM fork: deleted meanwhile, its end is not the end of the scan
        logger.warning(f'SubScan with ID {subscan_id} not found')
        return

    # Get failed tasks
    tasks = ScanActivity.objects.filter(scan_of=scan).all()
    if subscan:
        tasks = tasks.filter(celery_id__in=subscan.celery_ids)
    else:  # ASM fork: a test of one address started meanwhile has its own result
        tasks = tasks.exclude(celery_id__in=[i for ids in SubScan.objects.filter(
            scan_history=scan).values_list('celery_ids', flat=True) for i in ids or []])
    failed_tasks = tasks.filter(status=FAILED_TASK)

    # Get task status - since report is a callback, all tasks are completed
    failed_count = failed_tasks.count()
    
    # === ASM fork: this callback also runs when someone stops the scan. It stays
    # stopped: it did not look at everything, so nothing can be concluded from it. ===
    if (subscan.status if subscan else scan.scan_status) == ABORTED_TASK:
        status = ABORTED_TASK
        status_h = 'ABORTED'
        logger.info(f'Scan {scan_id}: Stopped by a user')
    # Determine status based on failures only
    elif failed_count > 0:
        status = FAILED_TASK
        status_h = 'FAILED'
        logger.info(f'Scan {scan_id}: Completed with {failed_count} failed tasks')
    else:
        status = SUCCESS_TASK
        status_h = 'SUCCESS'
        logger.info(f'Scan {scan_id}: Completed successfully')

    # Update scan / subscan status
    # === ASM fork: a test of one address does not change the dates of the scan it
    # belongs to. The reason of a failure is shown next to the state. ===
    done = subscan or scan
    done.stop_scan_date = timezone.now()
    done.error_message = failed_tasks.order_by('time').values_list(
        'error_message', flat=True).first() if status == FAILED_TASK else None
    if subscan:
        subscan.status = status
    else:
        scan.scan_status = status
    done.save(update_fields=['stop_scan_date', 'error_message', 'status' if subscan else 'scan_status'])

    # === ASM fork: enrichment + scan-to-scan diff ===
    # First enrich the scan's vulnerabilities (EPSS/KEV/priority), then compare with
    # the previous successful scan of the same domain. Enrichment runs before the diff
    # so the diff carries priority info. Each step fails soft: never breaks the report.
    # A stopped scan writes nothing. A scan during which a tool crashed, and a test of
    # one address, only add what they found: they prove nothing about the rest.
    if status != ABORTED_TASK:
        try:
            from reNgine.asm.enrichment import enrich_scan
            enrich_scan(scan_id)
        except Exception as e:
            logger.error(f'ASM enrichment failed for scan {scan_id}: {e}')
        try:
            from reNgine.asm.lifecycle import update_lifecycle
            update_lifecycle(scan_id, subscan_id if subscan else None)
        except Exception as e:
            logger.error(f'ASM lifecycle failed for scan {scan_id}: {e}')
        try:
            # Inventory that outlives the scans, then what is exposed or about to expire.
            from reNgine.asm import exposures, inventory, leads, names, networks
            inventory.remember(scan_id)
            names.look(scan.domain)
            exposures.after_scan(scan_id)
            leads.sync(scan.domain.project)
            if status == SUCCESS_TASK:
                networks.ask(scan.domain.project)  # in its own task: the registries may be slow
        except Exception as e:
            logger.error(f'ASM inventory failed for scan {scan_id}: {e}')
    if not subscan and status == SUCCESS_TASK:
        try:
            # What this scan did not report is checked again before anything is
            # said about it: silence alone never closes a finding.
            from reNgine.asm.recheck import recheck_after_scan
            recheck_after_scan(scan_id, skip_hosts=ctx.get('out_of_scope_subdomains'))
        except Exception as e:
            logger.error(f'ASM recheck failed for scan {scan_id}: {e}')
    if not subscan and status != ABORTED_TASK:
        try:
            from reNgine.asm.diff import build_diff
            diff = build_diff(scan_id)
        except Exception as e:
            diff = None
            logger.error(f'ASM scan diff failed for scan {scan_id}: {e}')
        try:
            # Summary by the AI, then the message to the team: in another queue, because a
            # local model may need minutes and a channel may not answer.
            from reNgine.tasks.asm_enrichment import tell_about_scan
            if diff is not None:
                tell_about_scan.delay(diff.id)
        except Exception as e:
            logger.error(f'ASM message failed for scan {scan_id}: {e}')
    # === end ASM fork ===

    # Send scan status notif
    send_scan_notif.delay(
        scan_history_id=scan_id,
        subscan_id=subscan_id,
        engine_id=engine_id,
        status=status_h)
    
    logger.info(f'Report completed for scan {scan_id} with status {status_h}') 