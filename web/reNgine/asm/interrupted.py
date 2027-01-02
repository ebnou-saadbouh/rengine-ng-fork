"""Scans cut in the middle: the computer or the workers restarted while they ran.

Celery forgets a task that was running in a worker that dies. The steps that come next
are never started and nothing writes the end: the scan stays "running" for ever.

close_interrupted() looks for a sign of life of each unfinished scan: a task running in
a worker, or waiting in the broker. Without any sign, twice in a row, the scan is closed
as incomplete through the usual end (report): what it found is kept, and as for any
incomplete scan, nothing is concluded from what it did not see.

When in doubt (a worker does not answer, the broker cannot be read), nothing is closed.
"""
import base64
import json
import logging
import time
from datetime import timedelta
from uuid import uuid4

from django.utils import timezone

from reNgine.definitions import FAILED_TASK, INITIATED_TASK, RUNNING_TASK

logger = logging.getLogger(__name__)

QUIET = timedelta(minutes=15)  # nothing is closed before this time without any step
BETWEEN_LOOKS = 20  # seconds: a scan may be between two steps at the first look
MESSAGE = "Le scan s'est arrêté avant la fin. Cause la plus courante : l'outil ou l'ordinateur a redémarré."


def _owners(value):
    """{(scan id, subscan id or None)} named in the arguments of a task."""
    if isinstance(value, dict):
        found = set()
        scan = value.get('scan_history_id') or value.get('scan_id')
        if scan:
            found.add((int(scan), int(value['subscan_id']) if value.get('subscan_id') else None))
        return found.union(*map(_owners, value.values()))
    if isinstance(value, (list, tuple)):
        return set().union(*map(_owners, value))
    return set()


def _running():
    """What the workers run or hold, or None if one of them does not answer."""
    from reNgine.celery import app
    look = app.control.inspect(timeout=5)
    answering = {q['name'] for queues in (look.active_queues() or {}).values() for q in queues}
    if not {t.queue for t in app.tasks.values() if getattr(t, 'queue', None)} <= answering:
        return None
    found = set()
    for answer in (look.active(), look.reserved(), look.scheduled()):
        if answer is None:
            return None
        for tasks in answer.values():
            for task in tasks:
                task = task.get('request', task)
                found |= _owners([task.get('args'), task.get('kwargs')])
    return found


def _waiting():
    """What waits in the broker: in the queues, and given to a worker that did not start it."""
    from reNgine.celery import app
    found = set()
    with app.connection_for_read() as connection:
        client = connection.default_channel.client
        raw = [m for t in {t.queue for t in app.tasks.values() if getattr(t, 'queue', None)} for m in client.lrange(t, 0, -1)]
        raw += [json.dumps(json.loads(m)[0]) for m in client.hvals('unacked')]
    for message in raw:
        message = json.loads(message)
        body = message['body']
        if message.get('properties', {}).get('body_encoding') == 'base64':
            body = base64.b64decode(body)
        found |= _owners(json.loads(body))
    return found


def alive():
    """{(scan id, subscan id or None)} that will go on by themselves, None when it cannot be known."""
    try:
        running = _running()
        return None if running is None else running | _waiting()
    except Exception as e:
        logger.error('Cannot know which scans are alive: %s', e)
        return None


def _quiet(scan, subscan, now):
    from startScan.models import ScanActivity
    last = (subscan or scan).start_scan_date
    steps = ScanActivity.objects.filter(scan_of=scan)
    if subscan:
        steps = steps.filter(celery_id__in=subscan.celery_ids or [])
    newest = steps.order_by('-time').values_list('time', flat=True).first()
    return now - max(filter(None, (last, newest)), default=now - 2 * QUIET) > QUIET


def _unfinished(now):
    from startScan.models import ScanHistory, SubScan
    scans = ScanHistory.objects.filter(scan_status__in=(INITIATED_TASK, RUNNING_TASK))
    subscans = SubScan.objects.filter(status__in=(INITIATED_TASK, RUNNING_TASK)).select_related('scan_history')
    return ([(s, None) for s in scans if _quiet(s, None, now)]
            + [(s.scan_history, s) for s in subscans if s.scan_history and _quiet(s.scan_history, s, now)])


def _dead(rows):
    """Rows without any sign of life. A scan keeps its own sign: a test of one address
    that runs next to it says nothing about it."""
    seen = alive() if rows else set()
    return [] if seen is None else [(scan, sub) for scan, sub in rows if (scan.id, sub.id if sub else None) not in seen]


def _close(scan, subscan):
    from reNgine.celery_custom_task import remember_task
    from reNgine.tasks.reporting import report
    from startScan.models import ScanActivity
    owner = subscan or scan
    ids = owner.celery_ids or []
    left = ScanActivity.objects.filter(scan_of=scan, celery_id__in=ids, status=RUNNING_TASK)
    if not left.update(status=FAILED_TASK, error_message=MESSAGE):
        name = str(uuid4())
        ScanActivity.objects.create(scan_of=scan, name='interrupted', title='Interrupted', time=timezone.now(), status=FAILED_TASK,
                                    celery_id=name, error_message=MESSAGE)
        remember_task(owner, name)
    report.delay(ctx={'scan_history_id': scan.id, 'engine_id': scan.scan_type_id, 'subscan_id': subscan.id if subscan else None})


def close_interrupted(pause=BETWEEN_LOOKS):
    """Returns the closed scans, as [(scan id, subscan id or None)]."""
    first = _dead(_unfinished(timezone.now()))
    if not first:
        return []
    time.sleep(pause)
    again = {(scan.id, sub.id if sub else None) for scan, sub in _unfinished(timezone.now())}  # finished or stopped meanwhile?
    closed = []
    for scan, subscan in _dead([x for x in first if (x[0].id, x[1].id if x[1] else None) in again]):
        logger.warning('Scan %s (subscan %s) was interrupted: closed as incomplete', scan.id, subscan and subscan.id)
        _close(scan, subscan)
        closed.append((scan.id, subscan.id if subscan else None))
    return closed
