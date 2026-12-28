"""Make "Stop" really stop a scan.

The workers run in gevent mode, where Celery cannot kill a running task (its pool
has no terminate_job). "Stop" therefore only changed the displayed status: the tool
that was running went on, then the next steps started. So every step looks at the
status before it starts, and every running tool is watched and killed when its scan
is stopped or deleted.
"""
import logging
import os
import signal
import subprocess
import threading
from contextlib import contextmanager

from django.db import connection

from reNgine.definitions import ABORTED_TASK, RUNNING_TASK

logger = logging.getLogger(__name__)

CHECK_EVERY = 3  # seconds
KILL_AFTER = 5   # seconds left to a tool to end by itself

# The task running here. In gevent mode, a thread local is local to the greenlet.
_task = threading.local()


@contextmanager
def task_of(subscan_id):
    """Commands started in this block belong to this subscan, or to the whole scan if None."""
    previous = getattr(_task, 'owner', None)
    _task.owner = (subscan_id,)
    try:
        yield
    finally:
        _task.owner = previous


def is_stopped(scan_id, subscan_id=None):
    """Stopped by a person, or deleted."""
    from startScan.models import ScanHistory, SubScan
    if not scan_id:
        return False
    try:
        row = (SubScan.objects.filter(pk=subscan_id).values_list('status') if subscan_id
               else ScanHistory.objects.filter(pk=scan_id).values_list('scan_status')).first()
    except Exception as e:
        logger.error('Cannot read the status of scan %s, it goes on: %s', scan_id, e)
        return False
    return row is None or row[0] == ABORTED_TASK


def _command_stopped(scan_id, owner):
    from startScan.models import SubScan
    if owner:
        return is_stopped(scan_id, owner[0])
    # Started outside a scan step, so it may belong to a subscan, which can run on a
    # scan that was stopped earlier.
    return is_stopped(scan_id) and not SubScan.objects.filter(
        scan_history_id=scan_id, status=RUNNING_TASK).exists()


def is_command_stopped(scan_id):
    return _command_stopped(scan_id, getattr(_task, 'owner', None))


def _kill(process):
    """The tool and what it started. It must lead its own group (start_new_session)."""
    for number in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, number)
            process.wait(timeout=KILL_AFTER)
        except (OSError, subprocess.TimeoutExpired):
            pass


@contextmanager
def killed_with_scan(process, scan_id):
    """Watch the scan while its tool runs. Yields an event, set if the tool was killed."""
    killed, done = threading.Event(), threading.Event()
    # Inside a transaction, the watcher would not see the scan and believe it deleted.
    if not scan_id or connection.in_atomic_block:
        yield killed
        return
    owner = getattr(_task, 'owner', None)

    def watch():
        while not done.wait(CHECK_EVERY):
            try:
                stopped = _command_stopped(scan_id, owner)
            except Exception as e:
                logger.error('Cannot read the status of scan %s: %s', scan_id, e)
                continue
            finally:
                connection.close()  # one more open connection per tool would be too many
            if stopped and process.poll() is None:
                logger.warning('Scan %s was stopped: killing its running tool', scan_id)
                killed.set()
                _kill(process)
                return

    threading.Thread(target=watch, daemon=True).start()
    try:
        yield killed
    finally:
        done.set()
