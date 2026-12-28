"""'Stop' stops the tools and the next steps, and a stopped scan leaves nothing behind."""
import datetime
import io
import tempfile
import threading
import time
from unittest import mock

from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import TransactionTestCase
from django.urls import reverse
from django.utils import timezone

from dashboard.models import Project
from reNgine.asm import stop
from reNgine.asm.lifecycle import record_check
from reNgine.definitions import ABORTED_TASK, RUNNING_TASK
from reNgine.tasks.command import run_command, stream_command
from reNgine.tasks.http import post_crawl
from scanEngine.models import EngineType
from startScan.models import (
    Command, ScanActivity, ScanDiff, ScanHistory, SubScan, Subdomain, VulnerabilityEvent, VulnerabilityLifecycle)
from startScan.tests.test_asm_register import RegisterCase, day
from targetApp.models import Domain


class RunningToolTests(TransactionTestCase):
    """Real programs, and a watcher with its own database connection."""

    def setUp(self):
        now = timezone.now()
        project = Project.objects.create(name='p', slug='p', insert_date=now)
        domain = Domain.objects.create(name='alpha.example', project=project, insert_date=now)
        engine = EngineType.objects.create(engine_name='A', yaml_configuration='')
        self.scan = ScanHistory.objects.create(
            domain=domain, scan_type=engine, start_scan_date=now, scan_status=RUNNING_TASK)
        patch = mock.patch.object(stop, 'CHECK_EVERY', 0.2)
        patch.start()
        self.addCleanup(patch.stop)

    def later(self, action):
        timer = threading.Timer(0.5, action)
        timer.start()
        self.addCleanup(timer.join)

    def abort(self):
        ScanHistory.objects.filter(pk=self.scan.pk).update(scan_status=ABORTED_TASK)
        stop.connection.close()

    def delete(self):
        ScanHistory.objects.filter(pk=self.scan.pk).delete()
        stop.connection.close()

    def test_a_running_tool_is_killed_with_what_it_started(self):
        for action in (self.abort, self.delete):
            self.later(action)
            started = time.monotonic()
            self.assertEqual(run_command('sleep 20 | sleep 20', shell=True, scan_id=self.scan.pk), (-1, ''))
            self.assertLess(time.monotonic() - started, 5)

    def test_a_tool_read_line_by_line_is_killed(self):
        self.later(self.abort)
        started = time.monotonic()
        lines = list(stream_command("echo one; sleep 20; echo two", shell=True, scan_id=self.scan.pk))
        self.assertLess(time.monotonic() - started, 5)
        self.assertNotIn('two', lines)

    def test_a_scan_that_goes_on_is_left_alone(self):
        self.assertEqual(run_command('sleep 1; echo done', shell=True, scan_id=self.scan.pk), (0, 'done\n'))
        self.assertEqual(list(stream_command('sleep 1; echo done', shell=True, scan_id=self.scan.pk)), ['done'])
        self.assertEqual(run_command('echo done', shell=True), (0, 'done\n'), 'a command without a scan')


class StoppedTests(RegisterCase):
    def status(self, scan, value):
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=value)

    def subscan(self, scan, status):
        return SubScan.objects.create(
            scan_history=scan, subdomain=Subdomain.objects.filter(scan_history=scan).first(),
            start_scan_date=scan.start_scan_date, status=status, type='vulnerability_scan', celery_ids=[])

    def test_nothing_starts_after_a_stop(self):
        scan = self.scan(1)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        ctx = {'scan_history_id': scan.id, 'results_dir': folder.name}
        with mock.patch('reNgine.celery_custom_task.RengineTask.notify'), \
                mock.patch('reNgine.tasks.http.get_http_urls', return_value=[]) as step:
            post_crawl(ctx=ctx)
            self.assertTrue(step.called)
            step.reset_mock()
            self.status(scan, ABORTED_TASK)
            activities = ScanActivity.objects.count()
            post_crawl(ctx=ctx)
            self.assertFalse(step.called)
            self.assertEqual(ScanActivity.objects.count(), activities)
        self.assertEqual(run_command('echo x', shell=True, scan_id=scan.id), (-1, ''))
        self.assertEqual(list(stream_command('echo x', shell=True, scan_id=scan.id)), [])
        self.assertFalse(Command.objects.exists())

    def test_a_subscan_can_run_on_a_scan_stopped_earlier(self):
        scan = self.scan(1)
        self.status(scan, ABORTED_TASK)
        running, stopped = self.subscan(scan, RUNNING_TASK), self.subscan(scan, ABORTED_TASK)
        self.assertFalse(stop.is_stopped(scan.id, running.id))
        self.assertTrue(stop.is_stopped(scan.id, stopped.id))
        self.assertTrue(stop.is_stopped(scan.id))
        self.assertFalse(stop.is_command_stopped(scan.id), 'may be a command of the running subscan')
        with stop.task_of(stopped.id):
            self.assertTrue(stop.is_command_stopped(scan.id))
        with stop.task_of(None):
            self.assertTrue(stop.is_command_stopped(scan.id))
        scan.delete()
        self.assertTrue(stop.is_stopped(scan.pk or 999999))

    def test_a_scan_stopped_while_waiting_does_not_start(self):
        from reNgine.tasks.scan import initiate_scan
        scan = self.scan(1)
        self.status(scan, ABORTED_TASK)
        EngineType.objects.update(yaml_configuration='vulnerability_scan: {}')
        with mock.patch('reNgine.tasks.scan.send_scan_notif'), mock.patch('reNgine.tasks.scan.chain') as chain:
            done = initiate_scan(scan_history_id=scan.id, domain_id=self.domain.id, engine_id=self.engines[0].id)
        scan.refresh_from_db()
        self.assertEqual((done['error'], scan.scan_status, chain.called), ('Scan stopped', ABORTED_TASK, False))

    def test_stop_then_delete_leaves_nothing(self):
        from reNgine.tasks.reporting import report
        self.scan(1)

        def trace():
            return (list(VulnerabilityEvent.objects.values_list('id', flat=True)), ScanDiff.objects.count(),
                    list(VulnerabilityLifecycle.objects.values('id', 'status', 'times_seen', 'consecutive_missing')))
        before = trace()
        scan = self.scan(2, urls=('https://www.alpha.example/other',), process=False)
        self.status(scan, RUNNING_TASK)
        with mock.patch('dashboard.views.messages'):  # no message middleware in the test client
            self.client.force_login(User.objects.create_superuser('root', 'r@alpha.example', 'x'))
        with mock.patch('api.views.app.control.revoke'), mock.patch('reNgine.tasks.reporting.send_scan_notif'):
            self.client.post(reverse('api:stop_scan'), {'scan_id': scan.id}, content_type='application/json')
            report(ctx={'scan_history_id': scan.id, 'engine_id': self.engines[0].id})
        scan.refresh_from_db()
        self.assertEqual(scan.scan_status, ABORTED_TASK)
        with mock.patch('startScan.views.run_command'):
            self.client.post(reverse('delete_scan', args=[self.project.slug, scan.id]))
        self.assertFalse(ScanHistory.objects.filter(pk=scan.id).exists())
        self.assertEqual(trace(), before)


class ForgetTests(RegisterCase):
    def test_lines_of_a_deleted_scan(self):
        self.scan(1)
        clean = VulnerabilityLifecycle.objects.values().get()
        scan = self.scan(3, urls=('https://www.alpha.example:8443',))
        record_check(self.row(port=443), 'absent', day(3) + datetime.timedelta(minutes=5), {'answered': True}, scan=scan)
        kept = User.objects.create_user('ana')
        record_check(self.row(port=443), 'present', day(3) - datetime.timedelta(minutes=5), {}, author=kept)
        self.assertEqual(self.row(port=443).status, 'fixed')
        period = [f'{timezone.localtime(day(3) + datetime.timedelta(minutes=m)):%Y-%m-%d %H:%M}' for m in (-10, 90)]

        def forget(*options):
            out = io.StringIO()
            call_command('asm_forget_scan', '--from', period[0], '--to', period[1], *options, stdout=out)
            return out.getvalue()
        self.assertIn('0 ligne(s)', forget('--apply'), 'the scan still exists')
        scan.delete()
        self.assertIn('3 ligne(s)', forget())
        self.assertEqual(VulnerabilityLifecycle.objects.count(), 2, 'only shown')
        self.assertIn('0 ligne(s)', forget('--apply', '--target', 'other.example'))
        self.assertIn('Corrigée -> Ouverte', forget('--apply'))
        row = self.row()
        self.assertEqual((row.id, row.status, row.consecutive_missing, row.times_seen),
                         (clean['id'], 'open', 0, 2))
        self.assertEqual(list(row.events.values_list('kind', 'author_name')), [('seen', ''), ('check', 'ana')])
