"""Scans cut by a restart are closed, the others are left alone. Fictitious data."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from easm.tests.base import EasmCase
from reNgine.asm import interrupted
from reNgine.definitions import ABORTED_TASK, FAILED_TASK, INITIATED_TASK, RUNNING_TASK, SUCCESS_TASK
from startScan.models import ScanActivity, ScanHistory, SubScan


class InterruptedTests(EasmCase):
    def setUp(self):
        super().setUp()
        self.scan = self.a['scan']
        self.old = timezone.now() - timedelta(hours=2)
        ScanHistory.objects.exclude(pk=self.scan.pk).update(scan_status=SUCCESS_TASK)
        SubScan.objects.update(status=SUCCESS_TASK)
        ScanActivity.objects.all().delete()
        self.set(scan_status=RUNNING_TASK, start_scan_date=self.old, celery_ids=['t1'])

    def set(self, **values):
        ScanHistory.objects.filter(pk=self.scan.pk).update(**values)
        self.scan.refresh_from_db()

    def step(self, when=None, status=RUNNING_TASK, task='t1'):
        row = ScanActivity.objects.create(scan_of=self.scan, name='port_scan', title='Port scan', time=self.old, status=status, celery_id=task)
        ScanActivity.objects.filter(pk=row.pk).update(time=when or self.old)
        return row

    def run_it(self, *alive):
        """`alive`: what the workers and the broker say, at each of the two looks."""
        from reNgine.tasks.reporting import report
        with mock.patch.object(interrupted, 'alive', side_effect=list(alive) or [set(), set()]), \
                mock.patch.object(report, 'delay', side_effect=lambda ctx: report(ctx=ctx)), \
                mock.patch('reNgine.tasks.reporting.send_scan_notif'), mock.patch('reNgine.asm.recheck.recheck_after_scan') as recheck:
            closed = interrupted.close_interrupted(pause=0)
        self.scan.refresh_from_db()
        recheck.assert_not_called()  # an incomplete scan concludes nothing
        return closed

    def test_a_dead_scan_is_closed_as_incomplete(self):
        step = self.step()
        self.assertEqual(self.run_it(), [(self.scan.id, None)])
        step.refresh_from_db()
        self.assertEqual((self.scan.scan_status, step.status), (FAILED_TASK, FAILED_TASK))
        self.assertEqual(self.scan.error_message, interrupted.MESSAGE)
        self.assertIsNotNone(self.scan.stop_scan_date)

    def test_a_scan_cut_between_two_steps(self):
        self.step(status=SUCCESS_TASK)
        self.run_it()
        self.assertEqual((self.scan.scan_status, self.scan.error_message), (FAILED_TASK, interrupted.MESSAGE))
        self.assertEqual(ScanActivity.objects.filter(scan_of=self.scan, name='interrupted').count(), 1)

    def test_a_scan_that_never_started(self):
        self.set(scan_status=INITIATED_TASK, celery_ids=[])
        self.run_it()
        self.assertEqual(self.scan.scan_status, FAILED_TASK)

    def test_what_is_alive_is_left_alone(self):
        self.step()
        me = {(self.scan.id, None)}
        for alive in ([me, me], [set(), me], [None], [set(), None]):
            self.assertEqual(self.run_it(*alive), [])
            self.assertEqual(self.scan.scan_status, RUNNING_TASK)

    def test_a_recent_step_or_start_is_a_sign_of_life(self):
        self.step(when=timezone.now() - timedelta(minutes=3))
        self.assertEqual(self.run_it(), [])
        ScanActivity.objects.all().delete()
        self.set(start_scan_date=timezone.now())
        self.assertEqual(self.run_it(), [])

    def test_stopped_by_a_person_between_the_two_looks(self):
        self.step()

        def stopped():
            self.set(scan_status=ABORTED_TASK)
            return set()
        with mock.patch.object(interrupted, 'alive', side_effect=stopped):
            self.assertEqual(interrupted.close_interrupted(pause=0), [])
        self.assertEqual(self.scan.scan_status, ABORTED_TASK)

    def test_one_address_next_to_a_finished_scan(self):
        self.set(scan_status=SUCCESS_TASK)
        sub = self.a['subscan']
        SubScan.objects.filter(pk=sub.pk).update(status=RUNNING_TASK, start_scan_date=self.old, celery_ids=['t9'])
        self.step(task='t9')
        self.assertEqual(self.run_it({(self.scan.id, sub.id)}), [])
        self.assertEqual(self.run_it({(self.scan.id, None)}, {(self.scan.id, None)}), [(self.scan.id, sub.id)])
        sub.refresh_from_db()
        self.assertEqual((sub.status, sub.error_message, self.scan.scan_status), (FAILED_TASK, interrupted.MESSAGE, SUCCESS_TASK))

    def test_names_in_the_arguments_of_a_task(self):
        ctx = {'scan_history_id': 7, 'subscan_id': None, 'urls': ['x']}
        self.assertEqual(interrupted._owners([[], {'ctx': ctx}]), {(7, None)})
        self.assertEqual(interrupted._owners([[{'scan_history_id': 7, 'subscan_id': '4'}], {'description': 'x'}]), {(7, 4)})
        self.assertEqual(interrupted._owners([['ls'], {'scan_id': 9}]), {(9, None)})
        self.assertEqual(interrupted._owners([None, {'scan_history_id': 0}]), set())

    def test_a_worker_that_does_not_answer(self):
        with mock.patch('reNgine.celery.app.control.inspect') as look:
            look.return_value.active_queues.return_value = {'w1': [{'name': 'io_queue'}]}
            self.assertIsNone(interrupted.alive())
            look.return_value.active_queues.side_effect = OSError('broker')
            self.assertIsNone(interrupted.alive())
