"""A tool that crashes, a test of one address, a flaw seen by the name and by the IP."""
import datetime
import os
import stat
import tempfile
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase
from django.urls import reverse

from reNgine.asm import tool_failures
from reNgine.asm.lifecycle import rebuild_for_domain, record_check, record_decision, update_lifecycle
from reNgine.asm.twins import also_by_ip, one_line_each, pairs, shown_under, with_their_ip
from reNgine.definitions import ABORTED_TASK, FAILED_TASK, RUNNING_TASK, SUCCESS_TASK
from reNgine.tasks.command import run_command, stream_command
from reNgine.tasks.http import http_crawl, post_crawl
from reNgine.tasks.port_scan import port_scan
from reNgine.tasks.reporting import report
from scanEngine.models import EngineType
from startScan.models import (
    Command, IpAddress, ScanActivity, ScanDiff, ScanHistory, SubScan, Subdomain, Vulnerability,
    VulnerabilityLifecycle)
from startScan.tests.test_asm_register import WWW, RegisterCase, day

HOUR = datetime.timedelta(hours=1)
OTHER = f'{WWW}:8443'


class ExplainTests(SimpleTestCase):
    def test_what_is_a_failure(self):
        gone = '[ERR] no valid ipv4 or ipv6 targets were found'
        for cmd, code, errors, failed in (
                ('nuclei -l x', 0, 'anything', False), ('nuclei -l x', 1, '[FTL] could not read', True),
                ('/usr/bin/nuclei -l x', 2, '', True), ('nuclei -update-templates', 1, 'no network', False),
                ('nuclei -l x -severity low', 1, 'no templates provided for scan', False),
                ('naabu -l x', 1, gone, False), ('naabu -l x', 1, 'permission denied', True),
                ('httpx -l x', None, '', False), ('httpx -l x', 127, '', True), ('nmap x', 1, 'odd', False),
                ('nmap x', -11, '', True), ('amass enum', 137, '', True), ('ctfr -d x', 1, '', False), ('dalfox x', 1, '', False), ('dalfox x', 137, '', True),
                ('echo x | grep y', 1, '', False), ('cat x', 1, '', False), ('', 1, '', False)):
            self.assertEqual(bool(tool_failures.explain(cmd, code, errors)), failed, (cmd, code, errors))

    def test_the_reason_is_the_last_line_without_its_colours(self):
        self.assertEqual(
            tool_failures.explain('nuclei -l x', 1, 'line one\n\x1b[31m[FTL]\x1b[0m Could not run: no such file\n'),
            "Nuclei s'est arrêté en erreur (code 1) : Could not run: no such file")
        self.assertEqual(tool_failures.explain('httpx', 2, '', '{"url": "https://www.alpha.example"}'),
                         "httpx s'est arrêté en erreur (code 2).")
        self.assertIn('mémoire', tool_failures.explain('nuclei', -9))
        self.assertLessEqual(len(tool_failures.explain('nuclei', 1, 'x' * 5000)), 300)

    def test_nothing_is_kept_outside_a_task(self):
        tool_failures.note('nuclei', 1)
        with tool_failures.watched() as outer:
            with tool_failures.watched() as inner:
                tool_failures.note('nuclei', 1)
            tool_failures.note('nuclei', 0)
        self.assertEqual((len(inner), len(outer)), (1, 0))


class ScanCase(RegisterCase):
    def setUp(self):
        super().setUp()
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        for target in ('reNgine.celery_custom_task.RengineTask.notify', 'reNgine.tasks.reporting.send_scan_notif',
                       'reNgine.tasks.asm_enrichment.tell_about_scan.delay', 'reNgine.asm.names.look'):
            patch = mock.patch(target)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch('reNgine.asm.recheck.recheck_after_scan')
        self.recheck = patch.start()
        self.addCleanup(patch.stop)

    def tool(self, name, code, out='', err=''):
        path = os.path.join(self.folder.name, name)
        with open(path, 'w') as f:
            f.write(f"#!/bin/sh\necho '{out}'\necho '{err}' >&2\nexit {code}\n")
        os.chmod(path, stat.S_IRWXU)
        return path

    def ctx(self, scan, subscan=None):
        return {'scan_history_id': scan.id, 'subscan_id': subscan.id if subscan else None, 'engine_id': self.engines[0].id,
                'results_dir': self.folder.name}

    def running(self, when, urls=(WWW,), **fields):
        scan = self.scan(when, urls=urls, process=False, **fields)
        ScanHistory.objects.filter(pk=scan.pk).update(scan_status=RUNNING_TASK, celery_ids=[])
        scan.refresh_from_db()
        return scan

    def end(self, scan, failed='', subscan=None):
        """A step, successful or not, then the end of the scan."""
        ScanActivity.objects.create(
            name='nuclei_scan', title='Nuclei', time=day(1), scan_of=scan, status=FAILED_TASK if failed else SUCCESS_TASK,
            error_message=failed or None, celery_id=f'step-{subscan.pk if subscan else scan.pk}')
        report(ctx=self.ctx(scan, subscan))
        (subscan or scan).refresh_from_db()

    def alone(self, scan, when, urls=(), status=RUNNING_TASK, engine=1):
        """A test of one address on this scan, which found these addresses."""
        one = SubScan.objects.create(
            scan_history=scan, subdomain=scan.subdomain_set.first(), start_scan_date=day(when), status=status,
            type='vulnerability_scan', engine=self.engines[engine], celery_ids=[])
        SubScan.objects.filter(pk=one.pk).update(start_scan_date=day(when), celery_ids=[f'step-{one.pk}'])
        one.refresh_from_db()
        for url in urls:
            Vulnerability.objects.create(
                name='Exposed file', template_id='exposed-file', source='nuclei', type='http', severity=2, priority_tier=3,
                scan_history=scan, target_domain=self.domain, subdomain=one.subdomain, http_url=url, input_url=url,
                discovered_date=day(when) + HOUR).vuln_subscan_ids.add(one)
        return one


class CrashTests(ScanCase):
    def test_a_step_whose_tool_crashed_is_failed_but_keeps_its_results(self):
        scan = self.running(1)
        tool, found = self.tool('nuclei', 1, '{"found": 1}', '[FTL] out of space'), []

        def step(*args, **kwargs):
            found.extend(stream_command(f'{tool} -l x', scan_id=scan.id))
            return []
        with mock.patch('reNgine.tasks.http.get_http_urls', side_effect=step):
            post_crawl(ctx=self.ctx(scan))
        self.assertEqual(found[0], {'found': 1})
        activity = ScanActivity.objects.get(scan_of=scan)
        self.assertEqual((activity.status, activity.error_message),
                         (FAILED_TASK, "Nuclei s'est arrêté en erreur (code 1) : out of space"))
        self.assertEqual(set(Command.objects.values_list('return_code', flat=True)), {1})

    def test_a_missing_tool(self):
        scan = self.running(1)
        for run in (run_command, lambda cmd, **k: list(stream_command(cmd, **k))):
            with mock.patch('reNgine.tasks.http.get_http_urls', side_effect=lambda *a, **k: run('/nowhere/naabu -l x', scan_id=scan.id)):
                post_crawl(ctx=self.ctx(scan))
            step = ScanActivity.objects.get()
            self.assertEqual((step.status, step.error_message),
                             (FAILED_TASK, "Naabu n'a pas pu démarrer : No such file or directory"))
            step.delete()

    def test_a_tool_that_ends_well_changes_nothing(self):
        scan = self.running(1)
        with mock.patch('reNgine.tasks.http.get_http_urls',
                        side_effect=lambda *a, **k: run_command(self.tool('httpx', 0, err='warning'), scan_id=scan.id) and []):
            post_crawl(ctx=self.ctx(scan))
        self.assertEqual(ScanActivity.objects.get(scan_of=scan).status, SUCCESS_TASK)

    def test_the_time_left_to_a_port_has_its_unit(self):
        """Naabu 2.3.5 reads « 5000 » as 5,000 seconds."""
        EngineType.objects.update(yaml_configuration='port_scan: {timeout: 5}')
        asked = []
        with mock.patch.dict(port_scan.run.__globals__, stream_command=lambda cmd, **k: asked.append(cmd) or iter([])):
            port_scan(hosts=['www.alpha.example'], ctx={**self.ctx(self.running(1)), 'yaml_configuration': {'port_scan': {'timeout': 5}}})
        self.assertIn(' -timeout 5000ms ', asked[0])

    def test_no_port_was_tested(self):
        """Naabu found no IP address: normal when no site answers, else to be explained."""
        EngineType.objects.update(yaml_configuration='port_scan: {}')
        self.tool('naabu', 1, err='[FTL] Could not run enumeration: no valid ipv4 or ipv6 targets were found')

        def steps(alone=False, answers=0):
            scan = self.running(1)
            scan.subdomain_set.update(http_status=answers)
            one = self.alone(scan, 1) if alone else None
            with mock.patch.dict(os.environ, PATH=f"{self.folder.name}:{os.environ['PATH']}"):
                port_scan(hosts=['www.alpha.example'], ctx={**self.ctx(scan, one), 'yaml_configuration': {}})
            return ScanActivity.objects.filter(scan_of=scan).latest('id')
        self.assertEqual(steps().status, SUCCESS_TASK)
        ScanActivity.objects.all().delete()
        self.assertEqual(steps(answers=200).status, FAILED_TASK)
        ScanActivity.objects.all().delete()
        step = steps(alone=True)
        self.assertEqual(step.status, FAILED_TASK)
        self.assertIn('aucun port testé', step.error_message)

    def test_a_hidden_visit_that_crashed_is_shown_once(self):
        scan = self.running(1)

        def crash(*args, **kwargs):
            run_command(self.tool('httpx', 2, err='bad option'), scan_id=scan.id)
            return []
        for _ in range(3):
            with mock.patch.object(http_crawl, 'run', side_effect=crash):
                http_crawl(urls=[WWW], ctx={**self.ctx(scan), 'track': False})
            scan.refresh_from_db()
        activity = ScanActivity.objects.get(scan_of=scan)
        self.assertEqual((activity.name, activity.status), ('http_crawl', FAILED_TASK))
        self.assertIn('bad option', activity.error_message)

    def test_an_engine_without_vulnerability_test_says_nothing(self):
        """Screenshots only, for instance: nothing was tested, so nothing is missing."""
        self.scan(1)
        for n, tasks, missed in ((2, ['http_crawl', 'screenshot'], 0), (3, ['http_crawl', 'vulnerability_scan'], 1)):
            scan = self.scan(n, (), process=False)
            ScanHistory.objects.filter(pk=scan.pk).update(tasks=tasks)
            self.assertEqual(update_lifecycle(scan.id)['missed'], missed, tasks)

    def test_tasks_that_start_together_are_all_remembered(self):
        from reNgine.celery_custom_task import remember_task
        scan = self.running(1)
        same = ScanHistory.objects.get(pk=scan.pk)
        remember_task(scan, 'one')
        remember_task(same, 'two')
        remember_task(same, None)
        scan.refresh_from_db()
        self.assertEqual(scan.celery_ids, ['one', 'two'])

    def test_an_incomplete_scan_only_adds(self):
        self.scan(1, urls=(WWW, OTHER))
        scan = self.running(2, urls=(OTHER, f'{WWW}:9443'))
        self.end(scan, failed="Nuclei s'est arrêté en erreur (code 1).")
        self.assertEqual((scan.scan_status, scan.error_message), (FAILED_TASK, "Nuclei s'est arrêté en erreur (code 1)."))
        rows = {lc.port: (lc.status, lc.times_seen, lc.consecutive_missing) for lc in VulnerabilityLifecycle.objects.all()}
        self.assertEqual(rows, {443: ('new', 1, 0), 8443: ('open', 2, 0), 9443: ('new', 1, 0)})
        self.assertFalse(self.recheck.called)
        diff = ScanDiff.objects.get(current_scan=scan)
        self.assertEqual((diff.vulns_added, diff.vulns_removed), (1, 0))
        self.assertEqual(self.changes(scan), {'new': 1})
        rebuild_for_domain(self.domain.id)
        self.assertEqual(self.row(port=443).consecutive_missing, 0, 'replayed the same way')

    def test_a_complete_scan_is_unchanged(self):
        self.scan(1, urls=(WWW, OTHER))
        scan = self.running(2)
        self.end(scan)
        self.assertEqual((scan.scan_status, scan.error_message), (SUCCESS_TASK, None))
        self.assertEqual(self.row(port=8443).consecutive_missing, 1)
        self.assertTrue(self.recheck.called)

    def test_the_summary_says_that_the_scan_is_incomplete(self):
        from reNgine.asm.alerting import build_alert_message
        from reNgine.asm.diff import INCOMPLETE
        self.scan(1)
        scan = self.running(2, urls=(WWW, OTHER))
        self.end(scan, failed='x')
        self.assertIn(INCOMPLETE, build_alert_message(ScanDiff.objects.get(current_scan=scan)))
        complete = self.running(3)
        self.end(complete)
        self.assertNotIn(INCOMPLETE, build_alert_message(ScanDiff.objects.get(current_scan=complete)))


class OneAddressTests(ScanCase):
    def test_what_it_finds_enters_the_register(self):
        scan = self.scan(1)
        ended = scan.stop_scan_date
        one = self.alone(scan, 3, urls=(OTHER,))
        self.end(scan, subscan=one)
        row = self.row(port=8443)
        self.assertEqual((one.status, row.status, row.first_seen_date), (SUCCESS_TASK, 'new', day(3) + HOUR))
        self.assertEqual(row.events.get().details['subscan_id'], one.id)
        scan.refresh_from_db()
        self.assertEqual((scan.stop_scan_date, scan.scan_status), (ended, SUCCESS_TASK), 'the scan itself is over')
        self.assertEqual(self.changes(scan), {'new': 1}, 'only what the scan found')
        self.assertFalse(self.recheck.called or ScanDiff.objects.exists())

    def test_what_it_does_not_find_means_nothing(self):
        scan = self.scan(1)
        self.end(scan, subscan=self.alone(scan, 3))
        self.assertEqual((self.row().status, self.row().consecutive_missing), ('new', 0))

    def test_found_again(self):
        scan = self.scan(1)
        self.check('absent', 2)
        one = self.alone(scan, 3)
        Vulnerability.objects.get().vuln_subscan_ids.add(one)
        self.end(scan, subscan=one)
        self.assertEqual(self.row().status, 'reappeared')
        rebuild_for_domain(self.domain.id)
        self.end(scan, subscan=one)
        self.assertEqual((self.row().times_seen, self.row().events.filter(kind='seen_alone').count()), (2, 1))

    def test_the_scan_does_not_get_what_it_did_not_find(self):
        scan = self.scan(1)
        one = self.alone(scan, 3, urls=(OTHER,))
        self.end(scan, subscan=one)
        rebuild_for_domain(self.domain.id)
        self.assertEqual(list(self.row(port=8443).events.values_list('kind', flat=True)), ['seen_alone'])

    def test_a_crash_or_a_stop(self):
        scan = self.scan(1)
        crashed = self.alone(scan, 3, urls=(OTHER,))
        self.end(scan, subscan=crashed, failed='httpx s\'est arrêté en erreur (code 2).')
        self.assertEqual((crashed.status, bool(crashed.error_message)), (FAILED_TASK, True))
        self.assertEqual(self.row(port=8443).status, 'new')
        self.end(scan, subscan=self.alone(scan, 4, urls=(f'{WWW}:9443',), status=ABORTED_TASK))
        self.assertEqual(VulnerabilityLifecycle.objects.count(), 2, 'a stopped test leaves nothing')


class NameAndIpTests(ScanCase):
    IP = '192.0.2.10'

    def both(self, when, name=True, ip=True, tier=3, port=443, process=True, address=IP):
        """A scan that tested the site by its name and by its IP."""
        scan = self.scan(when, urls=(f'{WWW}:{port}',) if name else (), process=False)
        www = scan.subdomain_set.get()
        www.ip_addresses.add(IpAddress.objects.get_or_create(address=self.IP)[0])
        if ip:
            bare = Subdomain.objects.create(name=address, scan_history=scan, target_domain=self.domain)
            Vulnerability.objects.create(
                name='Exposed file', template_id='exposed-file', source='nuclei', type='http', severity=2, priority_tier=tier,
                scan_history=scan, target_domain=self.domain, subdomain=bare, http_url=f'https://{address}:{port}',
                input_url=f'https://{address}:{port}', discovered_date=day(when) + HOUR)
        if process:
            update_lifecycle(scan.id)
        return scan

    def shown(self):
        return sorted(one_line_each(VulnerabilityLifecycle.objects.all()).values_list('subdomain_name', flat=True))

    def test_one_line_and_both_histories(self):
        scan = self.both(1)
        self.assertEqual(VulnerabilityLifecycle.objects.count(), 2)
        self.assertEqual(self.shown(), ['www.alpha.example'])
        name, ip = self.row(subdomain_name='www.alpha.example'), self.row(subdomain_name=self.IP)
        self.assertEqual((also_by_ip([name, ip]), shown_under(ip), shown_under(name)), ({name.pk: [ip]}, [name], []))
        self.assertEqual(self.changes(scan), {'new': 1})

    def test_only_what_is_really_the_same(self):
        self.both(1, address='192.0.2.99')
        self.assertEqual(len(self.shown()), 2, 'an address of another server')
        self.both(2, name=False, port=8443)
        self.assertEqual(len(self.shown()), 3, 'another port')

    def test_the_ip_comes_back_when_only_the_name_is_repaired(self):
        self.both(1)
        name = self.row(subdomain_name='www.alpha.example')
        record_check(name, 'absent', day(2), {'answered': True})
        self.assertEqual(self.shown(), [self.IP, 'www.alpha.example'])
        record_check(self.row(subdomain_name=self.IP), 'absent', day(2), {'answered': True})
        self.assertEqual(self.shown(), ['www.alpha.example'])

    def test_nothing_more_urgent_is_hidden(self):
        self.both(1, tier=1)
        self.assertEqual(len(self.shown()), 2)
        self.assertEqual(len(pairs(VulnerabilityLifecycle.objects.all())), 1)

    def test_a_decision_is_for_both(self):
        self.both(1)
        with mock.patch('dashboard.views.messages'):  # no message middleware in the test client
            self.client.force_login(User.objects.create_superuser('root', 'r@alpha.example', 'x'))
        name = self.row(subdomain_name='www.alpha.example')
        url = reverse('asm_vuln_detail', args=[self.project.slug, name.pk])
        page = self.client.get(url).content.decode()
        self.assertIn(self.IP, page)
        page = self.client.get(reverse('asm_register', args=[self.project.slug])).content.decode()
        self.assertIn('aussi par l', page)
        self.assertIn(self.IP, self.client.get(
            reverse('asm_register', args=[self.project.slug]) + f'?q={self.IP}').content.decode())
        self.client.post(reverse('asm_set_disposition', args=[self.project.slug, name.pk]),
                         {'disposition': 'not_ours', 'disposition_reason': 'sold'})
        self.assertEqual(set(VulnerabilityLifecycle.objects.values_list('disposition', flat=True)), {'not_ours'})
        with mock.patch('reNgine.tasks.recheck_finding.delay') as delay, \
                mock.patch('reNgine.asm.recheck.why_not_recheckable', return_value=''), \
                mock.patch('reNgine.asm.recheck.refused_by_scope', return_value=''):
            self.client.post(reverse('asm_recheck', args=[self.project.slug, name.pk]))
        self.assertEqual(delay.call_count, 2)
        record_decision(self.row(subdomain_name=self.IP), self.user, 'remediate')
        self.assertEqual(len(self.shown()), 2, 'decided apart, shown apart')
        self.assertEqual(with_their_ip([name]), [name])
