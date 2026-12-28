"""Targeted recheck: only a test that really ran on a service that answered may
say that a finding is gone.

RealNucleiTests start small local web servers and run the real nuclei. They are
skipped where nuclei is not installed; run them in the celery container.
"""
import http.server
import shutil
import subprocess
import tempfile
import threading
from datetime import timedelta
from pathlib import Path
from unittest import mock, skipUnless

import yaml
from django.test import SimpleTestCase
from django.utils import timezone

from reNgine.asm import recheck
from reNgine.asm.lifecycle import record_check, update_lifecycle
from reNgine.definitions import ABORTED_TASK, RUNNING_TASK, SUCCESS_TASK
from reNgine.tasks.vulnerability import nuclei_individual_severity_module, nuclei_scan, parse_nuclei_result
from reNgine.utilities.database import save_vulnerability
from reNgine.utilities.url import sanitize_url
from startScan.models import (
    ScopePolicy, ScopeRule, SubScan, Subdomain, Vulnerability, VulnerabilityEvent,
    VulnerabilityLifecycle)
from startScan.tests.test_asm_register import RegisterCase, WWW

TARGET = {'host': 'www.alpha.example', 'port': 443, 'type': 'http', 'template_id': 'exposed-file',
          'template_path': '/nonexistent', 'inputs': ['https://www.alpha.example'], 'options': [],
          'headers': {}, 'proxy': '', 'usual_status': 200}


class VerdictTests(SimpleTestCase):
    """What is concluded from each observation, the network being simulated."""

    def verdict(self, connect='ok', ours=True, runs=((False, [404], False, None),) * 2, home=200, **target):
        with mock.patch.object(recheck, '_connect', return_value=connect), \
                mock.patch.object(recheck, '_own_connection_works', return_value=ours), \
                mock.patch.object(recheck, '_run_nuclei', side_effect=list(runs)) as nuclei, \
                mock.patch.object(recheck, '_home_page_status', return_value=home), \
                mock.patch.object(recheck, 'RETRY_DELAY', 0):
            result, reason, self.details = recheck.check_target({**TARGET, **target})
        self.assertTrue(reason)
        self.runs = nuclei.call_count
        return result

    def test_absent_needs_two_runs(self):
        self.assertEqual((self.verdict(), self.runs), ('absent', 2))
        self.assertEqual(self.verdict(runs=[(False, [404], False, None), (True, [], False, None)]), 'present')
        self.assertEqual(self.verdict(runs=[(False, [404], False, None), (False, [], False, 'error')]), 'inconclusive')

    def test_present(self):
        self.assertEqual((self.verdict(runs=[(True, [], False, None)]), self.runs), ('present', 1))

    def test_service_down(self):
        self.assertEqual((self.verdict(connect='no_answer'), self.runs), ('unreachable', 0))
        self.assertEqual(self.verdict(connect='no_name'), 'unreachable')

    def test_our_own_network_down(self):
        self.assertEqual(self.verdict(connect='no_answer', ours=False), 'inconclusive')
        self.assertEqual(self.verdict(connect='dns_error'), 'inconclusive')

    def test_gateway_answering_for_a_stopped_server(self):
        self.assertEqual(self.verdict(home=502), 'unreachable')
        self.assertEqual(self.verdict(runs=[(False, [503], False, None)]), 'unreachable')
        self.assertEqual(self.verdict(runs=[(False, [404, 503], False, None)]), 'inconclusive')

    def test_site_blocking_us(self):
        self.assertEqual(self.verdict(home=403), 'blocked')
        self.assertEqual(self.verdict(home=403, usual_status=403), 'absent', 'its usual answer')
        self.assertEqual(self.verdict(home=None), 'inconclusive')

    def test_a_refused_test_is_not_a_repair(self):
        for codes, page, error in (([403], False, None), ([429], False, None), ([200], True, None),
                                   ([403, 404], False, None), ([403], False, 'cut in the middle')):
            self.assertEqual(self.verdict(runs=[(False, codes, page, error)]), 'blocked', codes)
            self.assertEqual(self.details, {'answered': True, 'codes': codes})
        self.assertEqual(self.verdict(runs=((False, [401], False, None),) * 2), 'absent', 'a password is asked now')
        self.assertEqual(self.verdict(runs=[(True, [200, 403], False, None)]), 'present')

    def test_known_block_pages(self):
        for text in ('The requested URL was rejected. Please consult with your administrator.<br>ID: 1',
                     'Request unsuccessful. Incapsula incident ID: 1-2',
                     '<title>Web Page Blocked!</title>\n<p>URL: x</p><p>Attack ID: 20000010</p>'):
            self.assertTrue(recheck.BLOCK_PAGE.search(text), text)
        for text in ('Web page blocked by your settings', 'Forbidden', 'Contact your administrator'):
            self.assertFalse(recheck.BLOCK_PAGE.search(text), text)

    def test_dns_test_does_not_need_the_name_to_resolve(self):
        self.assertEqual(self.verdict(connect='no_name', type='dns', port=None), 'absent')


class InputTests(RegisterCase):
    def test_the_address_given_to_nuclei_is_recorded(self):
        scan = self.scan(1, urls=(), process=False)
        data = parse_nuclei_result({
            'template-id': 'exposed-file', 'type': 'http', 'url': 'https://www.alpha.example/app',
            'matched-at': 'https://www.alpha.example/app/.env', 'info': {'name': 'n', 'severity': 'low'}})
        sub = Subdomain.objects.get(scan_history=scan)
        for _ in range(2):  # same finding from two addresses: still one row
            save_vulnerability(target_domain=self.domain, scan_history=scan, subdomain=sub,
                               http_url='https://www.alpha.example/app/.env', **dict(data))
        self.assertEqual(Vulnerability.objects.get().input_url, 'https://www.alpha.example/app')
        update_lifecycle(scan.id)
        self.assertEqual(self.row().recheck_data['inputs'], ['https://www.alpha.example/app'])

    def test_a_certificate_finding_keeps_its_port(self):
        """What nuclei 3.4.7 prints for a TLS test: no url, and a host without port."""
        scan = self.scan(1, urls=(), process=False)
        lines = [{'template-id': 'expired-ssl', 'type': 'ssl', 'host': 'www.alpha.example', 'port': port,
                  'matched-at': f'www.alpha.example:{port}', 'info': {'name': 'n', 'severity': 'low'}}
                 for port in ('443', '8443', '8443')]
        with mock.patch('reNgine.tasks.vulnerability.stream_command', return_value=lines), \
                tempfile.TemporaryDirectory() as folder:
            nuclei_individual_severity_module('nuclei', 'low', False, ctx={
                'scan_history_id': scan.id, 'domain_id': self.domain.id, 'engine_id': self.engines[0].id,
                'results_dir': folder, 'track': False})
        update_lifecycle(scan.id)
        self.assertEqual({row.port: row.recheck_data['inputs'] for row in VulnerabilityLifecycle.objects.all()},
                         {443: ['www.alpha.example:443'], 8443: ['www.alpha.example:8443']})
        self.assertEqual(Vulnerability.objects.count(), 2)

    def test_older_findings_try_every_parent_path(self):
        self.scan(1, urls=('https://www.alpha.example:8443/app/.env?x=1',), input_url=None)
        base = 'https://www.alpha.example:8443'
        self.assertEqual(self.row().recheck_data['inputs'], [base, f'{base}/app', f'{base}/app/.env'])

    def test_https_scheme_is_not_damaged(self):
        self.assertEqual(sanitize_url('https://www.alpha.example:443/a'), 'https://www.alpha.example/a')
        self.assertEqual(sanitize_url('www.alpha.example:443'), 'https://www.alpha.example')

    def test_unsafe_or_unknown_tests_are_not_run(self):
        self.scan(1)
        row = self.row()
        self.assertEqual(recheck.why_not_recheckable(row), '')
        for template_id in ('a,b', '*', '-t', 'a b', ''):
            row.template_id = template_id
            self.assertTrue(recheck.why_not_recheckable(row), template_id)


class StoppedScanTests(RegisterCase):
    """A scan stopped halfway did not look at everything: it proves nothing."""

    def finish(self, scan, **ctx):
        from reNgine.tasks.reporting import report
        with mock.patch('reNgine.tasks.reporting.send_scan_notif') as notif, \
                mock.patch.object(recheck, 'recheck_after_scan') as after, \
                mock.patch('reNgine.asm.enrichment.enrich_scan'), \
                mock.patch('reNgine.asm.diff.build_diff', return_value=None) as diff:
            report(ctx={'scan_history_id': scan.id, 'engine_id': self.engines[0].id, **ctx})
        return after.call_count, diff.call_count, notif.delay.call_args[1]['status']

    def test_a_stopped_scan_stays_stopped_and_writes_nothing(self):
        self.scan(1)
        scan = self.scan(2, urls=(), process=False)
        scan.scan_status = ABORTED_TASK
        scan.save()
        self.assertEqual(self.finish(scan), (0, 0, 'ABORTED'))
        scan.refresh_from_db()
        self.assertEqual(scan.scan_status, ABORTED_TASK)
        self.assertFalse(self.row().events.filter(kind='not_seen').exists())

    def test_a_finished_scan_is_written(self):
        self.scan(1)
        scan = self.scan(2, urls=(), process=False)
        scan.scan_status = RUNNING_TASK
        scan.save()
        self.assertEqual(self.finish(scan), (1, 1, 'SUCCESS'))
        self.assertTrue(self.row().events.filter(kind='not_seen').exists())

    def test_a_stopped_subscan_stays_stopped(self):
        scan = self.scan(1)
        subscan = SubScan.objects.create(
            scan_history=scan, subdomain=Subdomain.objects.filter(scan_history=scan).first(),
            start_scan_date=scan.start_scan_date, status=ABORTED_TASK, type='vulnerability_scan', celery_ids=[])
        self.finish(scan, subscan_id=subscan.id)
        subscan.refresh_from_db()
        scan.refresh_from_db()
        self.assertEqual((subscan.status, scan.scan_status), (ABORTED_TASK, SUCCESS_TASK))


class SignedTestsOnly(RegisterCase):
    """The tests that the nuclei team did not sign stay installed but are not run."""

    def command(self, engine_name, **nuclei):
        """The nuclei command that a scan of this engine starts."""
        scan = self.scan(1, urls=(), process=False)
        engine = scan.scan_type
        engine.engine_name = engine_name
        engine.yaml_configuration = yaml.safe_dump(
            {'vulnerability_scan': {'nuclei': {'severities': ['high'], **nuclei}}})
        engine.save()
        module = 'reNgine.tasks.vulnerability.'
        with tempfile.TemporaryDirectory() as folder, mock.patch(module + 'run_command'), \
                mock.patch(module + 'group'), mock.patch(module + 'get_http_urls', return_value=[WWW]), \
                mock.patch(module + 'ensure_endpoints_crawled_and_execute', side_effect=lambda f, ctx, d: f(ctx, d)), \
                mock.patch(module + 'nuclei_individual_severity_module') as severity:
            nuclei_scan(ctx={'scan_history_id': scan.id, 'domain_id': self.domain.id, 'engine_id': engine.id,
                             'results_dir': folder, 'track': False,
                             'yaml_configuration': yaml.safe_load(engine.yaml_configuration)})
        return severity.si.call_args[0][0]

    def test_every_engine_unless_it_says_otherwise(self):
        option = '-disable-unsigned-templates'
        for engine in ('ASM - Monitoring (inventory)', 'Scan - Active (common ports)'):
            self.assertIn(option, self.command(engine))
            self.assertIn(option, self.command(engine, custom_templates=['mine']))
            self.assertNotIn(option, self.command(engine, signed_templates_only=False))

    def test_a_finding_of_an_unsigned_test_is_left_to_a_person(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch('reNgine.definitions.NUCLEI_DEFAULT_TEMPLATES_PATH', folder), \
                mock.patch.object(recheck, 'check_target') as check:
            test = Path(folder) / 'other.yaml'
            test.write_text('id: exposed-file\n')
            self.scan(1, template='other.yaml')
            self.assertIn('non officiel', recheck.why_not_recheckable(self.row()))
            self.assertEqual(recheck.recheck_after_scan(self.scan(2, urls=()).id), {'refused': 1})
            self.assertEqual((check.call_count, self.row().status), (0, 'open'))
            self.assertTrue(recheck.can_be_confirmed(self.row()))
            test.write_text('id: exposed-file\n# digest: abc:def\n')
            self.assertEqual(recheck.why_not_recheckable(self.row()), '')
            self.assertEqual(recheck.unsigned_tests(['gone.yaml', None, '']), set())


class AfterScanTests(RegisterCase):
    def run_after(self, scan, result='absent', **options):
        with mock.patch.object(recheck, 'check_target', return_value=(result, 'r', {'answered': True})) as check:
            done = recheck.recheck_after_scan(scan.id, **options)
        self.checked = check.call_count
        return done

    def test_only_what_the_scan_did_not_report(self):
        self.scan(1, urls=('https://www.alpha.example', 'https://www.alpha.example:8443'))
        scan = self.scan(2, urls=('https://www.alpha.example',))
        self.assertEqual(self.run_after(scan), {'absent': 1})
        self.assertEqual((self.row(port=443).status, self.row(port=8443).status), ('open', 'fixed'))
        self.assertEqual(self.changes(scan), {'fixed': 1})
        self.assertEqual(self.run_after(scan), {}, 'nothing left to check')

    def test_end_of_scan_rechecks_before_telling_what_changed(self):
        from reNgine.tasks.reporting import report
        self.scan(1)
        scan = self.scan(2, urls=(), process=False)
        told = {}
        with mock.patch.object(recheck, 'check_target', return_value=('absent', 'r', {'answered': True})), \
                mock.patch('reNgine.asm.enrichment.enrich_scan'), \
                mock.patch('reNgine.tasks.reporting.send_scan_notif'), \
                mock.patch('reNgine.asm.alerting.send_alert_for_diff'), \
                mock.patch('reNgine.asm.ai.digest.generate_and_store_digest',
                           side_effect=lambda _: told.update(self.changes(scan))):
            report(ctx={'scan_history_id': scan.id, 'engine_id': self.engines[0].id})
        self.assertEqual((told, self.row().status), ({'fixed': 1}, 'fixed'))

    def test_left_alone(self):
        self.scan(1)
        scan = self.scan(2, urls=())
        self.assertEqual(self.run_after(scan, skip_hosts=['WWW.alpha.example']), {})
        for disposition in ('false_positive', 'not_ours'):
            VulnerabilityLifecycle.objects.update(disposition=disposition)
            self.assertEqual(self.run_after(scan), {})

    def test_an_old_unverified_fix_is_checked(self):
        self.scan(1)
        VulnerabilityLifecycle.objects.update(status='fixed', fix_verified=False)
        self.assertEqual(self.run_after(self.scan(2, urls=()), 'present'), {'present': 1})

    def test_scope_guardrail(self):
        self.scan(1)
        scan = self.scan(2, urls=())
        ScopePolicy.objects.create(project=self.project, strict_mode=True)
        self.assertEqual((self.run_after(scan), self.checked), ({'refused': 1}, 0))
        ScopeRule.objects.create(project=self.project, pattern='alpha.example')
        VulnerabilityLifecycle.objects.update(recheck_data={
            'source': 'nuclei', 'type': 'http', 'inputs': ['https://other.example']})
        self.assertEqual((self.run_after(scan), self.checked), ({'refused': 1}, 0))
        self.assertEqual(self.row().status, 'open')

    def test_out_of_time_or_crash_changes_nothing(self):
        self.scan(1)
        self.scan(2)
        scan = self.scan(3, urls=())
        self.assertEqual(self.run_after(scan, budget=1e-9), {'postponed': 1})
        with mock.patch.object(recheck, 'check_target', side_effect=RuntimeError('boom')):
            self.assertEqual(recheck.recheck_after_scan(scan.id), {'inconclusive': 1})
        self.assertEqual(self.row().status, 'open')

    def ports(self, *tiers):
        """One finding per port, all missed by the last scan, with these priorities."""
        self.scan(1, urls=[f'https://www.alpha.example:{8000 + n}' for n in range(len(tiers))])
        for n, tier in enumerate(tiers):
            VulnerabilityLifecycle.objects.filter(port=8000 + n).update(priority_tier=tier)
        return self.scan(2, urls=())

    def test_one_failed_write_does_not_lose_the_others(self):
        scan, write = self.ports(3, 3, 3), record_check

        def fail_on_one(lc, *args, **kwargs):
            if lc.port == 8000:
                raise RuntimeError('deleted meanwhile')
            return write(lc, *args, **kwargs)
        with mock.patch('reNgine.asm.lifecycle.record_check', side_effect=fail_on_one):
            self.assertEqual(self.run_after(scan), {'failed': 1, 'absent': 2})

    def test_urgent_first_then_everyone_in_turn(self):
        scan, order = self.ports(4, 3, 1, 3), []
        VulnerabilityLifecycle.objects.exclude(port=8000).update(last_checked_at=scan.start_scan_date)
        with mock.patch.object(recheck, 'recheck', side_effect=lambda rows, **_: order.extend(r.port for r in rows)):
            recheck.recheck_after_scan(scan.id)
        self.assertEqual(order[:2], [8002, 8000], 'the low one was never checked: it goes before the others')


class SilentSitesTests(RegisterCase):
    """Nothing answers any more: is the site gone, or does a firewall ignore us?"""
    SILENT = ('unreachable', 'nothing', {'answered': False, 'silent': True})
    OK = ('present', 'still there', {'answered': True})

    def setUp(self):
        super().setUp()
        self.when = timezone.now() - timedelta(days=6)

    def seen(self, *names, ago=1):
        """One finding per site, last seen that many days before the first check."""
        seen = self.when - timedelta(days=ago)
        for name in names:
            row = VulnerabilityLifecycle.objects.create(
                domain=self.domain, vuln_key=f'exposed-file|{name}|443', template_id='exposed-file', status='open',
                subdomain_name=name, port=443, first_seen_date=seen,
                recheck_data={'source': 'nuclei', 'type': 'http', 'inputs': [f'https://{name}']})
            VulnerabilityEvent.objects.create(lifecycle=row, kind='seen', occurred_at=seen)

    def check(self, silent, days=0, only=None):
        """Check every finding (or one site), `silent` being the sites without answer."""
        rows = VulnerabilityLifecycle.objects.filter(**({'subdomain_name': only} if only else {}))
        with mock.patch.object(recheck, 'check_target', side_effect=lambda t: (
                self.SILENT if t['host'] in silent else self.OK)), \
                mock.patch.object(timezone, 'now', return_value=self.when + timedelta(days=days)):
            return recheck.recheck(rows)

    def state(self, name):
        row = self.row(subdomain_name=name)
        return row.last_check_result, row.status

    def test_one_silent_site_is_switched_off(self):
        self.seen('a.example', 'b.example')
        for n in range(3):
            self.assertEqual(self.check(['a.example'], n), {'unreachable': 1, 'present': 1})
        self.assertEqual(self.state('a.example'), ('unreachable', 'not_exposed'))

    def test_several_at_the_same_time_change_nothing(self):
        self.seen('a.example', 'b.example', 'c.example')
        for n in range(5):
            self.assertEqual(self.check(['a.example', 'b.example'], n), {'blocked': 2, 'present': 1})
        self.assertEqual(self.state('a.example'), ('blocked', 'open'))
        self.assertIn('2 sites', VulnerabilityEvent.objects.latest('id').details['reason'])

    def test_the_count_starts_again_once_the_doubt_is_gone(self):
        self.seen('a.example', 'b.example')
        self.check(['a.example', 'b.example'], 0)
        for n, status in ((1, 'open'), (2, 'open'), (3, 'not_exposed')):
            self.check(['a.example'], n)
            self.assertEqual(self.state('a.example'), ('unreachable', status))

    def test_a_check_before_the_doubt_no_longer_counts(self):
        self.seen('a.example', 'b.example')
        self.check(['a.example'], 0)
        self.check(['a.example', 'b.example'], 1)
        for n, status in ((2, 'open'), (3, 'open'), (4, 'not_exposed')):
            self.check(['a.example'], n)
            self.assertEqual(self.state('a.example')[1], status)

    def test_the_button_remembers_the_other_sites(self):
        self.seen('a.example', 'b.example')
        self.assertEqual(self.check(['a.example', 'b.example'], only='a.example'), {'unreachable': 1})
        self.assertEqual(self.check(['a.example', 'b.example'], .01, only='b.example'), {'blocked': 1})
        self.assertEqual(self.check(['a.example', 'b.example'], .02, only='a.example'), {'blocked': 1})

    def test_sites_down_for_weeks_say_nothing(self):
        self.seen('a.example', 'b.example', 'c.example', ago=30)
        self.assertEqual(self.check(['a.example', 'b.example', 'c.example']), {'unreachable': 3})

    def test_two_ports_of_one_site_are_one_site(self):
        self.seen('a.example')
        self.seen('b.example')
        VulnerabilityLifecycle.objects.filter(subdomain_name='b.example').update(subdomain_name='a.example', port=8443)
        self.assertEqual(self.check(['a.example']), {'unreachable': 2})

    def test_a_failure_of_the_comparison_changes_nothing(self):
        self.seen('a.example')
        with mock.patch.object(recheck, '_silent_together', side_effect=RuntimeError('boom')):
            self.assertEqual(self.check(['a.example']), {'inconclusive': 1})
        self.assertEqual(self.row().status, 'open')


TEMPLATE = '''id: {id}
info: {{name: Demo, author: demo, severity: medium}}
http:
  - method: GET
    path: ["{{{{BaseURL}}}}/{path}"]
    matchers-condition: and
    matchers:
      - {{type: word, words: ["DEMO_MARKER"]}}
      - {{type: status, status: [200]}}
'''
SIGNED = '# digest: made-up-so-invalid'
CALLBACK_TEMPLATE = '''id: callback
info: {name: Demo callback, author: demo, severity: high}
http:
  - raw: ["GET /?x={{interactsh-url}} HTTP/1.1\\nHost: {{Hostname}}\\n\\n"]
    matchers: [{type: word, part: interactsh_protocol, words: ["dns"]}]
'''


@skipUnless(shutil.which('nuclei'), 'nuclei is not installed here')
class RealNucleiTests(RegisterCase):
    """End to end, on 127.0.0.1 only."""

    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        (Path(folder.name) / 'exposed-file.yaml').write_text(TEMPLATE.format(id='exposed-file', path='.env') + SIGNED)
        (Path(folder.name) / 'callback.yaml').write_text(CALLBACK_TEMPLATE + SIGNED)
        (Path(folder.name) / 'two-paths.yaml').write_text(TEMPLATE.format(id='two-paths', path='first').replace(
            '/first"]', '/first", "{{BaseURL}}/second"]') + SIGNED)
        # Only the nuclei team can sign: the option is taken away, except where it is tested.
        self.signed_only = False
        run = subprocess.run
        case = self

        def run_nuclei(cmd, **options):
            return run([c for c in cmd if case.signed_only or c != '-disable-unsigned-templates'], **options)
        for patch in (mock.patch('reNgine.definitions.NUCLEI_DEFAULT_TEMPLATES_PATH', folder.name),
                      mock.patch.object(recheck, 'RETRY_DELAY', 0),
                      mock.patch.object(recheck.subprocess, 'run', side_effect=run_nuclei),
                      mock.patch.object(recheck, '_own_connection_works', return_value=True)):
            patch.start()
            self.addCleanup(patch.stop)
        self.answers = {'/': (200, 'home'), '/app/.env': (200, 'DEMO_MARKER')}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                code, body = case.answers.get(self.path, case.answers.get('*', (404, 'not found')))
                self.send_response(code)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *args):
                pass
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.stop)
        self.address = f'http://127.0.0.1:{self.port}'

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def seen(self, **fields):
        self.scan(1, urls=(f'{self.address}/app/.env',), template='exposed-file.yaml', **fields)
        VulnerabilityLifecycle.objects.update(subdomain_name='127.0.0.1')

    def result(self):
        recheck.recheck(VulnerabilityLifecycle.objects.all())
        self.last = VulnerabilityEvent.objects.latest('id')
        return self.last.result, self.row().status

    def test_life_of_a_finding(self):
        self.seen(input_url=f'{self.address}/app')
        self.assertEqual(self.result(), ('present', 'open'))
        del self.answers['/app/.env']
        self.assertEqual(self.result(), ('absent', 'fixed'))
        self.answers['/app/.env'] = (200, 'DEMO_MARKER')
        self.assertEqual(self.result(), ('present', 'reappeared'))

    def test_finding_older_than_the_recorded_address(self):
        self.seen(input_url=None)
        self.assertEqual(self.result()[0], 'present')

    def test_situations_where_nuclei_alone_would_say_not_found(self):
        self.seen(input_url=f'{self.address}/app')
        self.answers = {'*': (502, 'bad gateway')}
        self.assertEqual(self.result(), ('unreachable', 'open'))
        self.answers = {'*': (403, 'blocked')}
        self.assertEqual(self.result(), ('blocked', 'open'))
        self.answers = {'/': (200, 'home'), '*': (200, 'The requested URL was rejected. '
                                                       'Please consult with your administrator.')}
        self.assertEqual(self.result(), ('blocked', 'open'))

    def test_only_one_of_the_requests_is_refused(self):
        """Nuclei reports the last answer only: the refused one is the first here."""
        self.seen(input_url=self.address, template_id='two-paths')
        VulnerabilityLifecycle.objects.update(recheck_data={
            'source': 'nuclei', 'type': 'http', 'template': 'two-paths.yaml', 'inputs': [self.address]})
        self.answers = {'/': (200, 'home'), '/first': (403, 'no')}
        self.assertEqual(self.result(), ('blocked', 'open'))
        self.assertEqual(self.last.details['codes'], [403, 404])
        self.answers['/first'] = (302, '')
        self.assertEqual(self.result(), ('absent', 'fixed'))
        self.assertEqual(self.last.details['codes'], [302, 404])

    def test_a_test_without_a_valid_signature_is_not_run(self):
        self.seen(input_url=f'{self.address}/app')
        self.signed_only = True
        self.assertEqual(self.result(), ('inconclusive', 'open'))
        self.assertIn('signature', self.last.details['reason'])

    def test_port_closed(self):
        self.seen(input_url=f'{self.address}/app')
        self.stop()
        self.assertEqual(self.result(), ('unreachable', 'open'))

    def test_test_that_no_longer_exists(self):
        self.seen(input_url=self.address, template_id='removed')
        self.assertEqual(self.result(), ('inconclusive', 'open'))

    def test_callback_test_that_sent_nothing(self):
        """Without its callback server nuclei says "not found" and sends no request."""
        self.seen(input_url=self.address, template_id='callback')
        with mock.patch.object(recheck, '_build_target', side_effect=self.without_callback):
            self.assertEqual(self.result(), ('inconclusive', 'open'))

    def without_callback(self, lc, build=recheck._build_target):
        target = build(lc)
        target['options'] += ['-interactsh-server', '127.0.0.1:1']
        return target
