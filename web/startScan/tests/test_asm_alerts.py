"""The message to the team after a scan: when it goes, what it says, and the proof that it
arrived. Fictitious data, nothing leaves the test."""
from datetime import timedelta
from unittest import mock

import requests
from django.core import mail
from django.test import override_settings
from django.utils import timezone

from easm.tests.base import EasmCase
from reNgine.asm import alerting
from reNgine.asm.ai import client, writing
from reNgine.tasks import tell_about_scan
from scanEngine.models import Notification
from startScan.models import AIProvider, AIText, Exposure, ExposureEvent, ScanDiff, VulnerabilityLifecycle

MAIL = override_settings(EMAIL_HOST='mail.example', ASM_ALERT_EMAIL_RECIPIENTS=['soc@societe.example'],
                         EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend', DOMAIN_NAME='easm.example')


def answer(code=200, body=None):
    return mock.Mock(status_code=code, json=lambda: body or {})


class AlertTests(EasmCase):
    def setUp(self):
        super().setUp()
        self.scan = self.a['scan']
        self.diff = ScanDiff.objects.create(domain=self.a['domain'], current_scan=self.scan, previous_scan=self.a.get('scan2'))
        Notification.objects.all().delete()
        self.row = Notification.objects.create(send_to_slack=True, slack_hook_url='https://hooks.example/secret', send_to_telegram=True,
                                               telegram_bot_token='secret-token', telegram_bot_chat_id='42')
        self.changes = {'new': [], 'reappeared': [], 'fixed': [], 'not_exposed': []}
        patcher = mock.patch('reNgine.asm.lifecycle.changes_for_scan', side_effect=lambda _id: self.changes)
        patcher.start()
        self.addCleanup(patcher.stop)

    def finding(self, tier):
        VulnerabilityLifecycle.objects.filter(pk=self.a['lifecycle'].pk).update(priority_tier=tier)
        return VulnerabilityLifecycle.objects.get(pk=self.a['lifecycle'].pk)

    def send(self, *answers):
        with mock.patch.object(alerting.requests, 'post', side_effect=answers) as post:
            done = alerting.send_alert_for_diff(self.diff.id)
        self.diff.refresh_from_db()
        return done, post

    def test_the_first_scan_warns_only_for_what_is_urgent(self):
        ScanDiff.objects.update(previous_scan=None, ports_opened=12, subdomains_added=30)
        self.diff.refresh_from_db()
        self.assertFalse(alerting.is_notable(self.diff))
        self.changes['new'] = [self.finding(3)]
        self.assertFalse(alerting.is_notable(self.diff))
        self.changes['new'] = [self.finding(2)]
        self.assertTrue(alerting.is_notable(self.diff))
        text = alerting.build_alert_message(self.diff)
        self.assertIn('premier scan', text)
        self.assertNotIn('Nouveaux ports', text)  # everything is new the first time

    def test_a_new_exposure_is_told(self):
        self.assertFalse(alerting.is_notable(self.diff))
        now = timezone.now()
        row = Exposure.objects.create(domain=self.a['domain'], kind='service', key='k', host='db.societe.example', port=5432, problem='5432',
                                      first_seen=now, last_seen=now)
        event = ExposureEvent.objects.create(exposure=row, kind='seen', at=now)
        self.assertTrue(alerting.is_notable(self.diff))
        self.assertIn('PostgreSQL ouvert à Internet, db.societe.example', alerting.build_alert_message(self.diff))
        ExposureEvent.objects.filter(pk=event.pk).update(at=self.scan.start_scan_date - timedelta(days=2))
        self.assertFalse(alerting.is_notable(self.diff))  # known before this scan

    @MAIL
    def test_sent_once(self):
        self.changes['new'] = [self.finding(1)]
        done, post = self.send(answer(), answer())
        self.assertEqual((done['sent'], done['failed'], self.diff.notified), (['slack', 'telegram', 'email'], {}, True))
        text = post.call_args_list[0].kwargs['json']['text']
        self.assertIn('P1 ', text)
        self.assertIn(f'https://easm.example/easm/proj-a/scans/{self.scan.id}/', text)
        self.assertEqual(mail.outbox[0].to, ['soc@societe.example'])
        self.assertEqual(self.send()[0], {'reason': 'already sent'})

    def test_a_channel_that_fails_is_not_written_sent(self):
        self.changes['new'] = [self.finding(1)]
        done, _post = self.send(answer(404), requests.ConnectionError('https://api.telegram.org/botsecret-token/ unreachable'))
        self.assertEqual((done['sent'], done['failed']), ([], {'slack': 'HTTP 404', 'telegram': 'ConnectionError'}))
        self.assertFalse(self.diff.notified)
        self.assertNotIn('secret', str(self.diff.alert))
        done, post = self.send(answer(), answer(500))
        self.assertEqual((done['sent'], done['failed']), (['slack'], {'telegram': 'HTTP 500'}))
        done, post = self.send(answer())  # only the one that is missing
        self.assertEqual((post.call_count, done['sent'], self.diff.notified), (1, ['slack', 'telegram'], True))

    def test_lark_says_no_with_a_200(self):
        Notification.objects.update(send_to_slack=False, send_to_telegram=False, send_to_lark=True, lark_hook_url='https://lark.example/x')
        with mock.patch.object(alerting.requests, 'post', return_value=answer(200, {'code': 19001, 'msg': 'param invalid'})):
            self.assertEqual(alerting.deliver('t', 'x'), ([], {'lark': 'code 19001'}))
        with mock.patch.object(alerting.requests, 'post', return_value=answer(200, {'code': 0})):
            self.assertEqual(alerting.deliver('t', 'x'), (['lark'], {}))

    def test_nothing_to_send_to(self):
        Notification.objects.all().delete()
        self.changes['new'] = [self.finding(1)]
        self.assertEqual(self.send()[0], {'reason': 'no channel'})
        self.assertFalse(self.diff.notified)

    def test_new_attempts(self):
        with mock.patch.object(writing, 'summarise_scan') as summary, mock.patch.object(tell_about_scan, 'apply_async') as later, \
                mock.patch.object(alerting, 'send_alert_for_diff', return_value={'failed': {'slack': 'HTTP 500'}}):
            tell_about_scan(self.diff.id)
            tell_about_scan(self.diff.id, 2)
            tell_about_scan(self.diff.id, 3)
        self.assertEqual(summary.call_count, 1)
        self.assertEqual([(c.kwargs['args'][1], c.kwargs['countdown']) for c in later.call_args_list], [(2, 300), (3, 600)])

    def test_the_scan_page_says_what_arrived(self):
        ScanDiff.objects.update(alert={'sent': ['slack'], 'failed': {'telegram': 'HTTP 500'}})
        page = self.login(self.admin).get(self.url('scan', self.scan.id))
        self.assertContains(page, 'Envoyé : Slack')
        self.assertContains(page, 'Pas arrivé : Telegram (HTTP 500)')

    def test_the_summary_of_a_scan(self):
        AIProvider.objects.all().delete()
        AIProvider.objects.create(name='x', base_url='http://ollama:11434/v1', model='essai:1b', is_default=True)
        self.changes['new'] = [self.finding(1)]
        good = {'status': True, 'error': None, 'model': 'essai:1b', 'local': True, 'speed': 3.0,
                'text': '{"changed": "Une faille nouvelle, 77 ports.", "first": ["La corriger"], "limits": ""}'}
        with mock.patch.object(client, 'chat', return_value=good) as chat:
            self.assertEqual(writing.summarise_scan(self.diff.id), 'done')
        self.assertIn('New findings: 1', chat.call_args.args[0])
        row = AIText.objects.get(kind='scan')
        self.assertEqual((row.scan, row.doubts), (self.scan, ['77']))  # a figure that we never gave
        self.diff.refresh_from_db()
        self.assertEqual(self.diff.ai_digest, 'Une faille nouvelle, 77 ports.\n1. La corriger')
        page = self.login(self.admin).get(self.url('scan', self.scan.id))
        for text in ('Ce qui a changé', 'La corriger', 'l’IA cite 77'):
            self.assertContains(page, text)
        self.scan.delete()
        self.assertFalse(AIText.objects.filter(kind='scan').exists())

    def test_no_summary_when_nothing_is_new_or_without_a_model(self):
        with mock.patch.object(client, 'chat') as chat, mock.patch.object(client, 'get_provider', return_value=mock.Mock()) as chosen:
            self.assertIsNone(writing.summarise_scan(self.diff.id))
            self.changes['new'] = [self.finding(1)]
            chosen.return_value = None
            self.assertIsNone(writing.summarise_scan(self.diff.id))
            chat.assert_not_called()

    def test_the_report_in_words(self):
        facts = writing._as_lines(writing.report_facts(self.a['project']))
        self.assertIn('Findings to handle: ', facts)
        self.assertNotIn(self.b['sub'].name, facts)
        c = self.login(self.admin)
        with mock.patch('reNgine.tasks.write_ai_text.delay') as later:
            c.post(self.url('summary_write'))
            self.assertEqual(later.call_count, 1)
        page = c.get(self.url('summary'))
        self.assertContains(page, 'L’IA écrit depuis')

    def test_figures(self):
        facts = 'Today: 2027-01-02\nEPSS: 94.0%\nFindings: 12'
        content = {'state': '12 failles au 2 janvier 2027, EPSS de 94 %.', 'first': ['Traiter les 13 failles', 'CVE-2021-41773']}
        self.assertEqual(writing.doubts(content, facts), ['CVE-2021-41773'])
        self.assertEqual(writing.doubts(content, facts, figures=True), ['CVE-2021-41773', '13'])
