"""Authorization tests for the ASM UI section — Lot 1 (OWASP ASVS v5 §V8).

Covers object-level authorization (a user cannot read or modify a register row
of a project they may not access, §8.2.2) and the write permission required for
a risk disposition (§8.2.1, server-side §8.3.1).

Run with:
    python3 manage.py test startScan.tests.test_asm_ui_authz
"""
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from dashboard.models import Project
from reNgine.asm.lifecycle import record_check
from targetApp.models import Domain
from startScan.models import (
    ScopePolicy, VulnerabilityEvent, VulnerabilityLifecycle, DISPOSITION_RISK_ACCEPTED, DISPOSITION_REMEDIATE,
)

User = get_user_model()
END_DATE = (timezone.localdate() + timedelta(days=30)).isoformat()


def _lc(domain, key, name):
    return VulnerabilityLifecycle.objects.create(
        domain=domain, vuln_key=key, name=name, priority_tier=2,
        status='open', first_seen_date=timezone.now(),
    )


class AsmUiAuthzTests(TestCase):
    def setUp(self):
        from rolepermissions.roles import assign_role
        from django.contrib.auth.signals import user_logged_in
        from dashboard.views import on_user_logged_in
        # reNgine's on_user_logged_in receiver calls messages.add_message on login,
        # which fails under the test client (no MessageMiddleware). Disconnect the
        # receiver for the duration of the test; reconnect it in tearDown.
        user_logged_in.disconnect(on_user_logged_in)

        self.client = Client()

        self.proj_a = Project.objects.create(name='A', slug='proj-a', insert_date=timezone.now())
        self.proj_b = Project.objects.create(name='B', slug='proj-b', insert_date=timezone.now())
        self.dom_a = Domain.objects.create(name='a.example', project=self.proj_a, insert_date=timezone.now())
        self.dom_b = Domain.objects.create(name='b.example', project=self.proj_b, insert_date=timezone.now())
        self.row_a = _lc(self.dom_a, 'ta|a.example', 'VULN_A_ONLY')
        self.row_b = _lc(self.dom_b, 'tb|b.example', 'VULN_B_ONLY')

        # Analyst: member of A, may decide (penetration_tester has modify_scan_configurations).
        self.analyst = User.objects.create_user('analyst', password='x')
        self.proj_a.users.add(self.analyst)
        assign_role(self.analyst, 'penetration_tester')

        # Reader: member of A, may NOT decide (auditor lacks modify_scan_configurations).
        self.reader = User.objects.create_user('reader', password='x')
        self.proj_a.users.add(self.reader)
        assign_role(self.reader, 'auditor')

    def tearDown(self):
        from django.contrib.auth.signals import user_logged_in
        from dashboard.views import on_user_logged_in
        user_logged_in.connect(on_user_logged_in)

    def test_register_scoped_to_project(self):
        self.client.force_login(self.analyst)
        resp = self.client.get(reverse('asm_register', args=['proj-a']))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'VULN_A_ONLY')
        self.assertNotContains(resp, 'VULN_B_ONLY')

    def test_detail_of_other_project_denied(self):
        self.client.force_login(self.analyst)
        resp = self.client.get(reverse('asm_vuln_detail', args=['proj-a', self.row_b.id]))
        self.assertEqual(resp.status_code, 404)

    def test_register_of_unauthorized_project_denied(self):
        self.client.force_login(self.analyst)
        resp = self.client.get(reverse('asm_register', args=['proj-b']))
        # Either the ProjectAccessMiddleware redirects, or the view returns 404.
        self.assertIn(resp.status_code, (302, 403, 404))

    def test_disposition_requires_permission(self):
        self.client.force_login(self.reader)
        url = reverse('asm_set_disposition', args=['proj-a', self.row_a.id])
        self.client.post(url, {'disposition': DISPOSITION_RISK_ACCEPTED, 'review_date': END_DATE,
                               'disposition_reason': 'should be refused'})
        self.row_a.refresh_from_db()
        self.assertEqual(self.row_a.disposition, DISPOSITION_REMEDIATE)

    def test_disposition_allowed_for_decider(self):
        self.client.force_login(self.analyst)
        url = reverse('asm_set_disposition', args=['proj-a', self.row_a.id])
        self.client.post(url, {'disposition': DISPOSITION_RISK_ACCEPTED, 'review_date': END_DATE,
                               'disposition_reason': 'test subdomain'})
        self.row_a.refresh_from_db()
        self.assertEqual(self.row_a.disposition, DISPOSITION_RISK_ACCEPTED)

    def test_invalid_value_does_not_reset_decision(self):
        self.client.force_login(self.analyst)
        url = reverse('asm_set_disposition', args=['proj-a', self.row_a.id])
        self.client.post(url, {'disposition': DISPOSITION_RISK_ACCEPTED, 'review_date': END_DATE,
                               'disposition_reason': 'accepted'})
        self.client.post(url, {'disposition': 'bogus_value', 'disposition_reason': 'x'})
        self.row_a.refresh_from_db()
        self.assertEqual(self.row_a.disposition, DISPOSITION_RISK_ACCEPTED)

    def test_disposition_on_other_project_denied(self):
        self.client.force_login(self.analyst)
        url = reverse('asm_set_disposition', args=['proj-a', self.row_b.id])
        self.client.post(url, {'disposition': DISPOSITION_RISK_ACCEPTED, 'review_date': END_DATE,
                               'disposition_reason': 'x'})
        self.row_b.refresh_from_db()
        self.assertEqual(self.row_b.disposition, DISPOSITION_REMEDIATE)

    def decide(self, **data):
        self.client.force_login(self.analyst)
        self.client.post(reverse('asm_set_disposition', args=['proj-a', self.row_a.id]), data)
        self.row_a.refresh_from_db()
        return self.row_a.disposition

    def test_an_accepted_risk_needs_a_reason_and_a_future_end_date(self):
        yesterday = (timezone.localdate() - timedelta(days=1)).isoformat()
        for data in ({'disposition_reason': 'x'}, {'review_date': END_DATE},
                     {'disposition_reason': 'x', 'review_date': yesterday},
                     {'disposition_reason': 'x', 'review_date': '2026-02-31'}):
            self.assertEqual(self.decide(disposition='risk_accepted', **data), 'remediate', data)
        self.assertEqual(self.decide(disposition='wont_fix', disposition_reason='x'), 'remediate')
        self.assertEqual(self.decide(disposition='not_ours', disposition_reason='sold'), 'not_ours')

    def recheck(self, user, row=None, method='post', **fields):
        """Click on the button; returns the number of checks really queued."""
        row = row or self.row_a
        VulnerabilityLifecycle.objects.filter(pk=row.pk).update(**{
            'template_id': 'exposed-file', 'subdomain_name': 'www.a.example', 'port': 443,
            'recheck_data': {'source': 'nuclei', 'type': 'http', 'inputs': ['https://www.a.example']}, **fields})
        self.client.force_login(user)
        with mock.patch('reNgine.tasks.recheck_finding.delay') as delay:
            getattr(self.client, method)(reverse('asm_recheck', args=['proj-a', row.id]))
        return delay.call_count

    def test_recheck_button(self):
        self.assertEqual(self.recheck(self.analyst), 1)
        self.assertEqual(self.recheck(self.analyst), 0, 'already in progress')
        old = timezone.now() - timedelta(hours=1)
        self.assertEqual(self.recheck(self.analyst, check_requested_at=old), 1, 'a lost check does not block')

    def test_recheck_refused(self):
        self.assertEqual(self.recheck(self.reader), 0, 'an auditor cannot send traffic')
        self.assertEqual(self.recheck(self.analyst, method='get'), 0, 'a link must not start it')
        self.assertEqual(self.recheck(self.analyst, row=self.row_b), 0, 'another project')
        self.assertEqual(self.recheck(self.analyst, disposition='not_ours'), 0)
        self.assertEqual(self.recheck(self.analyst, disposition='remediate', recheck_data={}), 0)
        ScopePolicy.objects.create(project=self.proj_a, strict_mode=True)
        self.assertEqual(self.recheck(self.analyst), 0, 'out of the authorized scope')

    def confirm(self, user, row=None, method='post'):
        row = row or self.row_a
        if not row.events.exists():
            VulnerabilityEvent.objects.create(lifecycle=row, kind='seen', occurred_at=timezone.now() - timedelta(days=1))
            record_check(row, 'blocked', timezone.now(), {'answered': True, 'reason': 'R', 'codes': [403]})
        self.client.force_login(user)
        getattr(self.client, method)(reverse('asm_confirm_fix', args=['proj-a', row.id]), {'note': 'seen on it'})
        row.refresh_from_db()
        return row.status

    def test_confirm_button(self):
        self.assertEqual(self.confirm(self.reader), 'open', 'an auditor cannot confirm')
        self.assertEqual(self.confirm(self.analyst, method='get'), 'open', 'a link must not do it')
        self.assertEqual(self.confirm(self.analyst, row=self.row_b), 'open', 'another project')
        pages = [reverse('asm_vuln_detail', args=['proj-a', self.row_a.id]), reverse('asm_register', args=['proj-a'])]
        self.assertContains(self.client.get(pages[0]), 'Confirmer la correction')
        self.assertContains(self.client.get(pages[1], {'status': 'to_confirm'}), 'VULN_A_ONLY')
        self.assertEqual(self.confirm(self.analyst), 'fixed')
        page = self.client.get(pages[0])
        self.assertContains(page, 'Correction confirmée par')
        self.assertContains(page, 'seen on it')
        self.assertContains(page, 'Réponse au test : 403.')
        self.assertNotContains(page, 'Confirmer la correction')

    def test_warning_when_several_sites_ignore_us(self):
        page = reverse('asm_register', args=['proj-a'])
        self.client.force_login(self.analyst)
        self.assertNotContains(self.client.get(page), 'peut-être bloqués')
        record_check(self.row_a, 'blocked', timezone.now(), {'answered': False, 'silent': True, 'reason': 'R'})
        VulnerabilityLifecycle.objects.filter(pk=self.row_a.pk).update(last_seen_date=None)
        self.assertContains(self.client.get(page), 'peut-être bloqués')

    def test_findings_of_unsigned_tests_are_flagged(self):
        VulnerabilityLifecycle.objects.filter(pk=self.row_a.pk).update(
            template_id='x', recheck_data={'source': 'nuclei', 'template': 'x.yaml', 'inputs': ['https://a.example']})
        self.client.force_login(self.analyst)
        for text, flagged in (('id: x', True), ('id: x\n# digest: a:b', False)):
            with tempfile.TemporaryDirectory() as folder, \
                    mock.patch('reNgine.definitions.NUCLEI_DEFAULT_TEMPLATES_PATH', folder):
                (Path(folder) / 'x.yaml').write_text(text)
                rows = self.client.get(reverse('asm_register', args=['proj-a']), {'status': 'unofficial'})
                page = self.client.get(reverse('asm_vuln_detail', args=['proj-a', self.row_a.id]))
            self.assertEqual('VULN_A_ONLY' in rows.content.decode(), flagged)
            self.assertEqual('test non officiel' in page.content.decode(), flagged)
            self.assertEqual('Confirmer la correction</button>' in page.content.decode(), flagged)

    def test_pages_show_the_history_and_every_filter(self):
        self.decide(disposition='not_ours', disposition_reason='sold in 2024')
        page = self.client.get(reverse('asm_vuln_detail', args=['proj-a', self.row_a.id]))
        self.assertContains(page, 'Décision : Pas à nous')
        self.assertContains(page, 'sold in 2024')
        VulnerabilityLifecycle.objects.filter(pk=self.row_a.id).update(
            last_check_result='absent', last_checked_at=timezone.now())
        for page in (self.client.get(reverse('asm_vuln_detail', args=['proj-a', self.row_a.id])),
                     self.client.get(reverse('asm_register', args=['proj-a']), {'status': 'all'})):
            self.assertContains(page, 'Plus présente')
        for status, shown in (('todo', False), ('treated', True), ('open', True), ('fixed', False),
                              ('not_exposed', False), ('review', False), ('all', True), ('bogus', True)):
            page = self.client.get(reverse('asm_register', args=['proj-a']), {'status': status})
            self.assertEqual('VULN_A_ONLY' in page.content.decode(), shown, status)
