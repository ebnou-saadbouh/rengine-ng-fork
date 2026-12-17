"""Authorization tests for the ASM UI section — Lot 1 (OWASP ASVS v5 §V8).

Covers object-level authorization (a user cannot read or modify a register row
of a project they may not access, §8.2.2) and the write permission required for
a risk disposition (§8.2.1, server-side §8.3.1).

NOTE: these tests were NOT executed in the authoring (cloud) session, which has
no database. Run them on the deployment/CI environment:
    python3 manage.py test startScan.tests.test_asm_ui_authz
"""
from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from dashboard.models import Project
from targetApp.models import Domain
from startScan.models import (
    VulnerabilityLifecycle, DISPOSITION_RISK_ACCEPTED, DISPOSITION_REMEDIATE,
)

User = get_user_model()


def _lc(domain, key, name):
    return VulnerabilityLifecycle.objects.create(
        domain=domain, vuln_key=key, name=name, priority_tier=2,
        status='open', first_seen_date=timezone.now(),
    )


class AsmUiAuthzTests(TestCase):
    def setUp(self):
        from rolepermissions.roles import assign_role
        from dashboard.views import on_user_logged_in
        # reNgine's on_user_logged_in handler calls messages.add_message on login,
        # which fails under the test client (no MessageMiddleware). Neutralise it,
        # exactly as reNgine's own BaseTestCase does.
        self._orig_logged_in_code = on_user_logged_in.__code__

        def _noop_logged_in(sender, request, **kwargs):
            pass
        on_user_logged_in.__code__ = _noop_logged_in.__code__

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
        from dashboard.views import on_user_logged_in
        on_user_logged_in.__code__ = self._orig_logged_in_code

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
        self.client.post(url, {'disposition': DISPOSITION_RISK_ACCEPTED,
                               'disposition_reason': 'should be refused'})
        self.row_a.refresh_from_db()
        self.assertEqual(self.row_a.disposition, DISPOSITION_REMEDIATE)

    def test_disposition_allowed_for_decider(self):
        self.client.force_login(self.analyst)
        url = reverse('asm_set_disposition', args=['proj-a', self.row_a.id])
        self.client.post(url, {'disposition': DISPOSITION_RISK_ACCEPTED,
                               'disposition_reason': 'test subdomain'})
        self.row_a.refresh_from_db()
        self.assertEqual(self.row_a.disposition, DISPOSITION_RISK_ACCEPTED)

    def test_invalid_value_does_not_reset_decision(self):
        self.client.force_login(self.analyst)
        url = reverse('asm_set_disposition', args=['proj-a', self.row_a.id])
        self.client.post(url, {'disposition': DISPOSITION_RISK_ACCEPTED,
                               'disposition_reason': 'accepted'})
        self.client.post(url, {'disposition': 'bogus_value', 'disposition_reason': 'x'})
        self.row_a.refresh_from_db()
        self.assertEqual(self.row_a.disposition, DISPOSITION_RISK_ACCEPTED)

    def test_disposition_on_other_project_denied(self):
        self.client.force_login(self.analyst)
        url = reverse('asm_set_disposition', args=['proj-a', self.row_b.id])
        self.client.post(url, {'disposition': DISPOSITION_RISK_ACCEPTED,
                               'disposition_reason': 'x'})
        self.row_b.refresh_from_db()
        self.assertEqual(self.row_b.disposition, DISPOSITION_REMEDIATE)
