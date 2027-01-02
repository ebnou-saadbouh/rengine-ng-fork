"""Who may open what. Every address of the interface is tried."""
import re

from django.test import Client
from django.urls import reverse
from django.utils import timezone

from dashboard.models import Project
from easm import urls
from easm.models import AssetNote
from easm.tests.base import EasmCase
from reNgine import access
from startScan.models import Lead, NetworkSearch, VulnerabilityLifecycle
from startScan.tests.test_access_control import MARK

# Pages kept for some roles: (pentester, auditor)
CLOSED = {
    'easm_engine': (200, 403), 'easm_engine_new': (200, 403), 'easm_lists': (200, 403), 'easm_configs': (200, 403),
    'easm_services': (200, 403), 'easm_pull_state': (200, 403), 'easm_programs': (403, 403), 'easm_platform': (403, 403),
    'easm_users': (403, 403),
}
GO_BACK = {'easm_threats', 'easm_scan_summary', 'easm_summary_write', 'easm_finding_confirm', 'easm_finding_recheck', 'easm_finding_explain', 'easm_asset_test', 'easm_asset_advise',
           'easm_asset_forget', 'easm_scan_stop', 'easm_scan_delete', 'easm_single', 'easm_exposition_recheck', 'easm_exposition_confirm'}


class PageTests(EasmCase):
    def setUp(self):
        super().setUp()
        self.discovered()
        now = timezone.now()
        for d in (self.a, self.b):
            d['range'] = Lead.objects.create(project=d['project'], name='203.0.113.0/24', kind='range', answer='ours', first_seen=now, last_seen=now,
                                             answered_at=now, answered_by_name='a', reasons=[{'why': 'range', 'via': d['project'].slug, 'strength': 3}])
            NetworkSearch.objects.create(project=d['project'], lead=d['range'], asked_by_name='a', done_at=now, asked=254,
                                         machines=[{'ip': '203.0.113.9', 'ports': [443, 3306], 'name': f'vieux.{d["project"].slug}.example'}])

    def ids(self, d):
        return {'lc_id': d['lifecycle'].id, 'host_id': d['sub'].id, 'domain_id': d['domain'].id, 'scan_id': d['scan'].id,
                'single_id': d['subscan'].id, 'engine_id': self.engine.id, 'exposure_id': d['exposure'].id,
                'text_id': d['aitext'].id, 'lead_id': d['range'].id}

    def pages(self, d, slug=None):
        """(name, address) of every page of project `d`."""
        for pattern in urls.urlpatterns:
            wanted = pattern.pattern.converters
            if 'slug' not in wanted:
                continue
            kwargs = {k: v for k, v in self.ids(d).items() if k in wanted}
            address = reverse(pattern.name, kwargs={'slug': slug or d['project'].slug, **kwargs})
            if pattern.name == 'easm_scan_list':
                address += '?what=addresses'
            if pattern.name == 'easm_report_file':
                address += f'?scan={d["scan"].id}'
            yield pattern.name, address

    def test_every_page_opens_in_both_languages(self):
        for lang in ('fr', 'en'):
            for who, user in enumerate((self.pentester, self.auditor)):
                client = self.login(user)
                client.cookies['easm_lang'] = lang
                for name, address in self.pages(self.a):
                    if name == 'easm_report_file':
                        continue  # the PDF needs the web server
                    response = client.get(address)
                    expected = 302 if name in GO_BACK else CLOSED.get(name, (200, 200))[who]
                    self.assertEqual(response.status_code, expected, (lang, user.username, address))
                    text = response.content.decode()
                    self.assertNotIn(MARK, text.lower(), address)
                    if 'html' in response.get('Content-Type', '') and expected == 200:
                        self.assertIn(f'<html lang="{lang}"', text)
                        visible = re.sub(r'<(script|style|textarea|pre)[\s\S]*?</\1>', '', text)
                        if name != 'easm_reports':  # it explains the words {company_name}...
                            self.assertEqual(re.findall(r'\{[a-z_]+\}|\{%|\{\{', visible), [], address)

    def test_another_project_is_not_found(self):
        for name, address in self.pages(self.b):
            for method in ('get', 'post'):
                self.assertEqual(getattr(self.c, method)(address).status_code, 404, (method, address))

    def test_an_object_of_another_project_is_not_found(self):
        """Address of project A with the id of an object of project B."""
        for name, address in self.pages(self.b, slug='proj-a'):
            if not re.search(r'/\d+/|scan=\d', address) or name == 'easm_engine':
                continue
            for method in ('get', 'post'):
                response = getattr(self.c, method)(address)
                self.assertEqual(response.status_code, 405 if (name, method) == ('easm_report_file', 'post') else 404, (method, address))
        self.assertTrue(VulnerabilityLifecycle.objects.filter(pk=self.b['lifecycle'].id).exists())

    def test_not_found_page_is_ours(self):
        with self.assertTemplateUsed('easm/not_found.html'):
            self.assertContains(self.c.get('/easm/proj-b/'), 'introuvable', status_code=404)
        self.assertEqual(self.c.get('/easm/proj-a/findings/999999/').status_code, 404)
        self.assertRedirects(Client().get('/easm/proj-b/assets/'), '/login/?next=%2Feasm%2Fproj-b%2Fassets%2F', fetch_redirect_response=False)

    def test_every_id_in_an_address_is_declared(self):
        for pattern in urls.urlpatterns:
            extra = set(pattern.pattern.converters) - {'slug'}
            self.assertLessEqual(len(extra), 1, pattern.name)
            if extra:
                self.assertIn(pattern.name, access._PAGE_OBJECTS, pattern.name)

    def test_visitors_are_sent_to_the_new_login_page(self):
        response = Client().get('/easm/', follow=True)
        self.assertEqual(response.redirect_chain[-1][0], '/login/?next=/easm/')
        self.assertContains(response, 'EASM')
        self.assertNotContains(response, 'reNgine')
        response = Client().post('/login/?next=/easm/', {'username': 'pentester_a', 'password': 'x', 'next': '/easm/'})
        self.assertRedirects(response, '/easm/', fetch_redirect_response=False)
        # A link that leads to another website is not followed.
        response = Client().post('/login/?next=//evil.example', {'username': 'pentester_a', 'password': 'x', 'next': '//evil.example'})
        self.assertNotIn('evil', response['Location'])

    def test_former_login_page_is_unchanged(self):
        self.assertTemplateUsed(Client().get('/login/'), 'base/login.html')

    def test_no_project_yet(self):
        self.assertRedirects(self.login(self.norole).get('/easm/'), reverse('easm_welcome'))
        response = self.login(self.norole).post(reverse('easm_welcome'), {'name': 'Pirate'})
        self.assertEqual((response.status_code, Project.objects.count()), (200, 2))

    def test_choices_of_the_reader(self):
        self.c.cookies['easm_theme'], self.c.cookies['easm_lang'] = 'dark', 'x"><script>'
        response = self.c.get(self.url('today'))
        self.assertContains(response, 'data-theme="dark"')
        self.assertContains(response, '<html lang="fr"')

    def test_text_found_on_a_site_cannot_act_on_the_page(self):
        bad = '<script>alert(1)</script>'
        self.a['sub'].__class__.objects.filter(pk=self.a['sub'].pk).update(page_title=bad, webserver=bad, attack_surface=f'[LLM:x]\n{bad}')
        type(self.a['vuln']).objects.filter(pk=self.a['vuln'].pk).update(
            name=bad, description=bad, impact=bad, remediation=bad, request=bad, response=bad,
            references='["javascript:alert(1)", "https://ref.example/a"]')
        VulnerabilityLifecycle.objects.filter(pk=self.a['lifecycle'].pk).update(name=bad, disposition_reason=bad)
        self.a['project'].name = bad
        self.a['project'].save()
        AssetNote.objects.create(project=self.a['project'], name=self.a['sub'].name, note=bad, team=bad, updated_by_name=bad)
        for name, address in self.pages(self.a):
            if name not in GO_BACK and name != 'easm_report_file':
                response = self.c.get(address)
                if 'html' in response.get('Content-Type', ''):
                    self.assertNotIn(bad, response.content.decode(), address)
                    self.assertNotIn('href="javascript:', response.content.decode(), address)

    def test_pages_survive_missing_details(self):
        """Raw rows deleted with their scan, domain without registrant, address without answer."""
        from targetApp.models import DomainInfo
        self.a['domain'].domain_info = DomainInfo.objects.create()
        self.a['domain'].save()
        self.a['vuln'].delete()
        self.a['sub'].__class__.objects.filter(pk=self.a['sub'].pk).update(http_status=0, page_title=None, http_url=None)
        for name, address in self.pages(self.a):
            if name not in GO_BACK and name != 'easm_report_file':
                self.assertIn(self.c.get(address).status_code, (200, 403), address)

    def test_a_scan_without_any_answer_is_not_good_news(self):
        warning = 'Aucun site web n’a répondu'
        scan = self.a['scan']
        scan.tasks = ['http_crawl', 'vulnerability_scan']
        scan.save()
        self.assertNotContains(self.c.get(self.url('scan', scan.id)), warning)
        self.a['sub'].__class__.objects.filter(pk=self.a['sub'].pk).update(http_status=0)
        self.assertContains(self.c.get(self.url('scan', scan.id)), warning)
        self.assertContains(self.c.get(self.url('history')), 'Aucun site n’a répondu')
        self.assertContains(self.c.get(self.url('today')), warning)

    def test_an_incomplete_scan_is_said_and_explained(self):
        from startScan.models import ScanActivity
        scan, reason = self.a['scan'], "Nuclei s'est arrêté en erreur (code 1) : no space left"
        scan.scanactivity_set.all().delete()
        scan.scan_status, scan.error_message = 0, reason
        scan.save()
        step = {'scan_of': scan, 'title': 'x', 'time': timezone.now()}
        self.assertNotContains(self.c.get(self.url('scan', scan.id)), 'Scan incomplet')
        ScanActivity.objects.create(name='port_scan', status=2, **step)
        ScanActivity.objects.create(name='vulnerability_scan', status=2, **step)
        for n in range(3):
            ScanActivity.objects.create(name='nuclei_individual_severity_module', status=0, error_message=reason, **step)
        page = self.c.get(self.url('scan', scan.id))
        self.assertContains(page, 'Scan incomplet')
        self.assertContains(page, 'no space left', 2)  # the note, and one line for the three runs
        self.assertContains(page, '(échec)', 1)
        self.assertContains(self.c.get(self.url('history')), 'Incomplet')
        self.assertContains(self.c.get(self.url('today')), 'n’a pas tout testé')
        self.c.cookies['easm_lang'] = 'en'
        self.assertContains(self.c.get(self.url('scan', scan.id)), 'Nuclei stopped with an error (code 1): no space left')

    def test_exports_are_not_formulas(self):
        VulnerabilityLifecycle.objects.filter(pk=self.a['lifecycle'].pk).update(name='=HYPERLINK("https://x.example")')
        text = self.c.get(self.url('findings_export')).content.decode('utf-8-sig')
        self.assertIn("'=HYPERLINK", text)
        self.assertNotIn(";';", text + self.c.get(self.url('assets_export')).content.decode())  # an empty cell stays empty
        self.assertNotIn(MARK, self.c.get(self.url('assets_export')).content.decode())
