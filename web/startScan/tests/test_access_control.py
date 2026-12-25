"""Access control and scope guardrail tests (Lot 1 bis). Fictitious data only.

Two projects, A and B. Everything belonging to B carries the marker SECRETB. A user
of project A must never read, change or launch anything on B, whatever the API
route, page or form used (OWASP ASVS v5, V8).

    python3 manage.py test startScan.tests.test_access_control
"""
import json
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in
from django.test import Client, TestCase
from django.urls import get_resolver, reverse
from django.utils import timezone
from django_celery_beat.models import IntervalSchedule, PeriodicTask
from rolepermissions.roles import assign_role

import api.urls
from dashboard.models import Project, SearchHistory
from dashboard.views import on_user_logged_in
from recon_note.models import TodoNote
from reNgine import access
from reNgine.asm import scope
from reNgine.definitions import FAILED_TASK, RUNNING_TASK, SUCCESS_TASK
from scanEngine.models import EngineType, InterestingLookupModel
from startScan.models import (
    Command, DirectoryFile, DirectoryScan, Dork, Email, Employee, EndPoint, IpAddress,
    MetaFinderDocument, Port, ScanActivity, ScanHistory, ScopePolicy, ScopeRule, Subdomain,
    SubScan, Technology, Vulnerability, VulnerabilityLifecycle,
)
from targetApp.models import Domain, Organization

User = get_user_model()
MARK = 'secretb'
YAML = 'subdomain_discovery: {}\nport_scan: {}\nvulnerability_scan: {}\n'


class TwoProjects(TestCase):
    def setUp(self):
        user_logged_in.disconnect(on_user_logged_in)
        self.addCleanup(user_logged_in.connect, on_user_logged_in)
        # Context processor that calls an external service
        patcher = mock.patch('reNgine.context_processors.requests.get')
        patcher.start().return_value.text = '192.0.2.1'
        self.addCleanup(patcher.stop)

        self.engine = EngineType.objects.create(engine_name='Test', yaml_configuration=YAML)
        InterestingLookupModel.objects.create(
            keywords='www', custom_type=True, url_lookup=True, title_lookup=False,
            condition_200_http_lookup=False)
        self.shared_ip = IpAddress.objects.create(address='192.0.2.10')
        self.a = self.make_project('proj-a', 'alpha')
        self.b = self.make_project('proj-b', MARK)

        self.pentester = self.make_user('pentester_a', 'penetration_tester', self.a)
        self.auditor = self.make_user('auditor_a', 'auditor', self.a)
        self.norole = self.make_user('norole')
        self.member_b = self.make_user('member_b', 'penetration_tester', self.b)
        self.admin = self.make_user('sysadmin', 'sys_admin')

    def make_user(self, name, role=None, data=None):
        user = User.objects.create_user(name, email=f'{name}@mail.example', password='x')
        if role:
            assign_role(user, role)
        if data:
            data['project'].users.add(user)
        return user

    def make_project(self, slug, mark):
        now = timezone.now()
        d = {'project': Project.objects.create(name=slug, slug=slug, insert_date=now)}
        d['domain'] = Domain.objects.create(name=f'{mark}.example', project=d['project'], insert_date=now)
        d['org'] = Organization.objects.create(name=f'{mark}-org', project=d['project'], insert_date=now)
        d['org'].domains.add(d['domain'])
        d['scan'] = scan = ScanHistory.objects.create(
            domain=d['domain'], scan_type=self.engine, start_scan_date=now, scan_status=SUCCESS_TASK,
            tasks=['subdomain_discovery'], results_dir=f'/nonexistent/{mark}')
        d['scan2'] = ScanHistory.objects.create(
            domain=d['domain'], scan_type=self.engine, start_scan_date=now, scan_status=RUNNING_TASK,
            tasks=['subdomain_discovery'], results_dir=f'/nonexistent/{mark}2')
        d['sub'] = sub = Subdomain.objects.create(
            name=f'www.{mark}.example', scan_history=scan, target_domain=d['domain'], http_status=200,
            http_url=f'https://www.{mark}.example', page_title=mark, attack_surface=f'{mark} surface')
        ip = IpAddress.objects.create(address=f'198.51.100.{d["project"].id % 250}', reverse_pointer=f'{mark}.ptr.example')
        Port.objects.create(ip_address=ip, number=8443, service_name=f'{mark}-svc')
        sub.ip_addresses.add(ip, self.shared_ip)
        d['ip'] = ip
        sub.technologies.add(Technology.objects.create(name=f'{mark}-tech'))
        files = DirectoryScan.objects.create(scanned_date=now, command_line=mark)
        files.directory_files.add(DirectoryFile.objects.create(name=f'{mark}-file', url=f'https://{mark}.example/x'))
        sub.directories.add(files)
        d['endpoint'] = EndPoint.objects.create(
            http_url=f'https://www.{mark}.example/', scan_history=scan, target_domain=d['domain'], subdomain=sub,
            screenshot_path=f'{mark}/shot.png', http_status=200, discovered_date=now)
        d['vuln'] = Vulnerability.objects.create(
            name=f'{mark}-vuln', scan_history=scan, target_domain=d['domain'], subdomain=sub, severity=4,
            http_url=f'https://www.{mark}.example/', template_id='t', discovered_date=now, type='http',
            priority_tier=1, is_kev=True, open_status=True)
        d['lifecycle'] = VulnerabilityLifecycle.objects.create(
            domain=d['domain'], vuln_key=f't|www.{mark}.example', name=mark, priority_tier=1, status='open',
            first_seen_date=now)
        d['activity'] = ScanActivity.objects.create(
            name='port_scan', title=mark, time=now, status=SUCCESS_TASK, scan_of=scan, celery_id='x')
        Command.objects.create(scan_history=scan, activity=d['activity'], command=f'naabu {mark}', time=now)
        d['subscan'] = SubScan.objects.create(
            type='vulnerability_scan', start_scan_date=now, status=SUCCESS_TASK, scan_history=scan,
            subdomain=sub, engine=self.engine)
        d['vuln'].vuln_subscan_ids.add(d['subscan'])
        d['note'] = TodoNote.objects.create(
            title=mark, description=mark, project=d['project'], scan_history=scan, subdomain=sub)
        scan.emails.add(Email.objects.create(address=f'{mark}@mail.example', password=mark))
        scan.employees.add(Employee.objects.create(name=mark, designation=mark))
        scan.dorks.add(Dork.objects.create(type=mark, url=f'https://{mark}.example/dork'))
        MetaFinderDocument.objects.create(
            scan_history=scan, target_domain=d['domain'], subdomain=sub, doc_name=mark, url=mark, author=mark)
        SearchHistory.objects.create(query=mark)
        interval, _ = IntervalSchedule.objects.get_or_create(every=1, period=IntervalSchedule.DAYS)
        d['task'] = PeriodicTask.objects.create(
            name=f'Test for {mark}.example', task='initiate_scan', interval=interval,
            kwargs=json.dumps({'domain_id': d['domain'].id}))
        return d

    def login(self, user):
        client = Client(raise_request_exception=False)
        client.force_login(user)
        return client

    def post_json(self, client, name, data, method='post', **kwargs):
        return getattr(client, method)(reverse(f'api:{name}', **kwargs), json.dumps(data), content_type='application/json')


# Routes that only talk to external services or tools: they hold no project data.
EXTERNAL = {
    'check_rengine_update', 'cve_details', 'whois', 'reverse_whois', 'domain_ip_history', 'gf_list',
    'llm_models_manager', 'available_ollama_models',
}


class ApiReadTests(TwoProjects):
    def routes(self):
        """URL name -> view class. The router publishes each of its routes several
        times (with and without a format suffix): one of them is enough."""
        return {
            pattern.name: getattr(pattern.callback, 'cls', getattr(pattern.callback, 'view_class', None))
            for pattern in api.urls.urlpatterns
            if getattr(pattern, 'name', None) and pattern.name not in EXTERNAL
        }

    def queries(self, d):
        """Every way the interface has of naming an object of project `d`."""
        slug, scan, sub = d['project'].slug, d['scan'].id, d['sub']
        base = {'format': 'json', 'project': slug, 'slug': slug}
        yield {'format': 'json'}
        yield base
        yield {**base, 'scan_id': scan, 'scan_history': scan, 'scan_history_id': scan, 'activity_id': d['activity'].id}
        yield {'format': 'json', 'scan_id': scan, 'scan_history': scan, 'activity_id': d['activity'].id, 'no_page': 1}
        yield {'format': 'json', 'target_id': d['domain'].id, 'domain_id': d['domain'].id}
        yield {'format': 'json', 'subdomain_id': sub.id, 'scan_history': '', 'check_only': 'true'}
        yield {'format': 'json', 'subscan_id': d['subscan'].id, 'organization_id': d['org'].id, 'todo_id': d['note'].id}
        yield {'format': 'json', 'ip_address': d['ip'].address}
        yield {'format': 'json', 'ip_address': self.shared_ip.address}
        yield {'format': 'json', 'query': 'www', 'subdomain': sub.name}

    def crawl(self, user, d):
        """Call every readable route as `user`, naming the objects of project `d` in
        every known way. Return {route name: everything it answered}."""
        client, seen = self.login(user), {}
        skipped = ('create_project', 'update_tool', 'uninstall_tool', 'ollama_manager', 'ollama_detail_manager')
        with mock.patch('api.views.requests.get', side_effect=OSError), \
                mock.patch('api.views.send_hackerone_report', return_value=MARK), \
                mock.patch('api.views.llm_vulnerability_report') as llm:
            llm.apply_async.return_value.wait.return_value = {'description': MARK}
            for name, view in self.routes().items():
                if view is None or name in skipped:
                    continue
                url = reverse(f'api:{name}', kwargs={'pk': d['vuln'].id} if name.endswith('-detail') else {})
                answers = []
                for query in self.queries(d):
                    if hasattr(view, 'get') or hasattr(view, 'list') or hasattr(view, 'retrieve'):
                        answers.append(client.get(url, query))
                    if getattr(view, 'required_permissions', {}).get('POST', 0) is None:
                        body = {**query, 'subdomain_ids': [d['sub'].id]}
                        answers.append(client.post(url, json.dumps(body), content_type='application/json'))
                seen[name] = '\n'.join(a.content.decode(errors='ignore').lower() for a in answers)
        return seen

    def assert_sees_nothing(self, user):
        seen = self.crawl(user, self.b)
        self.assertEqual({name for name, text in seen.items() if MARK in text}, set())

    def test_pentester_sees_nothing_of_another_project(self):
        self.assert_sees_nothing(self.pentester)

    def test_auditor_sees_nothing_of_another_project(self):
        self.assert_sees_nothing(self.auditor)

    def test_user_without_role_or_project_sees_nothing(self):
        self.assert_sees_nothing(self.norole)

    def check_reader(self, user):
        """Proves that the tests above can detect data and that nothing broke for
        legitimate users; no account data must come along with the project."""
        seen = self.crawl(user, self.b)
        visible = {name for name, text in seen.items() if MARK in text}
        self.assertGreaterEqual(len(visible), 30, sorted(visible))
        for secret in ('pbkdf2', 'member_b@mail.example', 'pentester_a@mail.example'):
            self.assertEqual({name for name, text in seen.items() if secret in text}, set(), secret)

    def test_member_reads_the_project(self):
        self.check_reader(self.member_b)

    def test_admin_reads_the_project(self):
        self.check_reader(self.admin)

    def test_detail_of_another_project(self):
        url = reverse('api:vulnerabilities-detail', args=[self.b['vuln'].id])
        self.assertEqual(self.login(self.pentester).get(url).status_code, 404)
        self.assertEqual(self.login(self.member_b).get(url).status_code, 200)


class ApiWriteTests(TwoProjects):
    def test_every_write_method_declares_a_role(self):
        for pattern in api.urls.urlpatterns:
            view = getattr(pattern.callback, 'cls', getattr(pattern.callback, 'view_class', None))
            if view is None:
                continue
            for method in ('post', 'put', 'patch', 'delete'):
                if hasattr(view, method):
                    self.assertIn(method.upper(), getattr(view, 'required_permissions', {}), view.__name__)
            for action in ('create', 'update', 'partial_update', 'destroy'):
                self.assertFalse(hasattr(view, action), f'{view.__name__} is writable')

    def test_vulnerability_cannot_be_changed_through_the_list(self):
        for user in (self.norole, self.pentester, self.member_b):
            client = self.login(user)
            url = reverse('api:vulnerabilities-detail', args=[self.b['vuln'].id])
            self.assertIn(client.patch(url, '{"priority_tier": 4}', content_type='application/json').status_code, (403, 405))
            self.assertIn(client.delete(url).status_code, (403, 405))
        self.b['vuln'].refresh_from_db()
        self.assertEqual(self.b['vuln'].priority_tier, 1)

    def test_writes_on_another_project_have_no_effect(self):
        client, b = self.login(self.pentester), self.b
        with mock.patch('api.views.app.control.revoke') as revoke, \
                mock.patch('api.views.initiate_subscan.apply_async') as subscan:
            self.post_json(client, 'delete_vulnerability', {'vulnerability_ids': [b['vuln'].id]})
            self.post_json(client, 'delete_subdomain', {'subdomain_ids': [b['sub'].id]})
            self.post_json(client, 'delete_rows', {'type': 'subscan', 'rows': [b['subscan'].id]})
            self.post_json(client, 'toggle_subdomain', {'subdomain_id': b['sub'].id})
            self.assertEqual(self.post_json(client, 'stop_scan', {'scan_id': b['scan2'].id}).status_code, 404)
            self.assertEqual(self.post_json(client, 'stop_scan', {'subscan_id': b['subscan'].id}).status_code, 404)
            # One id of each project: the whole request is refused
            answer = self.post_json(client, 'initiate_subscan', {
                'tasks': ['port_scan'], 'subdomain_ids': [self.a['sub'].id, b['sub'].id], 'engine_id': self.engine.id})
            self.assertEqual(answer.status_code, 404)
            revoke.assert_not_called()
            subscan.assert_not_called()
        note = {'title': 'x', 'project': 'proj-b', 'subdomain_id': b['sub'].id}
        self.assertEqual(self.post_json(client, 'addReconNote', note).status_code, 400)
        for key in ('vuln', 'sub', 'subscan', 'scan2'):
            b[key].refresh_from_db()   # raises if it was deleted
        self.assertFalse(b['sub'].is_important)
        self.assertEqual(b['scan2'].scan_status, RUNNING_TASK)

    def test_own_project_is_still_writable(self):
        client, a = self.login(self.pentester), self.a
        with mock.patch('api.views.initiate_subscan.apply_async') as subscan, \
                mock.patch('api.views.app.control.revoke'):
            answer = self.post_json(client, 'initiate_subscan', {
                'tasks': ['port_scan'], 'subdomain_ids': [a['sub'].id], 'engine_id': self.engine.id})
            self.assertTrue(answer.json()['status'])
            subscan.assert_called_once()
            self.assertTrue(self.post_json(client, 'stop_scan', {'scan_id': a['scan2'].id}).json()['status'])
        self.assertTrue(self.post_json(client, 'toggle_subdomain', {'subdomain_id': a['sub'].id}).json()['status'])
        self.assertTrue(self.post_json(client, 'delete_vulnerability', {'vulnerability_ids': [a['vuln'].id]}).json()['status'])
        self.assertFalse(Vulnerability.objects.filter(pk=a['vuln'].pk).exists())

    def test_roles(self):
        auditor, pentester = self.login(self.auditor), self.login(self.pentester)
        start = {'tasks': ['port_scan'], 'subdomain_ids': [self.a['sub'].id], 'engine_id': self.engine.id}
        self.assertEqual(self.post_json(auditor, 'initiate_subscan', start).status_code, 403)
        self.assertEqual(self.post_json(auditor, 'addTarget', {'domain_name': 'new.example', 'slug': 'proj-a'}).status_code, 403)
        self.assertEqual(auditor.get(reverse('api:getFileContents'), {'subfinder_config': ''}).status_code, 403)
        for name in ('create_project', 'uninstall_tool', 'update_tool', 'ollama_manager'):
            self.assertEqual(pentester.get(reverse(f'api:{name}'), {'name': 'x', 'model': 'x'}).status_code, 403, name)
            # HEAD runs the same code as GET
            self.assertEqual(pentester.head(reverse(f'api:{name}'), {'name': 'x', 'model': 'x'}).status_code, 403, name)

    def test_target_cannot_be_taken_from_another_project(self):
        client = self.login(self.pentester)
        name = self.b['domain'].name
        self.assertEqual(self.post_json(client, 'addTarget', {'domain_name': name, 'slug': 'proj-a'}).status_code, 400)
        self.assertEqual(self.post_json(client, 'addTarget', {'domain_name': 'new.example', 'slug': 'proj-b'}).status_code, 404)
        self.b['domain'].refresh_from_db()
        self.assertEqual(self.b['domain'].project, self.b['project'])
        self.assertTrue(self.post_json(client, 'addTarget', {'domain_name': 'new.example', 'slug': 'proj-a'}).json()['status'])


class PageTests(TwoProjects):
    KEY = {
        'startScan.ScanHistory': 'scan', 'startScan.Vulnerability': 'vuln', 'targetApp.Domain': 'domain',
        'targetApp.Organization': 'org', 'django_celery_beat.PeriodicTask': 'task',
        'startScan.VulnerabilityLifecycle': 'lifecycle',
    }

    def test_every_page_with_an_id_is_declared(self):
        for name, entries in get_resolver().reverse_dict.lists():
            if not isinstance(name, str):
                continue
            for possibilities, *_ in entries:
                for _path, params in possibilities:
                    if 'slug' in params and len(params) > 1:
                        self.assertIn(name, access._PAGE_OBJECTS)
                        self.assertEqual({p for p in params if p != 'slug'}, {access._PAGE_OBJECTS[name][0]}, name)

    def test_pages_refuse_the_id_of_another_project(self):
        client = self.login(self.pentester)
        with mock.patch('startScan.views.run_command') as run, mock.patch('targetApp.views.run_command') as run2:
            for name, (argument, label) in access._PAGE_OBJECTS.items():
                url = reverse(name, kwargs={'slug': 'proj-a', argument: self.b[self.KEY[label]].id})
                for method in (client.get, client.post):
                    self.assertEqual(method(url).status_code, 404, name)
            run.assert_not_called()
            run2.assert_not_called()
        for key in ('scan', 'domain', 'org', 'task', 'vuln'):
            self.b[key].refresh_from_db()

    def test_own_pages_still_open(self):
        client = self.login(self.pentester)
        for name, key in (('detail_scan', 'scan'), ('target_summary', 'domain'), ('start_scan', 'domain'),
                          ('schedule_scan', 'domain'), ('export_subdomains', 'scan'), ('update_organization', 'org'),
                          ('asm_vuln_detail', 'lifecycle')):
            self.assertEqual(client.get(reverse(name, args=['proj-a', self.a[key].id])).status_code, 200, name)

    def test_ids_sent_in_forms(self):
        client, b = self.login(self.pentester), self.b
        with mock.patch('startScan.views.run_command'), mock.patch('startScan.views.group') as launched:
            client.post(reverse('delete_multiple_scans', args=['proj-a']), {'x': b['scan'].id})
            client.post(reverse('start_multiple_scan', args=['proj-a']),
                        {'scan_mode': self.engine.id, 'list_of_domain_id': f"{self.a['domain'].id},{b['domain'].id}"})
            launched.assert_not_called()
        client.post(reverse('delete_multiple_targets', args=['proj-a']), {'x': b['domain'].id})
        client.post(reverse('add_organization', args=['proj-a']), {'name': 'new', 'description': 'd', 'domains': [b['domain'].id]})
        b['scan'].refresh_from_db()
        b['domain'].refresh_from_db()
        self.assertFalse(Organization.objects.filter(name='new').exists())

    def test_notes(self):
        client = self.login(self.pentester)
        for name in ('flip_todo_status', 'flip_important_status', 'delete_note'):
            answer = client.post(reverse(name), json.dumps({'id': self.b['note'].id}), content_type='application/json')
            self.assertEqual(answer.status_code, 404)
        answer = client.post(reverse('flip_todo_status'), json.dumps({'id': self.a['note'].id}), content_type='application/json')
        self.assertTrue(answer.json()['is_done'])
        self.b['note'].refresh_from_db()
        self.assertFalse(self.b['note'].is_done)

    def test_scheduled_scans_list(self):
        content = self.login(self.pentester).get(reverse('scheduled_scan_view', args=['proj-a'])).content.decode()
        self.assertIn('alpha.example', content)
        self.assertNotIn(MARK, content)

    def test_only_admins_create_users_from_the_home_page(self):
        form = {'project_name': 'p', 'create_username': 'evil', 'create_password': 'x', 'create_user_role': 'sys_admin'}
        for user in (self.norole, self.auditor, self.pentester):
            self.login(user).post(reverse('onboarding'), form)
        self.assertFalse(User.objects.filter(username='evil').exists())
        self.assertFalse(Project.objects.filter(slug='p').exists())
        self.login(self.admin).post(reverse('onboarding'), form)
        self.assertTrue(User.objects.filter(username='evil').exists())

    def test_home_page_without_project_shows_nothing(self):
        answer = self.login(self.norole).get(reverse('onboarding'))
        self.assertRedirects(answer, reverse('permission_denied'), fetch_redirect_response=False)
        answer = self.login(self.pentester).get(reverse('onboarding'))
        self.assertRedirects(answer, reverse('dashboardIndex', args=['proj-a']), fetch_redirect_response=False)

    def test_auditor_cannot_start_a_scan(self):
        client = self.login(self.auditor)
        with mock.patch('startScan.views.initiate_scan.apply_async') as start:
            client.post(reverse('start_scan', args=['proj-a', self.a['domain'].id]), {
                'scan_mode': self.engine.id, 'importSubdomainTextArea': '', 'outOfScopeSubdomainTextarea': '', 'filterPath': ''})
            start.assert_not_called()

    def test_cookie_cannot_select_another_project(self):
        ScopePolicy.objects.create(project=self.b['project'], strict_mode=True)
        client = self.login(self.pentester)
        for cookie in (str(self.b['project'].id), 'not-a-number', '999999'):
            client.cookies['currentProjectId'] = cookie
            answer = client.get(reverse('scope_settings'))
            self.assertEqual(answer.context['scope_project'], self.a['project'])
            client.post(reverse('scope_settings'), {'action': 'save_policy'})
        self.assertTrue(ScopePolicy.objects.get(project=self.b['project']).strict_mode)


class ScopeGuardrailTests(TwoProjects):
    def strict(self, *patterns):
        ScopePolicy.objects.create(project=self.a['project'], strict_mode=True)
        for pattern in patterns:
            ScopeRule.objects.create(project=self.a['project'], pattern=pattern, is_active=True)

    def subscan(self):
        from reNgine.tasks import initiate_subscan
        with mock.patch('reNgine.tasks.scan.chain') as chain, mock.patch('reNgine.tasks.scan.send_scan_notif'), \
                mock.patch('reNgine.tasks.scan.SafePath.create_safe_path', return_value='/nonexistent'):
            chain.return_value.on_error.return_value.delay.return_value.id = 'task-id'
            result = initiate_subscan(subdomain_id=self.a['sub'].id, engine_id=self.engine.id, scan_type='port_scan')
            return result['success'], chain.called

    def test_subscan_allowed_without_strict_mode(self):
        self.assertEqual(self.subscan(), (True, True))

    def test_subscan_blocked_outside_scope(self):
        self.strict('elsewhere.example')
        self.assertEqual(self.subscan(), (False, False))
        record = SubScan.objects.filter(scan_history=self.a['scan']).latest('id')
        self.assertEqual(record.status, FAILED_TASK)
        self.assertIn('scope guardrail', record.error_message)
        answer = self.post_json(self.login(self.pentester), 'initiate_subscan', {
            'tasks': ['port_scan'], 'subdomain_ids': [self.a['sub'].id], 'engine_id': self.engine.id})
        self.assertEqual(answer.status_code, 403)
        self.assertIn('not in the authorized scope', answer.json()['error'])

    def test_subscan_allowed_inside_scope(self):
        self.strict('*.alpha.example')
        self.assertEqual(self.subscan(), (True, True))

    def test_refused_when_the_policy_cannot_be_read(self):
        with mock.patch('startScan.models.ScopePolicy.objects.filter', side_effect=RuntimeError('db')):
            self.assertFalse(scope.is_scan_allowed(self.a['domain'])[0])
            self.assertFalse(scope.is_subscan_allowed(self.a['sub'])[0])

    def test_full_scan_refused_when_the_check_fails(self):
        from reNgine.tasks import initiate_scan
        with mock.patch('reNgine.asm.scope.is_scan_allowed', side_effect=RuntimeError('bug')), \
                mock.patch('reNgine.tasks.scan.send_scan_notif'):
            result = initiate_scan(scan_history_id=self.a['scan2'].id, domain_id=self.a['domain'].id, engine_id=self.engine.id)
        self.assertFalse(result['success'])
        self.a['scan2'].refresh_from_db()
        self.assertEqual(self.a['scan2'].scan_status, FAILED_TASK)

    def test_target_without_project(self):
        orphan = Domain.objects.create(name='orphan.example', insert_date=timezone.now())
        self.assertTrue(scope.is_scan_allowed(orphan)[0])
        self.strict()
        self.assertFalse(scope.is_scan_allowed(orphan)[0])

    def test_tools_that_contact_the_target(self):
        self.strict('*.alpha.example')
        client = self.login(self.pentester)
        with mock.patch('api.views.run_wafw00f') as waf, mock.patch('api.views.run_cmseek') as cms:
            waf.delay.return_value.get.return_value = 'No WAF detected'
            cms.delay.return_value.get.return_value = {'status': False}
            for url in ('https://elsewhere.example/', 'elsewhere.example', 'https://www.alpha.example@elsewhere.example/', 'http://['):
                self.assertEqual(client.get(reverse('api:waf_detector'), {'url': url}).status_code, 403, url)
                self.assertEqual(client.get(reverse('api:cms_detector'), {'url': url}).status_code, 403, url)
            waf.delay.assert_not_called()
            cms.delay.assert_not_called()
            client.get(reverse('api:waf_detector'), {'url': 'https://www.alpha.example/'})
            waf.delay.assert_called_once()
