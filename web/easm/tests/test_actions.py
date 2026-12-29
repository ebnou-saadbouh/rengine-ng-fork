"""Every form of the interface: what it changes, and for whom."""
import json
from datetime import timedelta

from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone
from django_celery_beat.models import PeriodicTask

from dashboard.models import OpenAiAPIKey, Project
from easm import actions, data
from easm.models import AssetNote
from easm.tests.base import EasmCase
from reNgine.definitions import ABORTED_TASK, RUNNING_TASK
from scanEngine.models import EngineType, InterestingLookupModel, Notification, Proxy
from startScan.models import (
    EndPoint, IpAddress, ScanHistory, ScopePolicy, ScopeRule, SubScan, Subdomain, Vulnerability, VulnerabilityEvent,
    VulnerabilityLifecycle)
from startScan.tests.test_access_control import MARK, User
from targetApp.models import Domain, Organization


class FindingTests(EasmCase):
    def row(self, d=None):
        return VulnerabilityLifecycle.objects.get(pk=(d or self.a)['lifecycle'].pk)

    def test_decision_needs_a_reason_and_a_risk_an_end(self):
        lc = self.a['lifecycle'].id
        later = (timezone.localdate() + timedelta(days=30)).isoformat()
        for form in ({'disposition': 'false_positive'}, {'disposition': 'risk_accepted', 'reason': 'known'},
                     {'disposition': 'risk_accepted', 'reason': 'known', 'until': '2020-01-01'},
                     {'disposition': 'risk_accepted', 'reason': 'known', 'until': '2026-99-99'}, {'disposition': 'other', 'reason': 'x'}):
            self.post('finding', lc, **form)
            self.assertEqual(self.row().disposition, 'remediate', form)
        self.post('finding', lc, disposition='risk_accepted', reason='known', until=later)
        self.assertEqual((self.row().disposition, self.row().disposition_reason, self.row().review_date.isoformat()),
                         ('risk_accepted', 'known', later))
        self.assertEqual(data.todo(self.a['project']).count(), 0)
        self.post('finding', lc, disposition='remediate')
        self.assertEqual(data.todo(self.a['project']).count(), 1)

    def test_several_at_once_stay_in_the_project(self):
        self.post('findings', id=[self.a['lifecycle'].id, self.b['lifecycle'].id], disposition='false_positive', reason='seen by hand')
        self.assertEqual((self.row().disposition, self.row(self.b).disposition), ('false_positive', 'remediate'))

    def test_recheck(self):
        with self.tasks() as sent:
            self.post('finding_recheck', self.a['lifecycle'].id)
            self.post('finding_recheck', self.a['lifecycle'].id)  # already running
        self.assertEqual([(name, args[0]) for name, args, _k in sent], [('recheck_finding', self.a['lifecycle'].id)])

    def test_recheck_obeys_the_scope(self):
        ScopePolicy.objects.create(project=self.a['project'], strict_mode=True)
        with self.tasks() as sent:
            self.post('finding_recheck', self.a['lifecycle'].id)
        self.assertEqual(sent, [])

    def test_confirmation_is_refused_when_the_tool_can_tell(self):
        self.post('finding_confirm', self.a['lifecycle'].id, note='done')
        self.assertEqual(self.row().status, 'open')
        VulnerabilityLifecycle.objects.filter(pk=self.row().pk).update(recheck_data={'source': 'dalfox'})
        self.post('finding_confirm', self.a['lifecycle'].id, note='done')
        self.assertEqual((self.row().status, self.row().events.last().author_name), ('fixed', 'pentester_a'))

    def test_auditor_only_reads(self):
        client, lc = self.login(self.auditor), self.a['lifecycle'].id
        with self.tasks() as sent:
            self.post('finding', lc, client=client, disposition='false_positive', reason='x')
            self.post('finding_recheck', lc, client=client)
            self.post('finding_confirm', lc, client=client)
            self.post('findings', client=client, id=[lc], do='recheck')
        self.assertEqual((sent, self.row().disposition, self.row().status), ([], 'remediate', 'open'))

    def test_information_is_kept_apart(self):
        VulnerabilityLifecycle.objects.filter(pk=self.row().pk).update(severity=0, priority_tier=4)
        self.assertEqual((data.todo(self.a['project']).count(), data.info(self.a['project']).count()), (0, 1))
        # An exploited flaw always stays in the list, whatever its severity.
        VulnerabilityLifecycle.objects.filter(pk=self.row().pk).update(severity=0, priority_tier=1)
        self.assertEqual((data.todo(self.a['project']).count(), data.info(self.a['project']).count()), (1, 0))


class NameAndIpTests(EasmCase):
    """The same flaw, seen by the name of the site and by its IP."""
    IP = '192.0.2.10'

    def setUp(self):
        super().setUp()
        self.name, sub = self.a['lifecycle'], self.a['sub']
        sub.ip_addresses.add(IpAddress.objects.create(address=self.IP))
        self.name.vuln_key = f't|{sub.name}|443'
        self.name.save()
        self.ip = VulnerabilityLifecycle.objects.get(pk=self.name.pk)
        self.ip.pk, self.ip.vuln_key, self.ip.subdomain_name = None, f't|{self.IP}|443', self.IP
        self.ip.save()
        VulnerabilityEvent.objects.create(lifecycle=self.ip, kind='seen', scan=self.a['scan'],
                                          occurred_at=timezone.now() - timedelta(days=1))

    def rows(self):
        return VulnerabilityLifecycle.objects.filter(pk__in=(self.name.pk, self.ip.pk))

    def ids(self, query=''):
        return {lc.pk for lc in self.c.get(self.url('findings') + query).context['page']}

    def test_one_line(self):
        self.assertEqual((data.todo(self.a['project']).count(), self.ids()), (1, {self.name.pk}))
        self.assertContains(self.c.get(self.url('findings')), self.IP)
        self.assertEqual(self.ids(f'?q={self.IP}'), {self.ip.pk}, 'found by its address')
        self.assertEqual(self.ids(f'?q={self.name.name}'), {self.name.pk})
        self.assertContains(self.c.get(self.url('finding', self.name.pk)), self.IP)
        self.assertContains(self.c.get(self.url('finding', self.ip.pk)), 'regroupée')
        lines = self.c.get(self.url('findings_export')).content.decode().strip().splitlines()
        self.assertEqual((len(lines), self.IP in lines[1]), (2, True))
        self.assertEqual(data.weekly(self.a['project'])[-1]['other'] + data.weekly(self.a['project'])[-1]['urgent'], 1)

    def test_what_is_done_on_the_line_is_done_on_both(self):
        with self.tasks() as sent:
            self.post('finding_recheck', self.name.pk)
        self.assertEqual({args[0] for _n, args, _k in sent}, {self.name.pk, self.ip.pk})
        self.post('findings', id=[self.name.pk], disposition='not_ours', reason='sold')
        self.assertEqual(set(self.rows().values_list('disposition', flat=True)), {'not_ours'})
        self.post('finding', self.ip.pk, disposition='remediate')
        self.assertEqual(set(self.rows().values_list('disposition', flat=True)), {'not_ours', 'remediate'})
        self.assertEqual(self.ids(), {self.ip.pk}, 'decided apart: shown apart')

    def test_confirmation(self):
        self.rows().update(recheck_data={'source': 'dalfox'})
        self.post('finding_confirm', self.name.pk, note='patched')
        self.assertEqual(set(self.rows().values_list('status', flat=True)), {'fixed'})


class AssetTests(EasmCase):
    def test_state_and_team(self):
        self.post('assets', do='state', id=[self.a['sub'].id, self.b['sub'].id], state='approved', team='Web')
        self.assertEqual(list(AssetNote.objects.values_list('name', 'state', 'team', 'updated_by_name')),
                         [('www.alpha.example', 'approved', 'Web', 'pentester_a')])
        self.post('asset', self.a['sub'].id, state='investigate', team='', note='old server', important='1')
        note = AssetNote.objects.get()
        self.assertEqual((note.state, note.team, note.note), ('investigate', '', 'old server'))
        self.assertTrue(Subdomain.objects.get(pk=self.a['sub'].pk).is_important)

    def test_removal_only_touches_the_chosen_address(self):
        self.post('assets', do='delete', id=[self.a['sub'].id, self.b['sub'].id])
        self.assertEqual(list(Subdomain.objects.values_list('name', flat=True)), [f'www.{MARK}.example'])
        self.assertTrue(VulnerabilityLifecycle.objects.filter(pk=self.a['lifecycle'].pk).exists())

    def test_tests_of_one_address(self):
        with self.tasks() as sent:
            self.post('asset_test', self.a['sub'].id, test=['port_scan', 'unknown'])
        self.assertEqual([(n, k['subdomain_id'], k['scan_type']) for n, _a, k in sent],
                         [('initiate_subscan', self.a['sub'].id, 'port_scan')])
        ScopePolicy.objects.create(project=self.a['project'], strict_mode=True)
        with self.tasks() as sent:
            self.post('asset_test', self.a['sub'].id, test=['port_scan'])
        self.assertEqual(sent, [])

    def test_same_tests_on_several_addresses(self):
        ids = [self.a['sub'].id, self.b['sub'].id]
        with self.tasks() as sent:
            self.post('assets', do='test', id=ids, test=['port_scan', 'waf_detection'])
            self.post('assets', do='test', id=ids)  # no test chosen
            self.post('assets', client=self.login(self.auditor), do='test', id=ids, test=['port_scan'])
        self.assertEqual([(k['subdomain_id'], k['scan_type']) for _n, _a, k in sent], [(self.a['sub'].id, 'port_scan')])
        text = self.post('assets', do='file', id=ids).content.decode()
        self.assertIn('www.alpha.example', text)
        self.assertNotIn(MARK, text)

    def test_domains_and_groups(self):
        text = 'new.example\n203.0.113.0/30, https://shop.example/a\nnot a name; 10.0.0.0/8 secretb.example alpha.example'
        with self.settings():
            self.post('domains', do='add', names=text, group='North')
        mine = set(Domain.objects.filter(project=self.a['project']).values_list('name', flat=True))
        self.assertLessEqual({'new.example', '203.0.113.1', 'shop.example', 'alpha.example'}, mine)
        self.assertEqual(Domain.objects.get(name=f'{MARK}.example').project, self.b['project'])
        self.assertFalse(Domain.objects.filter(name__startswith='10.').exists())
        self.assertTrue(EndPoint.objects.filter(http_url='https://shop.example/a').exists())
        group = Organization.objects.get(name='North')
        self.assertIn('new.example', group.domains.values_list('name', flat=True))
        self.post('domains', do='group', id=group.id, name='South', member=[self.a['domain'].id, self.b['domain'].id])
        group.refresh_from_db()
        self.assertEqual((group.name, list(group.domains.values_list('name', flat=True))), ('South', ['alpha.example']))
        self.post('domains', do='group_delete', id=self.b['org'].id)
        self.assertTrue(Organization.objects.filter(pk=self.b['org'].pk).exists())

    def test_domains_outside_the_scope_are_refused(self):
        ScopePolicy.objects.create(project=self.a['project'], strict_mode=True)
        ScopeRule.objects.create(project=self.a['project'], pattern='good.example')
        self.post('domains', do='add', names='good.example www.good.example bad.example')
        self.assertEqual(set(Domain.objects.filter(name__endswith='d.example').values_list('name', flat=True)),
                         {'good.example', 'www.good.example'})

    def test_domain_removal(self):
        with self.tasks() as sent:
            self.post('domains', do='delete', id=[self.a['domain'].id])
            self.assertTrue(Domain.objects.filter(pk=self.a['domain'].pk).exists())  # a scan is running
            ScanHistory.objects.filter(pk=self.a['scan2'].pk).update(scan_status=ABORTED_TASK)
            self.post('domains', do='delete', id=[self.a['domain'].id, self.b['domain'].id])
        self.assertEqual(list(Domain.objects.values_list('name', flat=True)), [f'{MARK}.example'])
        self.assertEqual(list(PeriodicTask.objects.filter(task='initiate_scan').values_list('name', flat=True)), [f'Test for {MARK}.example'])
        self.assertTrue(all(name == 'run_command' for name, _a, _k in sent))


class ScanTests(EasmCase):
    def launch(self, **form):
        with self.tasks() as sent:
            self.post('scans', **{'engine': self.engine.id, 'domain': [self.a['domain'].id], 'how': 'now', **form})
        return sent

    def test_start_now(self):
        name, _args, kwargs = self.launch(imported='a.alpha.example\nb.alpha.example', excluded='old.alpha.example', path='/shop')[0]
        self.assertEqual((name, kwargs['domain_id'], kwargs['imported_subdomains'], kwargs['out_of_scope_subdomains'], kwargs['url_filter']),
                         ('initiate_scan', self.a['domain'].id, ['a.alpha.example', 'b.alpha.example'], ['old.alpha.example'], '/shop'))
        self.assertEqual(ScanHistory.objects.latest('id').initiated_by, self.pentester)

    def test_only_plain_names_reach_the_tools(self):
        for form in ({'imported': 'a.example;id'}, {'imported': '$(id).example'}, {'excluded': 'x|y.example'}, {'path': '/a b'},
                     {'path': '/`id`'}, {'path': 'shop'}, {'imported': '-oX.example\n--x'}):
            self.assertEqual(self.launch(**form), [], form)

    def test_start_obeys_project_role_and_scope(self):
        self.assertEqual(self.launch(domain=[self.b['domain'].id]), [])
        with self.tasks() as sent:
            self.post('scans', client=self.login(self.auditor), engine=self.engine.id, domain=[self.a['domain'].id], how='now')
        self.assertEqual(sent, [])
        ScopePolicy.objects.create(project=self.a['project'], strict_mode=True)
        self.assertEqual(self.launch(), [])

    def test_schedules(self):
        day = timezone.localdate() + timedelta(days=3)
        for how in ('day', 'week', 'month', 'hours', 'once'):
            self.assertEqual(self.launch(how=how, date=day.isoformat(), time='02:30', every='6'), [])
            task = PeriodicTask.objects.latest('id')
            values = json.loads(task.kwargs)
            self.assertEqual((task.task, values['domain_id'], values['engine_id'], task.one_off), ('initiate_scan', self.a['domain'].id, self.engine.id, how == 'once'))
            if how in ('day', 'week', 'month'):
                cron = task.crontab
                self.assertEqual((cron.hour, cron.minute), ('2', '30'))
                self.assertEqual(cron.day_of_week, str(day.isoweekday() % 7) if how == 'week' else '*')
                self.assertEqual(cron.day_of_month, str(day.day) if how == 'month' else '*')
        planned = {t.id: t for t in data.planned(self.a['project'])}
        self.assertEqual(len(planned), 6)
        self.assertEqual(self.c.get(self.url('planned')).status_code, 200)
        before = PeriodicTask.objects.count()
        for form in ({'date': '2020-01-01', 'how': 'once'}, {'date': 'x', 'how': 'day'}, {'how': 'never', 'date': day.isoformat()}):
            self.launch(**form)
        self.assertEqual(PeriodicTask.objects.count(), before)

    def test_scheduled_scans_of_others_cannot_be_changed(self):
        other = self.b['task']
        for do in ('toggle', 'delete', 'run'):
            with self.tasks() as sent:
                self.post('planned', id=other.id, do=do)
            self.assertEqual(sent, [])
        self.assertTrue(PeriodicTask.objects.get(pk=other.pk).enabled)
        self.post('planned', id=self.a['task'].id, do='toggle')
        self.assertFalse(PeriodicTask.objects.get(pk=self.a['task'].pk).enabled)
        self.post('planned', id=self.a['task'].id, do='delete')
        self.assertFalse(PeriodicTask.objects.filter(pk=self.a['task'].pk).exists())

    def test_stop_and_delete(self):
        busy, done = self.a['scan2'], self.a['scan']
        with self.tasks() as sent:
            self.post('scan_delete', busy.id)
            self.assertTrue(ScanHistory.objects.filter(pk=busy.pk).exists())  # must be stopped first
            self.post('scan_stop', busy.id)
            busy.refresh_from_db()
            self.assertEqual((busy.scan_status, busy.aborted_by), (ABORTED_TASK, self.pentester))
            self.post('scan_delete', done.id)
        self.assertFalse(ScanHistory.objects.filter(pk=done.pk).exists())
        self.assertTrue(VulnerabilityLifecycle.objects.filter(pk=self.a['lifecycle'].pk).exists())  # the register remembers
        self.assertEqual(sent, [])  # its folder was outside the results folder: never deleted

    def test_only_folders_of_results_are_deleted(self):
        from django.conf import settings
        base = settings.RENGINE_RESULTS
        with self.tasks() as sent:
            actions._remove('/', base, f'{base}/../etc', f'{base}/a b', f'{base}/x;id', '', None, f'{base}/alpha.example/scans/1')
        self.assertEqual([a[0] for _n, a, _k in sent], [f'rm -rf -- {base}/alpha.example/scans/1'])

    def test_several_scans_deleted_from_the_history(self):
        with self.tasks():
            self.post('history', id=[self.a['scan'].id, self.a['scan2'].id, self.b['scan'].id])
        self.assertEqual(set(ScanHistory.objects.values_list('id', flat=True)), {self.a['scan2'].id, self.b['scan'].id, self.b['scan2'].id})

    def test_single_address_test(self):
        SubScan.objects.filter(pk=self.a['subscan'].pk).update(status=RUNNING_TASK)
        self.post('single', self.a['subscan'].id)
        self.assertEqual(SubScan.objects.get(pk=self.a['subscan'].pk).status, ABORTED_TASK)
        self.post('single', self.a['subscan'].id)
        self.assertFalse(SubScan.objects.filter(pk=self.a['subscan'].pk).exists())


class SettingsTests(EasmCase):
    def setUp(self):
        super().setUp()
        self.root = self.login(self.admin)

    def test_scope(self):
        self.post('scope', do='add', patterns='good.example *.wild.example 203.0.113.8/30 10.0.0.0/8 a;b', reference='REF-1')
        rules = set(ScopeRule.objects.values_list('pattern', flat=True))
        self.assertEqual(rules, {'good.example', '*.wild.example', '203.0.113.8', '203.0.113.9', '203.0.113.10', '203.0.113.11'})
        self.post('scope', do='mode', strict='1')
        self.assertTrue(ScopePolicy.objects.get(project=self.a['project']).strict_mode)
        self.assertContains(self.c.get(self.url('scope') + '?try=www.good.example'), 'good.example')
        other = ScopeRule.objects.create(project=self.b['project'], pattern='b.example')
        self.post('scope', do='delete', id=other.id)
        self.assertTrue(ScopeRule.objects.filter(pk=other.pk).exists())
        self.post('scope', client=self.login(self.auditor), do='mode', strict='0')
        self.assertTrue(ScopePolicy.objects.get(project=self.a['project']).strict_mode)

    def test_engines(self):
        new = self.url('engine_new')
        for form in ({'name': '', 'yaml': 'port_scan: {}'}, {'name': 'X', 'yaml': 'a: ['}, {'name': 'X', 'yaml': 'nothing: {}'}, {'name': 'test', 'yaml': 'port_scan: {}'}):
            self.assertEqual(self.c.post(new, form).status_code, 200, form)
        self.assertEqual(EngineType.objects.count(), 1)
        self.c.post(new, {'name': 'Mine', 'yaml': 'port_scan: {}'})
        mine = EngineType.objects.get(engine_name='Mine')
        self.assertEqual(mine.tasks, ['port_scan'])
        self.post('engines', id=self.engine.id)
        self.assertTrue(EngineType.objects.filter(pk=self.engine.pk).exists())  # used by a running scan
        self.post('engines', id=mine.id)
        self.assertFalse(EngineType.objects.filter(pk=mine.pk).exists())

    def test_words(self):
        self.post('lists', do='keywords', keywords='Admin, vpn\nadmin', in_name='1')
        row = InterestingLookupModel.objects.get(custom_type=True)
        self.assertEqual((row.keywords, row.url_lookup, row.title_lookup), ('admin, vpn', True, False))
        for name in ('../x.yaml', 'x.sh', '.hidden.yaml'):
            self.c.post(self.url('lists'), {'do': 'add_nuclei', 'file': SimpleUploadedFile(name, b'id: x')})
        self.c.get(self.url('lists') + '?kind=nuclei&see=../../etc/passwd')

    def test_services(self):
        self.post('services', do='key_openai', key='sk-1234567890')
        self.assertFalse(OpenAiAPIKey.objects.exists())  # administrators only
        self.post('services', client=self.root, do='key_openai', key='sk-1234567890')
        page = self.root.get(self.url('services')).content.decode()
        self.assertIn('7890', page)
        self.assertNotIn('sk-1234567890', page)
        self.post('services', client=self.root, do='notify', send_to_slack='1', send_vuln_notif='1')
        self.assertFalse(Notification.objects.get().send_to_slack)  # no address: stays off
        self.post('services', client=self.root, do='notify', send_to_slack='1', slack_hook_url='https://hooks.example/x')
        row = Notification.objects.get()
        self.assertEqual((row.send_to_slack, row.send_vuln_notif), (True, False))
        self.assertNotIn('hooks.example', self.root.get(self.url('services')).content.decode())
        self.post('services', do='proxy', use_proxy='1', proxies='http://10.0.0.5:3128\n\n')
        self.assertEqual((Proxy.objects.get().use_proxy, Proxy.objects.get().proxies), (True, 'http://10.0.0.5:3128'))

    def test_platform(self):
        self.post('platform', do='shots')
        self.assertTrue(EndPoint.objects.filter(target_domain=self.a['domain']).exclude(screenshot_path=None).exists())
        with self.tasks():
            self.post('platform', client=self.root, do='shots')
            self.post('platform', client=self.root, do='scans')
            self.assertEqual(ScanHistory.objects.count(), 4)  # one is running
            ScanHistory.objects.filter(pk=self.a['scan2'].pk).update(scan_status=ABORTED_TASK)
            self.post('platform', client=self.root, do='scans')
        self.assertFalse(EndPoint.objects.filter(target_domain=self.a['domain']).exclude(screenshot_path=None).exists())
        self.assertTrue(EndPoint.objects.filter(target_domain=self.b['domain']).exclude(screenshot_path=None).exists())
        self.assertEqual(ScanHistory.objects.count(), 2)

    def test_users(self):
        good = 'Une-phrase-longue-42'
        self.post('users', do='create', username='new', role='auditor', password=good)
        self.assertFalse(User.objects.filter(username='new').exists())  # administrators only
        for form in ({'password': '12345678'}, {'role': 'king'}, {'username': 'pentester_A'}, {'username': 'a b'}):
            self.post('users', client=self.root, **{'do': 'create', 'username': 'new', 'role': 'auditor', 'password': good, **form})
        self.assertFalse(User.objects.filter(username='new').exists())
        self.post('users', client=self.root, do='create', username='new', role='auditor', password=good, project=[self.a['project'].id])
        new = User.objects.get(username='new')
        self.assertTrue(new.check_password(good))
        self.assertEqual(list(new.projects.all()), [self.a['project']])
        self.assertEqual(self.login(new).get(self.url('today')).status_code, 200)
        self.assertEqual(self.login(new).get(self.url('today', d=self.b)).status_code, 404)
        self.post('users', client=self.root, do='toggle', id=new.id)
        self.assertFalse(User.objects.get(pk=new.pk).is_active)
        self.post('users', client=self.root, do='delete', id=self.admin.id)
        self.assertTrue(User.objects.filter(pk=self.admin.pk).exists())  # never oneself
        boss = User.objects.create_superuser('boss', 'boss@mail.example', 'x')
        self.post('users', client=self.root, do='update', id=boss.id, role='auditor', password=good)
        self.assertFalse(User.objects.get(pk=boss.pk).check_password(good))
        ScanHistory.objects.filter(pk=self.a['scan'].pk).update(initiated_by=self.pentester)
        self.post('users', client=self.root, do='delete', id=self.pentester.id)
        self.assertTrue(ScanHistory.objects.filter(pk=self.a['scan'].pk, initiated_by=None).exists())

    def test_projects(self):
        self.post('projects', name='Mine')
        self.assertEqual(Project.objects.count(), 2)
        self.post('projects', client=self.root, name='Filiale Nord', user=[self.auditor.id])
        new = Project.objects.get(slug='filiale-nord')
        self.assertEqual(list(new.users.all()), [self.auditor])
        self.post('projects', client=self.root, name='Filiale nord')  # same address
        self.assertEqual(Project.objects.count(), 3)
        with self.tasks():
            self.post('projects', client=self.root, do='delete', id=self.b['project'].id)
            self.assertTrue(Project.objects.filter(pk=self.b['project'].pk).exists())  # a scan is running
            ScanHistory.objects.update(scan_status=ABORTED_TASK)
            self.post('projects', client=self.root, do='delete', id=self.b['project'].id)
        self.assertFalse(Vulnerability.objects.filter(name__startswith=MARK).exists())
        self.assertTrue(Domain.objects.filter(pk=self.a['domain'].pk).exists())

    def test_first_opening(self):
        Project.objects.all().delete()
        response = self.root.post(reverse('easm_welcome'), {'name': 'Démo', 'domains': 'one.example\ntwo.example', 'reference': 'REF'})
        self.assertRedirects(response, reverse('easm_today', args=['demo']))
        self.assertTrue(ScopePolicy.objects.get().strict_mode)
        self.assertEqual(set(ScopeRule.objects.values_list('pattern', flat=True)), {'one.example', 'two.example'})
        self.assertEqual(set(Domain.objects.values_list('name', flat=True)), {'one.example', 'two.example'})


class ToolTests(EasmCase):
    def ask(self, kind, value, answer=None, client=None):
        with self.tasks(answer) as sent:
            response = self.post('search', client=client, kind=kind, value=value)
        return response, sent

    def test_only_plain_addresses_reach_the_tools(self):
        for value in ('https://a.example/;id', 'https://a.example/$(id)', 'https://a.example/`id`', 'https://a.example/ -x', 'file:///etc/passwd', "https://a.example/'"):
            for kind in ('waf', 'cms'):
                response, sent = self.ask(kind, value)
                self.assertEqual((response.status_code, sent), (200, []), value)
        response, sent = self.ask('waf', 'https://www.alpha.example/', 'Cloudflare')
        self.assertContains(response, 'Cloudflare')
        ScopePolicy.objects.create(project=self.a['project'], strict_mode=True)
        self.assertEqual(self.ask('waf', 'https://www.alpha.example/')[1], [])

    def test_lookups(self):
        response, _sent = self.ask('whois', 'alpha.example', {'status': True, 'registrar': {'name': 'Registrar X'}, 'nameservers': ['ns1.alpha.example']})
        self.assertContains(response, 'Registrar X')
        self.assertEqual(self.ask('whois', 'alpha.example; id')[1], [])
        self.assertEqual(self.ask('cve', 'CVE-2024-1234')[0].status_code, 200)  # the outside service is closed

    def test_search_stays_in_the_project(self):
        for q in ('www', 'example', MARK, '198.51', 'vuln', 't'):
            text = self.c.get(self.url('search'), {'q': q}).content.decode()
            self.assertNotIn(f'{MARK}.example', text, q)
        self.assertContains(self.c.get(self.url('search'), {'q': 'alpha'}), 'www.alpha.example')

    def test_password(self):
        good = 'Une-phrase-longue-42'
        self.post('account', old_password='wrong', new_password1=good, new_password2=good)
        self.assertFalse(User.objects.get(pk=self.pentester.pk).check_password(good))
        self.post('account', old_password='x', new_password1=good, new_password2=good)
        self.assertTrue(User.objects.get(pk=self.pentester.pk).check_password(good))
        self.assertEqual(self.c.get(self.url('today')).status_code, 200)  # still signed in
