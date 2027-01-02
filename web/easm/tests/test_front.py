"""Menu, records beside the lists, expositions, names to examine, rhythm, launch."""
import html
import json
from datetime import timedelta

from django.utils import timezone
from django_celery_beat.models import PeriodicTask

from easm import actions, data
from easm.models import APPROVED, AssetNote
from easm.tests.base import EasmCase
from reNgine.asm import leads
from reNgine.utilities.database import save_endpoint
from scanEngine.models import EngineType
from startScan.models import EndPoint, Exposure, Lead, ScopePolicy, ScopeRule, Subdomain, VulnerabilityLifecycle
from startScan.tests.test_access_control import MARK
from targetApp.models import Domain


class Front(EasmCase):
    def setUp(self):
        super().setUp()
        self.discovered()
        self.project, self.domain = self.a['project'], self.a['domain']

    def side(self, page, *args, form=None, client=None):
        """The page as the browser asks for it when it opens beside a list."""
        client, url = client or self.c, self.url(page, *args)
        return client.post(url, form, HTTP_X_SIDE='1', follow=True) if form is not None else client.get(url, HTTP_X_SIDE='1')


class MenuTests(Front):
    def test_every_page_has_its_place(self):
        for page, here in (('today', 'today'), ('finding', 'findings'), ('exposition', 'expositions'), ('asset', 'assets'), ('planned', 'rhythm')):
            ids = {'finding': [self.a['lifecycle'].id], 'exposition': [self.a['exposure'].id], 'asset': [self.a['sub'].id]}.get(page, [])
            text = self.c.get(self.url(page, *ids)).content.decode()
            address = self.url(here)
            self.assertRegex(text, rf'<a href="{address}"[^>]*aria-current', page)
            self.assertEqual(text.count('aria-current="page"'), 1 if page not in ('planned',) else 1, page)

    def test_what_a_role_cannot_open_is_not_proposed(self):
        text = self.login(self.auditor).get(self.url('today')).content.decode()
        self.assertNotIn(self.url('services'), text)
        self.assertIn(self.url('services'), self.c.get(self.url('today')).content.decode())

    def test_open_groups_are_remembered(self):
        for cookie, opened in (('stats.settings', True), ('none', False), ('"><script>', False)):
            self.c.cookies['easm_open'] = cookie
            text = self.c.get(self.url('today')).content.decode()
            self.assertEqual('aria-expanded="true" data-grp="stats"' in text or 'data-grp="stats" aria-expanded="true"' in text, opened, cookie)
            self.assertNotIn('"><script>', text)


class SideTests(Front):
    def test_a_record_alone_then_as_a_page(self):
        for page, pk in (('finding', self.a['lifecycle'].id), ('exposition', self.a['exposure'].id), ('asset', self.a['sub'].id), ('domain', self.domain.id)):
            alone, full = self.side(page, pk), self.c.get(self.url(page, pk))
            self.assertNotContains(alone, '<html')
            self.assertContains(full, '<html')
            self.assertIn('X-Side', alone['Vary'])

    def test_a_form_sent_from_a_record_stays_there(self):
        answer = self.side('finding', self.a['lifecycle'].id, form={'disposition': 'false_positive', 'reason': 'seen by hand'})
        self.assertNotContains(answer, '<html')
        self.assertContains(answer, 'Décision enregistrée')

    def test_a_form_that_leads_elsewhere_sends_the_browser_there(self):
        answer = self.side('asset_forget', self.a['sub'].id, form={}, client=self.login(self.admin))
        self.assertEqual((answer.status_code, answer['X-Go']), (204, self.url('assets')))
        self.assertContains(self.login(self.admin).get(self.url('assets')), '<html')

    def test_a_decision_can_be_taken_back(self):
        for page, pk, form in (('findings', self.a['lifecycle'].id, {'disposition': 'false_positive', 'reason': 'x'}),
                               ('expositions', self.a['exposure'].id, {'disposition': 'accept', 'reason': 'x'})):
            text = self.c.post(self.url(page), {'id': [pk], **form}, follow=True).content.decode()
            undo = json.loads(html.unescape(text.split('data-undo="{', 1)[1].split('}"', 1)[0]).join(('{', '}')))
            row = (VulnerabilityLifecycle if page == 'findings' else Exposure).objects.get(pk=pk)
            self.assertNotEqual(row.disposition, 'remediate')
            again = self.c.post(undo['url'], undo['fields'], follow=True)
            self.assertNotContains(again, 'data-undo="{')
            row.refresh_from_db()
            self.assertEqual(row.disposition, 'remediate')

    def test_quick_search(self):
        def found(q, client=None):
            return json.loads((client or self.c).get(self.url('jump'), {'q': q}).content)['found']
        self.assertEqual({x['kind'] for x in found('alpha')}, {'Domaine', 'Faille', 'Exposition', 'Adresse'})
        self.assertEqual(found('a'), [])
        self.assertEqual(found(MARK), [])
        self.assertTrue(all(x['url'].startswith('/easm/proj-a/') for x in found('example')))


class ExpositionTests(Front):
    def row(self):
        return Exposure.objects.get(pk=self.a['exposure'].pk)

    def test_intended_needs_a_reason_and_a_later_date(self):
        pk = self.a['exposure'].id
        for form in ({'disposition': 'accept'}, {'disposition': 'accept', 'reason': 'x', 'until': '2020-01-01'}, {'disposition': 'accept', 'reason': 'x', 'until': '2027-99-99'},
                     {'disposition': 'other', 'reason': 'x'}, {}):
            self.post('exposition', pk, **form)
            self.assertEqual(self.row().disposition, 'remediate', form)
        self.post('exposition', pk, disposition='accept', reason='VPN of the provider')
        self.assertEqual((self.row().disposition, self.row().reason), ('intended', 'VPN of the provider'))
        self.assertGreater(self.row().review_date, timezone.localdate() + timedelta(days=150))
        self.assertNotContains(self.c.get(self.url('expositions')), self.url('exposition', pk))
        self.assertContains(self.c.get(self.url('settled'), {'outcome': 'accepted'}), 'VPN of the provider')
        self.post('exposition', pk, disposition='remediate')
        self.assertContains(self.c.get(self.url('expositions')), self.url('exposition', pk))

    def test_several_at_once_stay_in_the_project(self):
        self.post('expositions', id=[self.a['exposure'].id, self.b['exposure'].id], disposition='accept', reason='x')
        self.assertEqual([self.row().disposition, Exposure.objects.get(pk=self.b['exposure'].pk).disposition], ['intended', 'remediate'])

    def test_auditor_only_reads(self):
        c = self.login(self.auditor)
        with self.tasks() as sent:
            self.post('exposition', self.a['exposure'].id, client=c, disposition='accept', reason='x')
            self.post('exposition_recheck', self.a['exposure'].id, client=c)
            self.post('exposition_confirm', self.a['exposure'].id, client=c)
            self.post('leads', client=c, id=[self.a['lead'].id], answer='ours')
            self.post('rhythm', client=c, pace='week', day='1', hour='2')
        self.assertEqual((sent, self.row().disposition, self.row().status), ([], 'remediate', 'open'))
        self.assertEqual(Lead.objects.get(pk=self.a['lead'].pk).answer, 'waiting')
        page = c.get(self.url('exposition', self.a['exposure'].id))
        self.assertNotContains(page, self.url('exposition_recheck', self.a['exposure'].id))

    def test_recheck_once(self):
        pk = self.a['exposure'].id
        with self.tasks() as sent:
            self.post('exposition_recheck', pk)
            self.post('exposition_recheck', pk)
        self.assertEqual([(name, args[0]) for name, args, _k in sent], [('recheck_exposure', pk)])
        self.assertContains(self.c.get(self.url('exposition', pk)), 'data-state="checking"')
        self.assertEqual(json.loads(self.c.get(self.url('exposition_state', pk)).content)['state'], 'checking')
        Exposure.objects.filter(pk=pk).update(checked_at=timezone.now(), check_result='silent')
        self.assertEqual(json.loads(self.c.get(self.url('exposition_state', pk)).content)['state'], 'done')

    def test_a_person_confirms_only_what_the_tool_cannot_tell(self):
        pk = self.a['exposure'].id
        self.post('exposition_confirm', pk)
        self.assertEqual(self.row().status, 'open')
        Exposure.objects.filter(pk=pk).update(checked_at=timezone.now(), check_result='silent')
        self.post('exposition_confirm', pk, note='closed on the firewall')
        self.assertEqual(self.row().status, 'fixed')
        self.assertContains(self.c.get(self.url('exposition', pk)), 'closed on the firewall')

    def test_export(self):
        Exposure.objects.filter(pk=self.a['exposure'].pk).update(host='=cmd.alpha.example', facts={'hosts': ['=cmd.alpha.example']})
        text = self.c.get(self.url('expositions_export')).content.decode('utf-8-sig')
        self.assertIn("'=cmd.alpha.example", text)
        self.assertNotIn(MARK, text)
        self.assertEqual(len(text.strip().splitlines()), 2)


class LeadTests(Front):
    def answer(self, answer, *rows, **form):
        return self.post('leads', id=[r.id for r in rows or [self.a['lead']]], answer=answer, **form)

    def lead(self):
        return Lead.objects.get(pk=self.a['lead'].pk)

    def test_ours_becomes_a_domain_others_do_not(self):
        name = self.a['lead'].name
        self.answer('provider')
        self.assertEqual((self.lead().answer, Domain.objects.filter(name=name).exists()), ('provider', False))
        self.answer('ours')
        self.assertTrue(Domain.objects.filter(name=name, project=self.project).exists())
        self.assertEqual((self.lead().answer, self.lead().answered_by), ('ours', self.pentester))

    def test_one_button_answers_for_its_line_only(self):
        other = Lead.objects.create(project=self.project, name='autre.example', first_seen=timezone.now(), last_seen=timezone.now())
        self.post('leads', id=[other.id], one=f'{self.a["lead"].id}:not_ours')
        other.refresh_from_db()
        self.assertEqual((self.lead().answer, other.answer), ('not_ours', 'waiting'))

    def test_answers_of_another_project_are_out_of_reach(self):
        self.answer('ours', self.b['lead'])
        self.assertEqual(Lead.objects.get(pk=self.b['lead'].pk).answer, 'waiting')

    def test_the_scope_stays_a_separate_decision(self):
        ScopePolicy.objects.create(project=self.project, strict_mode=True)
        ScopeRule.objects.create(project=self.project, pattern='alpha.example')
        name = self.a['lead'].name
        text = self.c.post(self.url('leads'), {'id': [self.a['lead'].id], 'answer': 'ours'}, follow=True).content.decode()
        self.assertIn('hors du périmètre', text)
        self.assertFalse(Domain.objects.filter(name=name).exists())
        self.assertContains(self.c.get(self.url('leads'), {'view': 'answered'}), f'{self.a["lead"].id}:add')
        self.post('leads', one=f'{self.a["lead"].id}:add')
        self.assertTrue(ScopeRule.objects.filter(project=self.project, pattern=name, is_active=True).exists())
        self.assertTrue(Domain.objects.filter(name=name).exists())

    def test_what_is_not_ours_leaves_the_inventory_and_the_scans(self):
        ip = Subdomain.objects.create(name='203.0.113.9', scan_history=self.a['scan'], target_domain=self.domain)
        leads.sync(self.project)
        row = Lead.objects.get(project=self.project, name=ip.name)
        before = data.hosts(self.project).count()
        self.answer('not_ours', row)
        self.assertEqual((data.hosts(self.project).count(), data.count_hosts(self.project)), (before - 1, before - 1))
        self.assertEqual(leads.refused_names(self.project.id), ['203.0.113.9'])
        self.answer('waiting', row)
        self.assertEqual(data.hosts(self.project).count(), before)

    def test_a_bare_ip_is_not_tested_before_an_answer(self):
        ctx = {'scan_history_id': self.a['scan'].id, 'domain_id': self.domain.id}
        host = self.a['sub']
        ip = Subdomain.objects.create(name='203.0.113.9', scan_history=self.a['scan'], target_domain=self.domain)

        def saved(**more):
            EndPoint.objects.filter(http_url__contains='203.0.113.9').delete()
            return bool(save_endpoint('http://203.0.113.9:8080', ctx={**ctx, **more}, subdomain=host)[0])
        self.assertFalse(saved())
        self.assertTrue(saved(subdomain_id=ip.id))  # a person asked for this very address
        self.assertFalse(saved(subdomain_id=host.id))
        leads.sync(self.project)
        row = Lead.objects.get(project=self.project, name=ip.name)
        for answer, tested in (('provider', False), ('not_ours', False), ('ours', True), ('waiting', False)):
            self.answer(answer, row)
            self.assertEqual(saved(), tested, answer)
        AssetNote.objects.update_or_create(project=self.project, name=ip.name, defaults={'state': APPROVED})
        self.assertTrue(saved())
        self.assertTrue(save_endpoint(f'https://{host.name}:8443', ctx=ctx, subdomain=host)[0])


class RhythmTests(Front):
    def setUp(self):
        super().setUp()
        self.engine_all = EngineType.objects.create(engine_name='ASM - Monitoring (fast)', yaml_configuration='subdomain_discovery: {}', default_engine=True)

    def mine(self):
        return sorted((t for t in data.planned(self.project) if t.description == actions.RHYTHM), key=lambda t: t.domain.name)

    def test_nothing_starts_without_a_choice(self):
        self.assertEqual(self.mine(), [])
        self.assertContains(self.c.get(self.url('rhythm')), 'value="hand" checked')
        self.post('domains', do='add', names='beta-two.example')
        self.assertEqual(self.mine(), [])

    def test_every_week_one_domain_after_the_other(self):
        for name in ('b.example', 'c.example', 'd.example'):
            Domain.objects.create(name=name, project=self.project)
        self.post('rhythm', pace='week', day='0', hour='23')
        tasks = self.mine()
        self.assertEqual([(t.crontab.day_of_week, t.crontab.hour, t.crontab.minute) for t in tasks], [('0', '23', '0'), ('0', '23', '30'), ('1', '0', '0'), ('1', '0', '30')])
        self.assertTrue(all(json.loads(t.kwargs)['engine_id'] == self.engine_all.id and t.task == 'initiate_scan' for t in tasks))
        page = self.c.get(self.url('rhythm'))
        self.assertContains(page, 'value="week" checked')
        self.assertContains(page, 'value="0" selected')
        self.assertContains(page, 'value="23" selected')
        # A new domain follows, and the choice replaces the former one without touching the other tasks.
        self.post('domains', do='add', names='e.example')
        self.assertEqual(len(self.mine()), 5)
        others = PeriodicTask.objects.exclude(description=actions.RHYTHM).count()
        self.post('rhythm', pace='month', day='1', hour='2')
        self.assertEqual([(t.crontab.day_of_month, t.crontab.day_of_week) for t in self.mine()][0], ('1-7', '1'))
        self.assertContains(self.c.get(self.url('rhythm')), 'Le premier lundi du mois')
        self.post('rhythm', pace='hand')
        self.assertEqual((self.mine(), PeriodicTask.objects.exclude(description=actions.RHYTHM).count()), ([], others))

    def test_bad_choices(self):
        for form in ({'pace': 'day', 'day': '1', 'hour': '2'}, {'pace': 'week', 'day': '9', 'hour': '2'}, {'pace': 'week', 'day': '1', 'hour': '24'}, {'pace': 'week'}, {}):
            self.post('rhythm', **form)
            self.assertEqual(self.mine(), [], form)


class LaunchTests(Front):
    def test_look_at_everything(self):
        engine = EngineType.objects.create(engine_name='ASM - Monitoring (fast)', yaml_configuration='subdomain_discovery: {}', default_engine=True)
        self.assertContains(self.c.get(self.url('scans')), 'Tout regarder')
        with self.tasks() as sent:
            self.post('scans', kind='all', domain=[self.domain.id], how='now')
        self.assertEqual([(name, k['engine_id']) for name, _a, k in sent], [('initiate_scan', engine.id)])

    def test_one_address(self):
        EngineType.objects.create(engine_name='Subscan - Test', yaml_configuration='vulnerability_scan: {}')
        for address in ('', 'nowhere.example', self.b['sub'].name):
            with self.tasks() as sent:
                self.assertRedirects(self.post('scans', kind='one', address=address, test=['vulnerability_scan']), self.url('scans') + '?kind=one', fetch_redirect_response=False)
            self.assertEqual(sent, [])
        with self.tasks():
            answer = self.post('scans', kind='one', address=self.a['sub'].name, test=['vulnerability_scan'])
        self.assertEqual(answer.status_code, 302)

    def test_daily_is_never_proposed(self):
        for page in ('scans', 'rhythm', 'planned'):
            self.assertNotContains(self.c.get(self.url(page)), 'value="day"', msg_prefix=page)
