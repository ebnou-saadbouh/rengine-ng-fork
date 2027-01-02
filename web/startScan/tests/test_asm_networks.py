"""The IP ranges of the company: fake registries, fictitious names and addresses."""
from datetime import timedelta
from ipaddress import ip_address
from unittest import mock

import requests
from django.core.cache import cache
from django.utils import timezone

from easm.models import AssetNote
from easm.tests.base import EasmCase
from reNgine.asm import leads, networks, scope
from startScan.models import IpAddress, Lead, Network, NetworkSearch, ScopePolicy, ScopeRule
from targetApp.models import Domain, Organization

RDAP = 'https://rdap.registry.example/rdap'


def organisation(name, handle='ORG-A1', **more):
    return {'objectClassName': 'entity', 'handle': handle, 'roles': ['registrant'],
            'vcardArray': ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', name], ['kind', {}, 'text', 'org']]], **more}


PERSON = {'objectClassName': 'entity', 'handle': 'XX1', 'roles': ['registrant', 'technical'],
          'vcardArray': ['vcard', [['fn', {}, 'text', 'Alpha Martin'], ['kind', {}, 'text', 'individual'], ['email', {}, 'text', 'x@mail.example']]]}


def network(first, last, name, *entities, lines=()):
    return {'objectClassName': 'ip network', 'startAddress': first, 'endAddress': last, 'name': name, 'country': 'ZZ',
            'entities': list(entities), 'remarks': [{'description': list(lines)}] if lines else []}


class NetworkTests(EasmCase):
    """Project A is « alpha.example », behind 198.51.100.x and 192.0.2.10."""

    def setUp(self):
        super().setUp()
        cache.clear()
        self.ip = self.a['ip'].address  # 198.51.100.x
        self.asked = []
        self.book = {
            f'{RDAP}/ip/{self.ip}': network('198.51.100.0', '198.51.100.127', 'ALPHA-NET', organisation('Alpha SA'), PERSON, lines=['Alpha SA', 'write to noc@alpha.example']),
            f'{RDAP}/ip/192.0.2.10': network('192.0.2.0', '192.0.2.255', 'HOSTER-7', organisation('Grand Hébergeur SARL', 'ORG-H')),
            f'{RDAP}/entity/ORG-A1': organisation('Alpha SA', networks=[network('198.51.100.0', '198.51.100.127', 'ALPHA-NET'), network('203.0.113.0', '203.0.113.63', 'ALPHA-DR')]),
            'network-info': {'data': {'asns': ['64500'], 'prefix': '198.51.100.0/24'}},
            'as-overview': {'data': {'holder': 'HOSTER-AS Grand Hébergeur SARL'}},
            'announced-prefixes': {'data': {'prefixes': []}}}
        for patch in (mock.patch('reNgine.asm.networks.requests.get', side_effect=self.answer), mock.patch.object(networks, 'public', lambda ip: not ip.is_loopback)):
            patch.start()
            self.addCleanup(patch.stop)

    def answer(self, url, params=None, **options):
        self.asked.append((url, dict(params or {})))
        if url.startswith('https://data.iana.org/'):
            page = {'services': [[['0.0.0.0/0'], ['http://plain.example/', 'https://wide.example/']],
                                 [['198.51.0.0/16', '192.0.0.0/8', '203.0.113.0/24'], ['http://rdap.registry.example/rdap/', f'{RDAP}/']]]}
        else:
            page = self.book.get(url.split('/data/')[1].split('/')[0] if 'stat.ripe.net' in url else url)
        if isinstance(page, Exception):
            raise page
        return mock.Mock(status_code=200 if page else 404, url=url, json=lambda: dict(page), raise_for_status=lambda: None)

    def look(self, d=None):
        row = NetworkSearch.objects.create(project=(d or self.a)['project'])
        networks.look(row.id)
        row.refresh_from_db()
        return row

    def ranges(self, d=None, **more):
        return {x.name: x for x in Lead.objects.filter(project=(d or self.a)['project'], kind='range', **more)}

    # ---------------------------------------------------------------- registries

    def test_range_of_a_name_like_ours_is_a_question(self):
        row = self.look()
        self.assertEqual((row.asked, row.silent, row.problem), (2, 0, ''))
        self.assertIsNotNone(row.done_at)
        found = self.ranges()
        self.assertEqual(set(found), {'198.51.100.0/25', '203.0.113.0/26'}, 'the one of the hoster is not ours')
        strong = found['198.51.100.0/25']
        self.assertEqual((strong.strength, strong.answer), (3, 'waiting'))
        self.assertEqual([r['why'] for r in strong.reasons], ['range', 'range_inside'])
        self.assertEqual((strong.reasons[0]['via'], strong.reasons[1]['via']), ('Alpha SA', self.ip))
        self.assertEqual([(r['why'], r['strength']) for r in found['203.0.113.0/26'].reasons], [('range_owner', 2)])

    def test_people_are_not_kept_and_only_addresses_are_sent(self):
        self.look()
        kept = str(list(Network.objects.values()))
        for private in ('Martin', 'XX1', '@'):
            self.assertNotIn(private, kept)
        sent = str(self.asked)
        for private in ('alpha.example', 'proj-a', 'pentester', 'sysadmin'):
            self.assertNotIn(private, sent)
        self.assertTrue(all(url.startswith('https://') for url, _p in self.asked))

    def test_the_narrowest_registry_is_asked_and_only_once(self):
        self.look()
        self.assertFalse([u for u, _p in self.asked if 'wide.example' in u])
        self.asked.clear()
        self.look()
        self.assertEqual(self.asked, [], 'everything is known for 30 days')
        Network.objects.update(looked_at=timezone.now() - timedelta(days=31))
        self.book[f'{RDAP}/ip/{self.ip}'] = network('198.51.100.0', '198.51.100.63' if ip_address(self.ip) <= ip_address('198.51.100.63') else '198.51.100.127', 'SOLD', organisation('Autre Maison'))
        self.look()
        self.assertEqual(self.ranges(), {}, 'the range went to somebody else, and nobody had answered')

    def test_silence_says_nothing(self):
        self.look()
        before = list(Network.objects.order_by('id').values())
        Network.objects.update(looked_at=timezone.now() - timedelta(days=31))
        self.book = {k: requests.ConnectionError('closed') for k in self.book}
        row = self.look()
        self.assertEqual((row.asked, row.silent, row.problem), (2, 2, 'silent'))
        self.assertEqual([x['owner'] for x in before], list(Network.objects.order_by('id').values_list('owner', flat=True)))
        self.assertEqual(len(self.ranges()), 2)

    def test_a_redirection_is_followed_to_the_card_of_the_owner(self):
        """The owner's card is asked to the registry that answered, not to the first one."""
        real, other = self.answer, 'https://other.example/rdap'
        self.book[f'{other}/entity/ORG-A1'] = self.book.pop(f'{RDAP}/entity/ORG-A1')

        def moved(url, **options):
            page = real(url, **options)
            page.url = url.replace(RDAP, other) if f'/ip/{self.ip}' in url else url
            return page
        with mock.patch('reNgine.asm.networks.requests.get', side_effect=moved):
            self.look()
        self.assertIn('203.0.113.0/26', self.ranges())

    def test_ranges_announced_by_our_own_network(self):
        self.book['as-overview'] = {'data': {'holder': 'ALPHA-AS Alpha SA'}}
        self.book['announced-prefixes'] = {'data': {'prefixes': [{'prefix': '198.51.100.0/24'}, {'prefix': '203.0.113.0/24'}, {'prefix': '203.0.0.0/8'}, {'prefix': 'x'}]}}
        self.look()
        found = self.ranges()
        self.assertEqual(set(found), {'198.51.100.0/25', '198.51.100.0/24', '203.0.113.0/24'}, 'a /8 is not ours, and the /26 is inside the /24')
        self.assertEqual(found['203.0.113.0/24'].reasons[0]['via'], 'AS64500 (ALPHA-AS Alpha SA)')

    def test_several_addresses_in_a_small_range(self):
        for n in (20, 21):
            self.a['sub'].ip_addresses.add(IpAddress.objects.create(address=f'192.0.2.{n}'))
        self.look()
        self.assertNotIn('192.0.2.0/24', self.ranges(), 'the other customers of the hoster are there too')
        Network.objects.all().delete()
        self.book[f'{RDAP}/ip/192.0.2.10'] = network('192.0.2.0', '192.0.2.31', 'CUSTOMER-77', organisation('Grand Hébergeur SARL', 'ORG-H'))
        self.look()
        weak = self.ranges()['192.0.2.0/27']
        self.assertEqual((weak.strength, weak.reasons[0]['why'], weak.reasons[0]['via']), (1, 'range_many', 'Grand Hébergeur SARL'))

    def test_names_that_resemble(self):
        ours = {('alpha',), ('societe', 'exemple'), ('xyz',)}
        for text in ('ALPHA-NET', 'Alpha SA', 'alpha2', 'Société Exemple', 'SOCIETEEXEMPLE-DC', 'XYZ-01'):
            self.assertTrue(networks.resembles([text], ours), text)
        for text in ('Alphabet', 'Exemple Télécom', 'wxyz', 'Grand Hébergeur', ''):
            self.assertFalse(networks.resembles([text], ours), text)

    def test_common_words_name_nobody(self):
        for name in ('bank.example', 'online-services.example', 'ab.example'):
            Domain.objects.create(name=name, project=self.a['project'])
        self.assertEqual(networks.marks(self.a['project']), {('alpha',)})

    # ------------------------------------------------------------------- answers

    def reply(self, name, answer, client=None):
        row = self.ranges()[name]
        return row, self.post('leads', client=client, one=f'{row.id}:{answer}')

    def test_nothing_is_tested_before_the_answer(self):
        self.look()
        domain = self.a['domain'].id
        self.assertTrue(leads.unanswered_ip(self.ip, domain))
        row, response = self.reply('198.51.100.0/25', 'ours')
        self.assertEqual(response.url, self.url('range', row.id), 'the next step is on its page')
        self.assertFalse(leads.unanswered_ip(self.ip, domain))
        self.assertTrue(leads.unanswered_ip(self.ip, self.b['domain'].id), 'the other project did not answer')
        self.reply('198.51.100.0/25', 'waiting')
        self.assertTrue(leads.unanswered_ip(self.ip, domain))

    def test_what_was_said_of_one_address_counts_more(self):
        now = timezone.now()
        Lead.objects.create(project=self.a['project'], name=self.ip, kind='ip', answer='provider', first_seen=now, last_seen=now)
        self.look()
        self.reply('198.51.100.0/25', 'ours')
        self.assertTrue(leads.unanswered_ip(self.ip, self.a['domain'].id))

    def test_the_answer_goes_to_the_addresses_of_the_inventory(self):
        from startScan.models import Subdomain
        Subdomain.objects.create(name=self.ip, scan_history=self.a['scan'], target_domain=self.a['domain']).ip_addresses.add(self.a['ip'])
        self.look()
        self.assertTrue(Lead.objects.filter(project=self.a['project'], kind='ip', name=self.ip).exists())
        self.reply('198.51.100.0/25', 'ours')
        self.assertEqual(AssetNote.objects.get(project=self.a['project'], name=self.ip).state, 'approved')
        self.assertFalse(Lead.objects.filter(project=self.a['project'], kind='ip', name=self.ip).exists(), 'its range answers for it')
        self.assertEqual(leads.refused_names(self.a['project'].id), [])

    def test_range_typed_by_a_person(self):
        response = self.post('leads', do='range', range=' 203.0.113.7/24 ')
        row = self.ranges()['203.0.113.0/24']
        self.assertEqual((response.url, row.answer), (self.url('range', row.id), 'ours'))
        leads.sync(self.a['project'])
        self.assertIn('203.0.113.0/24', self.ranges())
        for wrong in ('10.0.0.0/8', 'alpha.example', '', '127.0.0.0/24'):
            self.post('leads', do='range', range=wrong)
        self.assertEqual(len(self.ranges()), 1)
        self.post('leads', do='range', range='198.51.100.0/24', client=self.login(self.auditor))
        self.assertEqual(len(self.ranges()), 1, 'an auditor only reads')

    # ------------------------------------------------------------------ machines

    def ours(self, name='203.0.113.0/26'):
        now = timezone.now()
        return Lead.objects.create(project=self.a['project'], name=name, kind='range', answer='ours', first_seen=now, last_seen=now)

    def sweep(self, lead, found=None, error=None):
        row = NetworkSearch.objects.create(project=lead.project, lead=lead)
        with mock.patch.object(networks, '_open_ports', side_effect=error or (lambda ips, ports: {k: v for k, v in (found or {}).items() if k in ips})) as tool, \
                mock.patch.object(networks, 'reverse_name', lambda ip: 'vieux.alpha.example'):
            networks.sweep(row.id)
        row.refresh_from_db()
        return row, tool

    def test_machines_of_a_range(self):
        lead = self.ours()
        with self.tasks() as sent:
            self.post('range', lead.id, do='search')
            self.post('range', lead.id, do='search')
        self.assertEqual([name for name, _a, _k in sent], ['sweep_network'], 'one search at a time')
        NetworkSearch.objects.all().delete()
        row, tool = self.sweep(lead, {'203.0.113.9': {443, 3306}, '203.0.113.5': {80}})
        ips, ports = tool.call_args.args
        self.assertEqual((len(ips), ips[0], ips[-1]), (62, '203.0.113.1', '203.0.113.62'))
        self.assertTrue({22, 443, 3306, 3389} <= set(ports))
        self.assertEqual([(m['ip'], m['ports']) for m in row.machines], [('203.0.113.5', [80]), ('203.0.113.9', [443, 3306])])
        page = self.c.get(self.url('range', lead.id)).content.decode()
        for text in ('203.0.113.9', 'vieux.alpha.example', '3306'):
            self.assertIn(text, page)
        self.assertFalse(Domain.objects.filter(name='203.0.113.9').exists(), 'a person decides')
        response = self.post('range', lead.id, do='add', ip=['203.0.113.9', '203.0.113.200'])
        added = Domain.objects.get(name='203.0.113.9')
        self.assertFalse(Domain.objects.filter(name='203.0.113.200').exists(), 'only what the search found')
        self.assertEqual(list(Organization.objects.get(name=lead.name).domains.all()), [added])
        self.assertTrue(response.url.endswith(f'?domain={added.id}'), response.url)

    def test_what_stops_a_search(self):
        for change in ({'answer': 'waiting'}, {'answer': 'provider'}, {'name': '198.51.0.0/16'}, {'name': '2001:db8::/64'}):
            lead = self.ours()
            Lead.objects.filter(pk=lead.pk).update(**change)
            lead.refresh_from_db()
            row, tool = self.sweep(lead)
            self.assertEqual((row.problem, tool.called), ('scope', False), change)
            with self.tasks() as sent:
                self.post('range', lead.id, do='search')
            self.assertEqual(sent, [], change)
            lead.delete()

    def test_scope_covers_ranges(self):
        project, lead = self.a['project'], self.ours()
        ScopePolicy.objects.create(project=project, strict_mode=True)
        row, tool = self.sweep(lead)
        self.assertEqual((row.problem, tool.called), ('scope', False))
        self.post('range', lead.id, do='allow', client=self.login(self.auditor))
        self.assertFalse(ScopeRule.objects.filter(project=project).exists(), 'only who sets the scope may widen it')
        self.post('range', lead.id, do='allow')
        self.assertEqual(ScopeRule.objects.get(project=project).pattern, lead.name)
        self.assertTrue(scope.is_host_allowed(project, '203.0.113.9')[0])
        for outside in ('203.0.113.64', '203.0.113.0/24', 'alpha.example', '2001:db8::1'):
            self.assertFalse(scope.is_host_allowed(project, outside)[0], outside)
        self.assertTrue(self.sweep(lead)[1].called)

    def test_stop_and_failure_keep_what_was_found(self):
        lead = self.ours('198.51.0.0/22')
        row = NetworkSearch.objects.create(project=lead.project, lead=lead)
        calls = []

        def one(ips, ports):
            calls.append(len(ips))
            if len(calls) == 2:
                self.post('range', lead.id, do='stop')
            return {ips[0]: {443}}
        with mock.patch.object(networks, '_open_ports', side_effect=one), mock.patch.object(networks, 'reverse_name', lambda ip: ''):
            networks.sweep(row.id)
        row.refresh_from_db()
        self.assertEqual((calls, len(row.machines), row.asked), ([256, 256], 1, 256))
        self.assertIsNone(networks.running(lead.project, lead))
        row, _tool = self.sweep(lead, error=OSError('naabu is not there'))
        self.assertEqual(row.problem, 'tool')
        self.assertIn('Naabu', self.c.get(self.url('range', lead.id)).content.decode())

    def test_output_of_naabu(self):
        lines = '{"ip":"203.0.113.9","port":443}\nnoise\n{"ip":"203.0.113.9","port":22}\n{"ip":"198.51.100.1","port":80}\n'
        with mock.patch('reNgine.asm.networks.subprocess.run', return_value=mock.Mock(stdout=lines, stderr='', returncode=0)) as run:
            self.assertEqual(networks._open_ports(['203.0.113.9'], [22, 443]), {'203.0.113.9': {22, 443}})
        self.assertIn('22,443', run.call_args.args[0])
        with mock.patch('reNgine.asm.networks.subprocess.run', return_value=mock.Mock(stdout='', stderr='no', returncode=1)), self.assertRaises(OSError):
            networks._open_ports(['203.0.113.9'], [22])

    def test_after_a_scan_in_its_own_task(self):
        with self.tasks() as sent:
            networks.ask(self.a['project'])
            networks.ask(self.a['project'])
        self.assertEqual([name for name, _a, _k in sent], ['look_networks'])
        self.assertIn('data-state="busy"', self.c.get(self.url('leads')).content.decode())
