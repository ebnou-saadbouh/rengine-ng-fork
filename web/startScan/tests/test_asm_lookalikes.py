"""Domains that look like ours: how the names are made, and what the DNS answers change."""
from unittest import mock

from easm.tests.base import EasmCase
from reNgine.asm import lookalikes, resolver
from startScan.models import Lookalike, LookalikeSearch


class LookalikeTests(EasmCase):
    def setUp(self):
        super().setUp()
        self.project, self.domain = self.a['project'], self.a['domain']
        self.domain.name = 'societe.example'
        self.domain.save()
        self.exists = {'s0ciete.example': ('mail', 'site'), 'societe-login.example': ('site',), 'societe.com': ()}
        self.asked = set()
        patcher = mock.patch.object(resolver, 'ask', side_effect=self.answer)
        patcher.start()
        self.addCleanup(patcher.stop)

    def answer(self, name, kind=resolver.A):
        self.asked.add(name)
        if self.exists == 'silent':
            raise resolver.NoAnswer(name)
        if self.exists == 'liar':
            return resolver.Answer(True, ['192.0.2.1'], [])
        found = self.exists.get(name)
        values = [] if found is None else {resolver.NS: ['ns.example'], resolver.MX: ['mx.example'] if 'mail' in found else [],
                                           resolver.A: ['192.0.2.1'] if 'site' in found else []}[kind]
        return resolver.Answer(found is not None, values, [])

    def search(self):
        with mock.patch('reNgine.tasks.search_lookalikes.delay') as later:
            row = lookalikes.ask(self.project, self.admin)
            self.assertEqual(lookalikes.ask(self.project, self.admin), row)  # one at a time
            self.assertEqual(later.call_count, 1)
        lookalikes.search(row.id)
        row.refresh_from_db()
        return row

    def test_variants(self):
        names = lookalikes.variants('societe.example')
        for name, how in {'s0ciete.example': 'same', 'societe.com': 'ending', 'societe-login.example': 'word', 'socite.example': 'missing',
                          'soociete.example': 'double', 'osciete.example': 'swap', 'so-ciete.example': 'hyphen', 'sociere.example': 'near'}.items():
            self.assertEqual(names.get(name), how, name)
        self.assertNotIn('societe.example', names)
        self.assertLessEqual(len(names), lookalikes.MOST)
        self.assertEqual(set(lookalikes.variants('abc.example').values()), {'ending', 'word', 'same'})  # too short to compare letters

    def test_only_what_exists_is_kept(self):
        row = self.search()
        self.assertEqual({(x.name, x.mail, x.site) for x in Lookalike.objects.all()},
                         {('s0ciete.example', True, True), ('societe-login.example', False, True), ('societe.com', False, False)})
        self.assertEqual((row.problem, row.silent), ('', 0))
        self.assertGreater(row.asked, 100)
        self.assertNotIn('societe.example', self.asked)

    def test_an_answer_stays(self):
        self.search()
        Lookalike.objects.filter(name='societe.com').update(answer='harmless')
        self.exists = {'s0ciete.example': ('site',)}
        self.search()
        self.assertEqual({(x.name, x.answer, x.mail) for x in Lookalike.objects.all()}, {('s0ciete.example', '', False), ('societe.com', 'harmless', False)})

    def test_a_network_that_says_nothing_or_lies(self):
        self.exists = 'silent'
        row = self.search()
        self.assertEqual((row.problem, row.asked), ('silent', 60))  # it does not insist
        self.exists = 'liar'
        self.assertEqual((self.search().problem, Lookalike.objects.count()), ('liar', 0))

    def test_the_page(self):
        c = self.login(self.admin)
        self.assertContains(c.get(self.url('lookalikes')), 'Chercher maintenant')
        with mock.patch('reNgine.tasks.search_lookalikes.delay'):
            c.post(self.url('lookalikes'), {'do': 'search'})
        self.assertContains(c.get(self.url('lookalikes')), 'Recherche en cours')
        self.assertEqual(c.get(self.url('lookalikes_state')).json()['state'], 'busy')
        lookalikes.search(LookalikeSearch.objects.get().id)
        self.assertContains(c.get(self.url('lookalikes')), 'Peut recevoir des e-mails')
        row = Lookalike.objects.get(name='s0ciete.example')
        c.post(self.url('lookalikes'), {'one': f'{row.id}:bad'})
        self.assertContains(c.get(self.url('lookalikes') + '?view=bad'), '<pre id="suspects" class="code">s0ciete.example</pre>')
        self.assertEqual(self.login(self.member_b).get(self.url('lookalikes')).status_code, 404)
        reader = self.login(self.auditor)
        self.assertNotContains(reader.get(self.url('lookalikes')), 'value="search"')
        reader.post(self.url('lookalikes'), {'one': f'{row.id}:harmless'})
        row.refresh_from_db()
        self.assertEqual((row.answer, row.answered_by_name), ('bad', self.admin.username))
        foreign = Lookalike.objects.create(project=self.b['project'], name='x.example', root='y.example', how='same')
        c.post(self.url('lookalikes'), {'one': f'{foreign.id}:bad'})
        foreign.refresh_from_db()
        self.assertEqual(foreign.answer, '')
