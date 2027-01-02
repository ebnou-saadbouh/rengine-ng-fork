"""What the DNS says about our names: e-mail protection and abandoned names. The DNS is a
dictionary here; the client itself is tested on messages made by another library."""
import json
import struct
from io import StringIO
from unittest import mock

from django.core.management import call_command
from django.utils import timezone

from easm.tests.base import EasmCase
from reNgine.asm import exposures, names, resolver
from startScan.models import Asset, DnsFact, Exposure

TXT, MX, A, SOA = resolver.TXT, resolver.MX, resolver.A, resolver.SOA


class ResolverTests(EasmCase):
    # a.b.example is an alias of x.b.example, which is 203.0.113.5 (built with dnspython).
    RAW = bytes.fromhex('00078100000100020000000001610162076578616d706c650000010001c00c000500010000003c00040178c00ec029000100010000003c0004cb007105')

    def test_an_answer_is_read(self):
        asked = resolver._question('A.b.example', A, 7)[1]
        self.assertEqual(resolver._read(self.RAW, asked, 7, A), resolver.Answer(True, ['203.0.113.5'], ['x.b.example']))

    def test_what_is_not_an_answer(self):
        asked = resolver._question('a.b.example', A, 7)[1]
        for raw, number in ((self.RAW, 8), (self.RAW.replace(b'\x01b\x07', b'\x01c\x07'), 7), (self.RAW[:40], 7)):
            with self.assertRaises((ValueError, IndexError, struct.error)):
                resolver._read(raw, asked, number, A)
        refused = bytearray(self.RAW)
        refused[3] |= 2  # SERVFAIL
        with self.assertRaises(resolver.NoAnswer):
            resolver._read(bytes(refused), asked, 7, A)
        loop = bytearray(self.RAW)
        loop[31:33] = b'\xc0\x1f'  # a name that points to itself
        with self.assertRaises(ValueError):
            resolver._name(bytes(loop), 31)

    def test_silence_is_not_an_absence(self):
        with mock.patch.object(resolver, 'servers', return_value=['127.0.0.1']), mock.patch.object(resolver, '_by_udp', side_effect=TimeoutError('timed out')):
            with self.assertRaises(resolver.NoAnswer):
                resolver.ask('a.example')
        with self.assertRaises(ValueError):
            resolver.ask('a..example')


class NamesTests(EasmCase):
    def setUp(self):
        super().setUp()
        self.domain = self.a['domain']
        self.root = names.registered(self.domain.name)
        self.zone, self.asked = {}, []
        for target in ('ask',):
            patcher = mock.patch.object(resolver, target, side_effect=self.answer)
            patcher.start()
            self.addCleanup(patcher.stop)

    def answer(self, name, kind=A):
        self.asked.append((name, kind))
        found = self.zone.get((name, kind), self.zone.get((name, '*'), ([], [])))
        if found == 'silent':
            raise resolver.NoAnswer(name)
        values, alias = found if isinstance(found, tuple) else (found, [])
        return resolver.Answer((name, kind) in self.zone and found != ([], alias), values, alias)

    def email(self, spf, dmarc, mx=('mail.example',)):
        self.zone = {(self.root, TXT): ['other=1', *spf], (f'_dmarc.{self.root}', TXT): list(dmarc), (self.root, MX): list(mx)}
        return names.email_facts(self.root)

    def test_email_rules(self):
        good = 'v=DMARC1; p=reject'
        for spf, dmarc, wanted in (
                (['v=spf1 -all'], [good], ''), (['v=spf1 ip4:203.0.113.1 ~all'], ['v=DMARC1;p=quarantine; pct=100'], ''),
                (['v=spf1 redirect=_spf.example'], [good], ''), (['v=spf1 +all'], [good], 'spf_open'), (['V=SPF1 include:a.example ALL'], [good], 'spf_open'),
                (['v=spf1 ?all'], [good], 'spf_weak'), (['v=spf1 ip4:203.0.113.1'], [good], 'spf_weak'), ([], [good], 'no_spf'),
                (['v=spf1 -all', 'v=spf1 ~all'], [good], 'spf_many'), (['v=spf1 -all'], [], 'no_dmarc'), (['v=spf1 -all'], [good, good], 'no_dmarc'),
                (['v=spf1 -all'], ['v=DMARC1; p=none; sp=reject'], 'dmarc_none'), (['v=spf10 -all'], [good], 'no_spf')):
            with self.subTest(spf=spf, dmarc=dmarc):
                self.assertEqual(self.email(spf, dmarc)[0], wanted)
        problem, facts = self.email([], [], ())
        self.assertEqual((problem, facts['problems'], facts['mx']), ('no_dmarc', ['no_dmarc', 'no_spf'], []))

    def test_a_domain_that_does_not_exist_is_not_accused(self):
        self.zone = {}
        with self.assertRaises(resolver.NoAnswer):
            names.email_facts(self.root)
        self.assertEqual(names.look(self.domain, kinds=('email',)), {})

    def test_abandoned_names(self):
        self.zone = {('ok.x.example', A): ['203.0.113.1'], ('gone.x.example', A): ([], []),
                     ('shop.x.example', A): ([], ['old-shop.azurewebsites.net']), ('blog.x.example', A): ([], ['blog.free-name.example']),
                     ('docs.x.example', A): ([], ['docs.partner.example']), ('partner.example', SOA): ['ns.example'], ('free-name.example', SOA): ([], [])}
        found = {n: names.abandoned_facts(n)[0] for n in ('ok.x.example', 'gone.x.example', 'shop.x.example', 'blog.x.example', 'docs.x.example')}
        self.assertEqual(found, {'ok.x.example': '', 'gone.x.example': '', 'shop.x.example': 'claimable', 'blog.x.example': 'unregistered', 'docs.x.example': 'dead_end'})

    def row(self, kind='email'):
        return Exposure.objects.get(domain=self.domain, kind=kind)

    def look(self, **options):
        found = names.look(self.domain, **options)
        exposures.sync_domain(self.domain)
        return found

    def test_the_register_follows_the_dns(self):
        self.email(['v=spf1 -all'], ['v=DMARC1; p=none'])
        self.look()
        self.assertEqual((self.row().problem, self.row().status), ('dmarc_none', 'open'))
        exposures.decide(self.row(), 'intended', self.admin, 'on observe')
        self.zone[(self.root, TXT)] = 'silent'
        self.assertEqual(self.look(), {})
        self.assertEqual(self.row().status, 'open')  # no answer closes nothing
        self.email(['v=spf1 -all'], [])
        self.look()  # worse: the decision was about something else
        self.assertEqual((self.row().problem, self.row().disposition), ('no_dmarc', 'remediate'))
        self.email(['v=spf1 -all'], ['v=DMARC1; p=reject'])
        self.look()
        self.assertEqual(self.row().status, 'fixed')
        self.email(['v=spf1 +all'], ['v=DMARC1; p=reject'])
        self.look()
        self.assertEqual((self.row().status, self.row().problem), ('reappeared', 'spf_open'))

    def test_recheck_of_one_name(self):
        name = f'shop.{self.root}'
        Asset.objects.create(domain=self.domain, name=name, first_seen=timezone.now())
        self.zone = {(name, A): ([], ['old.azurewebsites.net'])}
        self.look(kinds=('abandoned',))
        self.assertEqual(self.row('abandoned').problem, 'claimable')
        self.asked.clear()
        self.assertEqual(exposures.recheck(self.row('abandoned')), 'present')
        self.assertEqual({n for n, _k in self.asked}, {name})
        self.zone[(name, A)] = 'silent'
        self.assertEqual(exposures.recheck(self.row('abandoned')), 'silent')
        self.assertTrue(self.row('abandoned').active)
        self.zone[(name, A)] = ([], [])  # removed from the DNS
        self.assertEqual(exposures.recheck(self.row('abandoned')), 'absent')
        self.assertEqual(self.row('abandoned').status, 'fixed')

    def test_one_target_watches_the_shared_domain(self):
        from targetApp.models import Domain
        second = Domain.objects.create(name=f'www.{self.root}', project=self.a['project'])
        self.domain.name = self.root
        self.domain.save()
        self.assertEqual((names._mail_root(self.domain), names._mail_root(second)), (self.root, ''))
        ip = Domain.objects.create(name='203.0.113.9', project=self.a['project'])
        self.assertEqual(names.look(ip), {})

    def test_the_pages(self):
        self.email(['v=spf1 ?all'], [], ())
        self.look()
        c = self.login(self.admin)
        self.assertContains(c.get(self.url('expositions') + '?kind=email'), 'Aucune règle DMARC')
        page = c.get(self.url('exposition', self.row().id))
        for text in ('v=spf1 ?all', 'SPF sans règle de refus', 'Publier une règle DMARC'):
            self.assertContains(page, text)

    def test_the_export(self):
        self.email([], [])
        self.look()
        c = self.login(self.admin)
        answer = json.loads(c.get(self.url('data_file')).content)
        self.assertEqual((answer['format'], answer['version'], answer['project']), ('easm-export', 1, 'proj-a'))
        row = next(x for x in answer['exposures'] if x['kind'] == 'email')
        self.assertEqual((row['id'], row['to_handle'], row['problem']), (f'exposure-{self.row().id}', True, 'no_dmarc'))
        finding = next(x for x in answer['findings'] if x['id'] == f"finding-{self.a['lifecycle'].id}")
        self.assertEqual((finding['host'], finding['port'], finding['severity']), (self.a['sub'].name, 443, 'critical'))
        self.assertNotIn(self.b['sub'].name, json.dumps(answer))
        out = StringIO()
        call_command('easm_export', 'proj-a', stdout=out)
        self.assertEqual(len(json.loads(out.getvalue())['findings']), len(answer['findings']))


class AfterScanTests(EasmCase):
    def test_nothing_is_written_when_the_dns_is_closed(self):
        with mock.patch.object(resolver, 'servers', return_value=['127.0.0.1']), mock.patch.object(resolver, '_by_udp', side_effect=OSError('closed')):
            self.assertEqual(names.look(self.a['domain']), {})
        self.assertFalse(DnsFact.objects.exists())
