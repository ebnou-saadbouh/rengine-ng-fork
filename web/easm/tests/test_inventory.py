"""Inventory that outlives the scans, exposures, and names to examine (fictitious data)."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from easm import data
from easm.tests.base import EasmCase
from reNgine.asm import exposures, inventory, leads
from reNgine.definitions import ABORTED_TASK, SUCCESS_TASK
from startScan.models import (
    Asset, AssetPort, Certificate, Exposure, IpAddress, Lead, Port, ScanHistory, Subdomain)
from targetApp.models import DomainInfo, RelatedDomain

DAY = timedelta(days=1)


class Base(EasmCase):
    def setUp(self):
        super().setUp()
        self.domain, self.project, self.now = self.a['domain'], self.a['project'], timezone.now()

    def scan(self, *names, days=0, status=SUCCESS_TASK, http=200):
        when = self.now - days * DAY
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=when, scan_status=status,
                                          tasks=['http_crawl'], results_dir='/nonexistent/x')
        for name in names:
            Subdomain.objects.create(name=name, scan_history=scan, target_domain=self.domain, http_status=http, discovered_date=when)
        if status != ABORTED_TASK:
            inventory.remember(scan.id)
        return scan

    def host(self, name):
        return data.hosts(self.project).filter(name=name).first()


class InventoryTests(Base):
    def test_deleting_every_scan_keeps_the_addresses_and_their_dates(self):
        old, new = self.scan('shop.alpha.example', days=90), self.scan('shop.alpha.example', days=5)
        old.delete()
        self.assertEqual(self.host('shop.alpha.example').scan_history_id, new.id)
        self.c.post(self.url('scan_delete', new.id))
        host = self.host('shop.alpha.example')
        self.assertIsNone(host.scan_history_id)
        self.assertEqual((self.now - host.first).days, 90)
        self.assertEqual((self.now - host.answered).days, 5)
        self.assertEqual(self.c.get(self.url('asset', host.id)).status_code, 200)
        self.assertContains(self.c.get(self.url('assets')), 'shop.alpha.example')

    def test_deleting_all_scans_at_once_keeps_one_row_per_address(self):
        for days in (30, 20, 10):
            self.scan('shop.alpha.example', 'mail.alpha.example', days=days)
        ScanHistory.objects.filter(domain=self.domain).delete()
        rows = Subdomain.objects.filter(target_domain=self.domain)
        self.assertEqual(sorted(rows.values_list('name', flat=True)), ['mail.alpha.example', 'shop.alpha.example', 'www.alpha.example'])
        self.assertEqual(set(rows.values_list('scan_history', flat=True)), {None})
        self.assertEqual({(self.now - r.discovered_date).days for r in rows if r.discovered_date}, {10})

    def test_a_stopped_scan_leaves_nothing_once_deleted(self):
        self.scan('only-there.alpha.example', status=ABORTED_TASK).delete()
        self.assertFalse(Subdomain.objects.filter(name='only-there.alpha.example').exists())
        self.assertFalse(Asset.objects.filter(name='only-there.alpha.example').exists())

    def test_deleting_a_domain_still_deletes_everything(self):
        self.scan('shop.alpha.example')
        self.domain.delete()
        self.assertFalse(Subdomain.objects.filter(name__endswith='alpha.example').exists())
        self.assertFalse(Asset.objects.filter(name__endswith='alpha.example').exists())

    def test_deleting_the_account_of_a_person_keeps_their_scans(self):
        self.a['scan'].initiated_by = self.pentester
        self.a['scan'].save()
        self.pentester.delete()
        self.assertTrue(ScanHistory.objects.filter(pk=self.a['scan'].pk, initiated_by=None).exists())

    def test_a_removed_address_leaves_no_trace(self):
        self.scan('shop.alpha.example')
        host = self.host('shop.alpha.example')
        self.login(self.admin).post(self.url('asset_forget', host.id))
        self.assertIsNone(self.host('shop.alpha.example'))
        self.assertFalse(Asset.objects.filter(name='shop.alpha.example').exists())

    def test_addresses_below_our_domain_need_no_answer_an_ip_does(self):
        self.scan('shop.alpha.example', '203.0.113.9')
        self.assertEqual(self.host('shop.alpha.example').review, 'approved')
        self.assertEqual(self.host('203.0.113.9').review, 'candidate')

    def test_the_two_asm_engines_receive_the_known_addresses(self):
        from reNgine.asm.monitoring import adds_inventory
        names = {'ASM - Monitoring (fast)': True, 'ASM - Monitoring (inventory)': True, 'Scan - Active (common ports)': False}
        for name, expected in names.items():
            self.assertEqual(adds_inventory(mock.Mock(engine_name=name)), expected)


class PortTests(Base):
    IP = '203.0.113.20'

    def setUp(self):
        super().setUp()
        self.scan('srv.alpha.example')
        self.ip = IpAddress.objects.create(address=self.IP)
        Subdomain.objects.get(name='srv.alpha.example').ip_addresses.add(self.ip)
        self.record({443, 3389})

    def record(self, ports, answers=None):
        for n in ports:
            Port.objects.get_or_create(ip_address=self.ip, number=n)
        with mock.patch.object(inventory, 'look', side_effect=lambda ip, n: (answers or {}).get(n, 'silent')) as look:
            inventory.record_ports(self.domain, ['srv.alpha.example'], {('srv.alpha.example', self.IP): set(ports)} if ports else {})
        return look

    def row(self, number=3389):
        return AssetPort.objects.get(asset__name='srv.alpha.example', number=number)

    def test_a_port_that_the_scan_missed_is_looked_at_before_anything_is_said(self):
        self.record({443}, {3389: 'open'})
        self.assertIsNone(self.row().closed_at)
        self.record({443}, {3389: 'refused'})
        self.assertIsNotNone(self.row().closed_at)
        self.assertEqual([p.number for p in data.ports_of(self.host('srv.alpha.example'))], [443])

    def test_a_silent_server_is_not_a_closed_port(self):
        self.ip2 = IpAddress.objects.create(address='203.0.113.21')
        with mock.patch.object(inventory, 'look', return_value='silent'):  # another server of ours answers
            inventory.record_ports(self.domain, ['srv.alpha.example'], {('other.alpha.example', '203.0.113.21'): {80}})
        self.assertEqual((self.row().closed_at, self.row().missed), (None, 1))
        AssetPort.objects.update(missed=2, missed_since=self.now - 2 * DAY)
        with mock.patch.object(inventory, 'look', return_value='silent'):
            inventory.record_ports(self.domain, ['srv.alpha.example'], {('other.alpha.example', '203.0.113.21'): {80}})
        self.assertIsNotNone(self.row().closed_at)

    def test_no_answer_anywhere_says_nothing(self):
        self.assertEqual(self.record(set()).call_count, 0)
        self.assertEqual((self.row().closed_at, self.row().missed), (None, 0))

    def test_a_name_that_moved_is_not_followed_to_its_old_server(self):
        with mock.patch.object(inventory, 'look') as look:
            inventory.record_ports(self.domain, ['srv.alpha.example'], {('srv.alpha.example', '203.0.113.99'): {443}})
        self.assertEqual(look.call_count, 0)
        self.assertIsNotNone(self.row().closed_at)

    # exposures ------------------------------------------------------------

    def exposure(self):
        return Exposure.objects.get(kind='service', domain=self.domain)

    def test_a_sensitive_service_opens_closes_and_comes_back(self):
        exposures.sync_domain(self.domain)
        x = self.exposure()
        self.assertEqual((x.host, x.port, x.status, x.disposition), ('srv.alpha.example', 3389, 'open', 'remediate'))
        self.record({443}, {3389: 'refused'})
        exposures.sync_domain(self.domain)
        self.assertEqual(self.exposure().status, 'fixed')
        exposures.sync_domain(self.domain)  # twice changes nothing
        self.record({443, 3389})
        exposures.sync_domain(self.domain)
        x = self.exposure()
        self.assertEqual(x.status, 'reappeared')
        self.assertEqual([e.kind for e in x.events.all()], ['seen', 'closed', 'back'])

    def test_two_names_on_one_server_make_one_line(self):
        self.scan('srv.alpha.example', 'old.srv.alpha.example')
        inventory.record_ports(self.domain, ['old.srv.alpha.example'], {('old.srv.alpha.example', self.IP): {3389}, ('srv.alpha.example', self.IP): {3389, 443}})
        exposures.sync_domain(self.domain)
        self.assertEqual(self.exposure().facts['hosts'], ['old.srv.alpha.example', 'srv.alpha.example'])

    def test_recheck_by_a_person(self):
        exposures.sync_domain(self.domain)
        for answers, expected, status in (({3389: 'open'}, 'present', 'open'), ({}, 'silent', 'open'), ({443: 'open'}, 'absent', 'fixed')):
            with mock.patch.object(inventory, 'look', side_effect=lambda ip, n: answers.get(n, 'silent')), \
                    mock.patch('reNgine.asm.recheck._own_connection_works', return_value=True):
                self.assertEqual(exposures.recheck(self.exposure(), self.pentester), expected)
            self.assertEqual(self.exposure().status, status)

    def test_recheck_without_our_own_connection_says_nothing(self):
        exposures.sync_domain(self.domain)
        with mock.patch.object(inventory, 'look', return_value='silent'), mock.patch('reNgine.asm.recheck._own_connection_works', return_value=False):
            self.assertEqual(exposures.recheck(self.exposure()), 'offline')
        self.assertEqual(self.row().missed, 0)

    def test_recheck_out_of_scope_sends_nothing(self):
        exposures.sync_domain(self.domain)
        with mock.patch.object(inventory, 'look') as look, mock.patch('reNgine.asm.scope.is_host_allowed', return_value=(False, 'x')):
            self.assertEqual(exposures.recheck(self.exposure()), 'refused')
        self.assertEqual(look.call_count, 0)

    def test_intended_is_asked_again_on_its_date(self):
        exposures.sync_domain(self.domain)
        exposures.decide(self.exposure(), 'intended', self.pentester, 'VPN', timezone.localdate() + 10 * DAY)
        exposures.sync_domain(self.domain)
        self.assertEqual(self.exposure().disposition, 'intended')
        Exposure.objects.update(review_date=timezone.localdate())
        exposures.sync_domain(self.domain)
        self.assertEqual(self.exposure().disposition, 'remediate')
        self.assertEqual(self.exposure().events.last().kind, 'due')


class CertificateTests(Base):
    def certificate(self, left, mark='a', **more):
        host = self.host('www.alpha.example')
        return Certificate.objects.update_or_create(subdomain_id=host.id, port=443, defaults={
            'not_after': timezone.now() + left * DAY, 'fingerprint': mark * 64, 'subject': 'www.alpha.example', 'seen_at': timezone.now(), **more})[0]

    def get(self, mark='a'):
        return Exposure.objects.filter(key=f'certificate|{mark * 64}').first()

    def test_from_soon_to_expired_then_renewed(self):
        c = self.certificate(20)
        exposures.sync_domain(self.domain)
        self.assertEqual(self.get().problem, 'expiring')
        exposures.decide(self.get(), 'intended', self.pentester, 'old site')
        Certificate.objects.filter(pk=c.pk).update(not_after=timezone.now() - DAY)
        exposures.sync_domain(self.domain)
        x = self.get()
        self.assertEqual((x.problem, x.disposition), ('expired', 'remediate'))  # worse than what was accepted
        self.certificate(300, 'b')
        exposures.sync_domain(self.domain)
        self.assertEqual((self.get().status, self.get('b')), ('fixed', None))

    def test_left_to_expire_stays_left_to_expire(self):
        c = self.certificate(20)
        exposures.sync_domain(self.domain)
        exposures.decide(self.get(), 'let_expire', self.pentester)
        Certificate.objects.filter(pk=c.pk).update(not_after=timezone.now() - DAY)
        exposures.sync_domain(self.domain)
        self.assertEqual(self.get().disposition, 'let_expire')

    def test_a_good_certificate_is_not_an_exposure(self):
        self.certificate(200)
        exposures.sync_domain(self.domain)
        self.assertFalse(Exposure.objects.filter(kind='certificate').exists())

    def test_an_older_scan_does_not_open_it_again(self):
        self.certificate(-3)
        exposures.sync_domain(self.domain)
        exposures.confirm(self.get(), self.pentester, 'renewed')
        exposures.sync_domain(self.domain)
        self.assertEqual(self.get().status, 'fixed')

    def test_recheck_reads_the_new_certificate(self):
        self.certificate(5)
        exposures.sync_domain(self.domain)
        tls = {'host': 'www.alpha.example', 'port': 443, 'not_after': (timezone.now() + 90 * DAY).isoformat(), 'subject_cn': 'www.alpha.example',
               'fingerprint_hash': {'sha256': 'c' * 64}}
        with mock.patch.object(exposures, 'read_certificate', return_value=None):
            self.assertEqual(exposures.recheck(self.get()), 'silent')
        with mock.patch.object(exposures, 'read_certificate', return_value=tls):
            self.assertEqual(exposures.recheck(self.get()), 'absent')
        self.assertEqual(self.get().status, 'fixed')


class DomainTests(Base):
    def test_registration_that_ends_then_is_renewed(self):
        info = DomainInfo.objects.create(expires=self.now + 20 * DAY)
        self.domain.domain_info = info
        self.domain.save()
        exposures.sync(self.project)
        x = Exposure.objects.get(kind='domain')
        self.assertEqual((x.problem, x.host), ('expiring', 'alpha.example'))
        DomainInfo.objects.filter(pk=info.pk).update(expires=self.now + 385 * DAY)
        exposures.sync(self.project)
        x.refresh_from_db()
        self.assertEqual(x.status, 'fixed')


class LeadTests(Base):
    def setUp(self):
        super().setUp()
        Certificate.objects.create(subdomain=self.a['sub'], not_after=self.now + 90 * DAY, fingerprint='a' * 64,
                                   names=['www.alpha.example', '*.promo-alpha.example', 'alpha.example'])

    def names(self, **where):
        return sorted(Lead.objects.filter(project=self.project, **where).values_list('name', flat=True))

    def test_a_name_in_our_certificate_is_a_question_not_an_asset(self):
        info = DomainInfo.objects.create()
        info.related_domains.add(RelatedDomain.objects.create(name='alpha-jobs.example'))
        self.domain.domain_info = info
        self.domain.save()
        self.assertEqual(sorted(leads.sync(self.project)), ['alpha-jobs.example', 'promo-alpha.example'])
        self.assertEqual(leads.sync(self.project), [])
        self.assertEqual(Lead.objects.get(name='promo-alpha.example').strength, 3)
        self.assertFalse(Subdomain.objects.filter(name__contains='promo').exists())

    def test_the_answer_stays(self):
        leads.sync(self.project)
        leads.reply(Lead.objects.get(name='promo-alpha.example'), 'not_ours', self.pentester)
        leads.sync(self.project)
        self.assertEqual(self.names(answer='not_ours'), ['promo-alpha.example'])
        Certificate.objects.all().delete()
        leads.sync(self.project)
        self.assertEqual(self.names(), ['promo-alpha.example'])

    def test_registered_name(self):
        for name, expected in (('www.a.example.co.uk', 'example.co.uk'), ('*.shop.example.com', 'example.com'), ('www.alpha.example', 'alpha.example'), ('203.0.113.9', ''), ('x', '')):
            self.assertEqual(leads.registered(name), expected)
