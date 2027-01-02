"""The figures of the three pages of charts, each one counted by hand here."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone

from easm import data, stats
from easm.tests.base import EasmCase
from reNgine.asm.certificates import save_certificate
from reNgine.definitions import ABORTED_TASK, FAILED_TASK, SUCCESS_TASK
from reNgine.tasks.http import http_crawl
from startScan.models import (
    Certificate, IpAddress, KevCatalog, Port, ScanActivity, ScanHistory, SubScan, Subdomain, VulnerabilityLifecycle)
from targetApp.models import Domain, DomainInfo

NOW = timezone.now()
DAY = timedelta(days=1)


def tls(host, left, port='443', fingerprint='aa', **more):
    return {'host': host, 'port': port, 'not_before': '2026-01-01T00:00:00Z', 'not_after': f'{NOW + left * DAY:%Y-%m-%dT%H:%M:%SZ}',
            'subject_cn': host, 'subject_an': [host], 'issuer_org': ['Test CA'], 'fingerprint_hash': {'sha256': fingerprint}, **more}


class StatsCase(EasmCase):
    def setUp(self):
        super().setUp()
        self.project, self.domain = self.a['project'], self.a['domain']
        ScanHistory.objects.filter(domain=self.domain).delete()

    def scan(self, ago, sites, status=SUCCESS_TASK, tasks=('http_crawl', 'vulnerability_scan'), steps=(('vulnerability_scan', SUCCESS_TASK),)):
        """sites: {name: http status, or ports of an address without a website}"""
        when = NOW - ago * DAY
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engine, start_scan_date=when, scan_status=status, tasks=list(tasks))
        for name, state in steps:
            ScanActivity.objects.create(scan_of=scan, name=name, title=name, time=when, status=state)
        for name, code in sites.items():
            row = Subdomain.objects.create(name=f'{name}.alpha.example', target_domain=self.domain, scan_history=scan,
                                           discovered_date=when, http_status=code if isinstance(code, int) else 0)
            if not isinstance(code, int):
                ip = IpAddress.objects.create(address=f'198.51.100.{row.pk % 250}')
                for number in code:
                    Port.objects.create(ip_address=ip, number=number)
                row.ip_addresses.add(ip)
        return scan

    def names(self, rows):
        return [h.name.split('.')[0] for h in rows]

    def listed(self, query, page='assets'):
        return sorted(self.names(self.c.get(self.url(page) + query).context['page'].object_list))


class ExposureTests(StatsCase):
    def test_appeared_and_gone(self):
        self.scan(40, {'www': 200, 'old': 200, 'lost': 200})
        self.scan(20, {'www': 200, 'old': 0, 'lost': 200, 'new': 200})
        self.scan(3, {'www': 200, 'old': 0, 'lost': 0, 'new': 200, 'fresh': 0})
        for days, came, left in ((7, ['fresh'], ['lost']), (30, ['fresh', 'new'], ['lost', 'old'])):
            found = stats.moves(self.project, days)
            self.assertEqual((self.names(h for h, _w in found['in']), self.names(h for h, _w in found['out'])), (came, left), days)
            self.assertEqual((self.listed(f'?only=in{days}'), self.listed(f'?only=out{days}')), (sorted(came), sorted(left)))

    def test_what_proves_nothing_makes_nobody_disappear(self):
        self.scan(20, {'www': 200, 'shop': 200})
        self.scan(6, {'www': 0, 'shop': 0})  # no site at all: our own connection
        self.scan(5, {'www': 0, 'shop': 200}, status=ABORTED_TASK)
        self.scan(4, {'www': 0, 'shop': 200}, tasks=['port_scan'])  # did not visit
        self.assertEqual(stats.moves(self.project, 30)['out'], [])

    def test_sensitive_services(self):
        self.scan(1, {'www': 200, 'vpn': (443, 22), 'db': (22, 5432), 'mail': (25,)})
        lines, touched = stats.sensitive(data.hosts(self.project))
        self.assertEqual(([(x['name'], x['n']) for x in lines], touched), ([('SSH', 2), ('PostgreSQL', 1)], 2))
        self.assertEqual(self.listed('?only=sensitive'), ['db', 'vpn'])
        self.assertIn('PostgreSQL, 5432', self.c.get(self.url('exposure')).content.decode())

    def test_what_expires(self):
        first = self.scan(50, {'gone': 200})
        last = self.scan(1, {'www': 200, 'api': 200, 'shop': 200, 'gone': 200})
        row = {(r.scan_history_id, r.name.split('.')[0]): r for r in Subdomain.objects.filter(target_domain=self.domain)}
        for name, left, mark in (('www', -2, 'aa'), ('api', -2, 'aa'), ('shop', 40, 'bb')):
            save_certificate(row[last.id, name], tls(f'{name}.alpha.example', left, fingerprint=mark))
        # Seen long ago, not by the last visits: the site no longer shows it.
        save_certificate(row[first.id, 'gone'], tls('gone.alpha.example', 5, fingerprint='cc'))
        Certificate.objects.filter(fingerprint='cc').update(seen_at=NOW - 50 * DAY)
        self.domain.domain_info = DomainInfo.objects.create(expires=NOW + 20 * DAY)
        self.domain.save()
        Domain.objects.create(name='other.example', project=self.project, insert_date=NOW)
        found = stats.expirations(self.project)
        self.assertEqual([[c['n'] for c in line['cells']] for line in found['table']], [[1, 0, 1, 0, 0], [0, 1, 0, 0, 0]])
        self.assertEqual([(x['name'].split('.')[0], x['key']) for x in found['next']], [('api', 'past'), ('alpha', '30'), ('shop', '60')])
        self.assertEqual([d.name for d in found['unknown']], ['other.example'])
        self.assertEqual(self.listed('?only=cert'), ['api', 'www'])
        page = self.c.get(self.url('asset', row[last.id, 'www'].id)).content.decode()
        self.assertIn('Expiré', page)
        self.assertIn('Test CA', page)


class CertificateTests(StatsCase):
    def setUp(self):
        super().setUp()
        self.scan_row = self.scan(0, {'www': 0})
        self.www = Subdomain.objects.get(scan_history=self.scan_row)

    def test_bad_answers_are_ignored(self):
        for line in (None, {}, {'host': self.www.name}, tls('elsewhere.example', 9), {**tls(self.www.name, 9), 'not_after': 'soon'},
                     {**tls(self.www.name, 9), 'port': 'x'}):
            self.assertIsNone(save_certificate(self.www, line), line)
        self.assertEqual(Certificate.objects.count(), 0)

    def test_the_visit_of_the_sites_keeps_it(self):
        line = {'url': f'https://{self.www.name}', 'final_url': '', 'host': '198.51.100.9', 'port': '443', 'status_code': 200, 'failed': False,
                'input': self.www.name, 'tls': tls(self.www.name, 9), 'time': '12ms', 'a': ['198.51.100.9']}
        ctx = {'scan_history_id': self.scan_row.id, 'domain_id': self.domain.id, 'engine_id': self.engine.id, 'results_dir': '/tmp', 'track': False}
        for _twice in range(2):
            with mock.patch('reNgine.tasks.http.stream_command', return_value=[line]) as command:
                http_crawl(urls=[line['url']], ctx=ctx)
        self.assertIn(' -tls-grab', command.call_args[0][0])
        row = Certificate.objects.get()
        self.assertEqual((row.subdomain.name, row.port, row.issuer, row.expired), (self.www.name, 443, 'Test CA', False))
        self.scan_row.delete()
        self.assertEqual(Certificate.objects.count(), 0)

    def test_an_ip_has_no_name_to_match(self):
        self.www.name = '198.51.100.9'
        self.assertFalse(save_certificate(self.www, tls('198.51.100.9', 9, mismatched=True)).mismatched)


class FixingTests(StatsCase):
    def finding(self, ago, tier, **fields):
        n = VulnerabilityLifecycle.objects.count()
        return VulnerabilityLifecycle.objects.create(**{
            'domain': self.domain, 'vuln_key': f'k{n}', 'name': f'flaw {ago}', 'priority_tier': tier, 'severity': 2, 'status': 'open',
            'subdomain_name': f'h{n}.alpha.example', 'first_seen_date': NOW - ago * DAY, 'last_seen_date': NOW, **fields})

    def setUp(self):
        super().setUp()
        VulnerabilityLifecycle.objects.filter(domain=self.domain).delete()

    def test_age(self):
        for ago, tier in ((1, 2), (6, 3), (10, 4), (60, 1), (200, 4)):
            self.finding(ago, tier)
        self.finding(300, 1, status='fixed')
        self.assertEqual([(x['key'], x['urgent'], x['other']) for x in stats.ages(self.project)], [('7', 1, 1), ('30', 0, 1), ('90', 1, 0), ('old', 0, 1)])
        for key, names in (('7', ['flaw 1', 'flaw 6']), ('30', ['flaw 10']), ('90', ['flaw 60']), ('old', ['flaw 200'])):
            rows = self.c.get(self.url('findings') + f'?age={key}').context['page'].object_list
            self.assertEqual(sorted(x.name for x in rows), names)

    def test_time_to_fix_by_priority(self):
        for ago, tier in ((10, 1), (20, 1), (30, 4)):
            lc = self.finding(ago, tier, status='fixed', fix_verified=True)
            lc.events.create(kind='check', result='absent', occurred_at=NOW - 5 * DAY)
        times = data.time_to_fix(self.project)
        self.assertEqual({k: sorted(round(d) for d in v) for k, v in times.items()}, {1: [5, 15], 4: [25]})
        self.assertEqual(data.average(times), (15.0, 3))
        self.assertIn('10 j (2)', self.c.get(self.url('charts')).content.decode())

    def test_exploited(self):
        vuln = self.b['vuln']  # any stored detection will do
        KevCatalog.objects.create(cve_id='CVE-2099-0001', date_added=NOW.date(), known_ransomware_use='Known')
        vuln.cve_ids.create(name='CVE-2099-0001')
        for host in 'ab':
            self.finding(3, 1, name='same flaw', last_vuln=vuln, subdomain_name=host)
        line, = stats.exploited(self.project)
        self.assertEqual((line['n'], line['cve'], line['ransomware']), (2, 'CVE-2099-0001', True))
        self.assertIn('Rançongiciel', self.c.get(self.url('charts')).content.decode())


class WatchTests(StatsCase):
    def test_coverage(self):
        self.scan(50, {'old': 200})
        self.scan(20, {'month': 200, 'old': 0})
        self.scan(5, {'www': 200})
        self.scan(4, {'crash': 200}, steps=(('vulnerability_scan', SUCCESS_TASK), ('nuclei_scan', FAILED_TASK)))
        last = self.scan(1, {'www': 200, 'month': 200, 'old': 200, 'crash': 200, 'alone': 200, 'ssh': (22,), 'off': 0}, steps=())
        SubScan.objects.create(type='vulnerability_scan', start_scan_date=NOW, status=SUCCESS_TASK, scan_history=last, engine=self.engine,
                               subdomain=Subdomain.objects.get(scan_history=last, name='alone.alpha.example'))
        self.assertEqual({k: self.names(v) for k, v in stats.coverage(self.project).items()},
                         {'7': ['alone', 'www'], '30': ['month'], 'old': ['old'], 'never': ['crash']})
        self.assertEqual(self.listed('?only=untested'), ['crash', 'month', 'old'])
        page = self.c.get(self.url('watch')).content.decode()
        self.assertIn('2 / 5', page)
        self.assertIn('1 adresse répond sans site web', page)

    def test_scans_by_week(self):
        self.scan(1, {})
        self.scan(1, {}, status=FAILED_TASK)
        self.scan(9, {}, status=FAILED_TASK, steps=())
        self.scan(10, {}, status=ABORTED_TASK)
        weeks = stats.scans_by_week(self.project)
        self.assertEqual(len(weeks), 4)
        self.assertEqual([[w[k] for k in ('done', 'partial', 'failed', 'stopped')] for w in weeks[-2:]], [[0, 0, 1, 1], [1, 1, 0, 0]])

    def test_nothing_of_the_other_project(self):
        mark = self.b['domain'].name.split('.')[0]
        save_certificate(self.b['sub'], tls(self.b['sub'].name, 3))
        for page in ('charts', 'exposure', 'watch'):
            self.assertNotIn(mark, self.c.get(self.url(page)).content.decode())
