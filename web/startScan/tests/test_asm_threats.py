"""KEV list and EPSS scores: update on demand, outages, new priorities of the register."""
from datetime import timedelta
from unittest import mock

import requests
from django.urls import reverse
from django.utils import timezone

from easm.tests.base import EasmCase
from reNgine.asm import threats
from reNgine.asm.enrichment import enrich_scan
from reNgine.asm.epss import update_scores
from reNgine.asm.kev import refresh_catalog
from reNgine.asm.lifecycle import compute_state, update_lifecycle
from startScan.models import CveId, EpssScore, KevCatalog, Vulnerability, VulnerabilityEvent, VulnerabilityLifecycle
from startScan.tests.test_asm_register import RegisterCase

CVE = 'CVE-2099-0001'


def kev(*cves, count=None):
    return {'count': len(cves) if count is None else count, 'vulnerabilities': [
        {'cveID': c, 'vulnerabilityName': f'Flaw {c}', 'vendorProject': 'Vendor', 'product': 'Product', 'dateAdded': '2099-01-01',
         'dueDate': '2099-01-04', 'knownRansomwareCampaignUse': 'Unknown', 'notes': ''} for c in cves]}


def epss(**scores):
    return {'data': [{'cve': c.replace('_', '-'), 'epss': str(s), 'percentile': '0.9', 'date': '2099-01-01'} for c, s in scores.items()]}


class Internet:
    """Answers of the two sites. None: the site does not answer."""
    def __init__(self, kev=None, epss=None):
        self.kev, self.epss, self.calls = kev, epss, []

    def __call__(self, url, **kwargs):
        content = self.kev if 'cisa.gov' in url else self.epss if 'first.org' in url else None
        self.calls.append(url)
        if content is None:
            raise requests.ConnectionError('closed')
        return mock.Mock(json=lambda: content, raise_for_status=lambda: None)

    def __enter__(self):
        self.patch = mock.patch('requests.get', side_effect=self)
        self.patch.start()
        return self

    def __exit__(self, *args):
        self.patch.stop()


class SourcesTests(RegisterCase):
    def test_the_copy_is_the_official_list(self):
        with Internet(kev('CVE-1-1', 'CVE-1-2')):
            self.assertEqual(refresh_catalog(), {'total': 2, 'added': 2})
        KevCatalog.objects.update(fetched_at=timezone.now() - timedelta(days=9))
        new = kev('CVE-1-2', 'CVE-1-3')
        new['vulnerabilities'][0]['dueDate'] = '2099-02-02'
        with Internet(new):
            self.assertEqual(refresh_catalog(), {'total': 2, 'added': 1})
        self.assertEqual(set(KevCatalog.objects.values_list('cve_id', flat=True)), {'CVE-1-2', 'CVE-1-3'})
        self.assertEqual(KevCatalog.objects.get(cve_id='CVE-1-2').due_date.isoformat(), '2099-02-02')
        self.assertFalse(KevCatalog.objects.filter(fetched_at__lt=timezone.now() - timedelta(days=1)).exists())

    def test_a_bad_list_changes_nothing(self):
        with Internet(kev('CVE-1-1')):
            refresh_catalog()
        for bad in (None, {}, [], {'vulnerabilities': []}, kev('CVE-1-2', count=1800), {'vulnerabilities': [{'x': 1}]}):
            with Internet(bad):
                self.assertIsNone(refresh_catalog(), bad)
        self.assertEqual(KevCatalog.objects.get().cve_id, 'CVE-1-1')

    def test_last_known_scores(self):
        with Internet(epss=epss(CVE_2099_0001=0.6)):
            self.assertEqual(update_scores([CVE, 'CVE-2099-0002', 'not a cve', None]), (2, 2))
        self.assertEqual(dict(EpssScore.objects.values_list('cve_id', 'epss')), {CVE: 0.6, 'CVE-2099-0002': None})
        with Internet() as closed:
            self.assertEqual(update_scores([f'CVE-2099-{n:04}' for n in range(250)]), (250, 0))
        self.assertEqual(len(closed.calls), 2)  # does not wait for each of the next hundreds
        with Internet(epss={'data': []}):
            update_scores([CVE])
        self.assertEqual(EpssScore.objects.get(cve_id=CVE).epss, 0.6)


class PriorityTests(RegisterCase):
    def setUp(self):
        super().setUp()
        self.cve = CveId.objects.create(name=CVE)

    def seen(self, when, **internet):
        """A scan sees the flaw: medium, visible from the Internet."""
        scan = self.scan(when, process=False, priority_tier=None)
        Vulnerability.objects.get(scan_history=scan).cve_ids.add(self.cve)
        with Internet(**internet):
            enrich_scan(scan.id)
        update_lifecycle(scan.id)
        return VulnerabilityLifecycle.objects.get()

    def update(self, **internet):
        with Internet(**internet):
            return threats.update_now()

    def test_an_outage_does_not_lower_a_priority(self):
        self.assertEqual(self.seen(1, epss=epss(CVE_2099_0001=0.6)).priority_tier, 2)
        lc = self.seen(2)
        self.assertEqual((lc.priority_tier, lc.last_vuln.epss_score), (2, 0.6))
        self.update(kev=kev('CVE-1-1'))
        lc.refresh_from_db()
        self.assertEqual(lc.priority_tier, 2)

    def test_a_score_read_before_the_memory_existed_is_kept(self):
        self.seen(1, epss=epss(CVE_2099_0001=0.6))
        EpssScore.objects.all().delete()
        self.assertEqual(self.update(kev=kev('CVE-1-1'))['changed'], [])
        self.assertEqual(VulnerabilityLifecycle.objects.get().last_vuln.epss_score, 0.6)

    def test_a_flaw_added_to_kev_becomes_urgent_without_a_scan(self):
        lc = self.seen(1, epss=epss(CVE_2099_0001=0.1))
        self.assertEqual(lc.priority_tier, 3)
        before = compute_state(lc.events.all())
        done = self.update(kev=kev(CVE), epss=epss(CVE_2099_0001=0.1))
        self.assertEqual([(row.pk, old, row.priority_tier) for row, old in done['changed']], [(lc.pk, 3, 1)])
        lc.refresh_from_db()
        self.assertEqual((lc.priority_tier, lc.last_vuln.is_kev), (1, True))
        event = lc.events.get(kind='priority')
        self.assertEqual(event.details, {'from': 3, 'to': 1, 'why': 'kev'})
        after = compute_state(lc.events.all())
        self.assertEqual((after.status, after.times_seen, len(after.transitions)), (before.status, before.times_seen, len(before.transitions)))
        self.assertEqual(self.update(kev=kev(CVE), epss=epss(CVE_2099_0001=0.1))['changed'], [])
        self.assertEqual(lc.events.filter(kind='priority').count(), 1)

    def test_a_closed_flaw_gets_no_alert(self):
        lc = self.seen(1, epss=epss(CVE_2099_0001=0.1))
        self.check('absent', 2)
        self.assertEqual(self.update(kev=kev(CVE))['changed'], [])
        lc.refresh_from_db()
        self.assertEqual((lc.status, lc.priority_tier), ('fixed', 1))

    def test_age(self):
        state = lambda: threats.state(self.project)  # noqa: E731
        self.assertTrue(state()['kev_old'])
        self.seen(1)
        self.update(kev=kev('CVE-1-1'))
        self.assertEqual((state()['kev_old'], state()['missing'], state()['old']), (False, 1, True))
        self.update(kev=kev('CVE-1-1'), epss=epss())  # answered: this CVE has no score
        self.assertEqual((state()['missing'], state()['old']), (0, False))
        EpssScore.objects.update(fetched_at=timezone.now() - timedelta(days=4))
        self.assertEqual((state()['kev_old'], state()['epss_old'], state()['old']), (False, True, True))


class ButtonTests(EasmCase):
    def setUp(self):
        super().setUp()
        for d in (self.a, self.b):
            d['vuln'].cve_ids.add(CveId.objects.get_or_create(name=CVE)[0])
            Vulnerability.objects.filter(pk=d['vuln'].pk).update(severity=2, priority_tier=3, is_kev=False, epss_score=None, exposure='internet')
            VulnerabilityLifecycle.objects.filter(pk=d['lifecycle'].pk).update(severity=2, priority_tier=3)

    def page(self, client=None, name='today', *args):
        return (client or self.c).get(self.url(name, *args)).content.decode()

    def test_alert_then_update(self):
        self.assertIn('est vide', self.page())
        with Internet(kev(CVE), epss(CVE_2099_0001=0.02)):
            self.assertRedirects(self.post('threats'), self.url('today'), fetch_redirect_response=False)
        page = self.page()
        self.assertNotIn('peut-être plus à jour', page)
        self.assertIn('1 devient urgente', page)
        self.assertNotIn(self.b['vuln'].name, page)
        self.assertEqual(set(VulnerabilityLifecycle.objects.values_list('priority_tier', flat=True)), {1})
        card = self.page(None, 'finding', self.a['lifecycle'].id)
        self.assertIn('P3 devient P1', card)
        self.assertIn('des attaquants l’exploitent déjà', card)
        self.assertIn('Score du', card)

    def test_both_sites_closed(self):
        self.post('threats')
        page = self.page()
        self.assertIn('n’a pas pu être téléchargée', page)
        self.assertIn('n’a pas répondu', page)
        self.assertEqual(VulnerabilityEvent.objects.filter(kind='priority').count(), 0)

    def test_rights(self):
        auditor = self.login(self.auditor)
        self.assertIn('Un analyste ou un administrateur', self.page(auditor))
        with Internet(kev(CVE), epss()) as sites:
            self.post('threats', client=auditor)
            self.assertEqual(self.c.get(self.url('threats')).status_code, 302)
            self.assertEqual(self.c.post(reverse('easm_threats', args=[self.b['project'].slug])).status_code, 404)
        self.assertEqual(sites.calls, [])
        root = self.page(self.login(self.admin), 'platform')
        self.assertIn('Mettre à jour maintenant', root)
