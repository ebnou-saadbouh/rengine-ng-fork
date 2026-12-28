"""The vulnerability register: what each observation is allowed to change."""
import datetime
import importlib
import itertools

from django.apps import apps
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone

from dashboard.models import Project
from reNgine.asm.lifecycle import (
    changes_for_scan, compute_state, confirm_fix, expire_due_decisions, rebuild_for_domain, record_check,
    record_decision, update_lifecycle)
from scanEngine.models import EngineType
from startScan.models import (
    ScanHistory, Subdomain, Vulnerability, VulnerabilityEvent, VulnerabilityLifecycle)
from targetApp.models import Domain

START = timezone.now() - datetime.timedelta(days=60)
WWW = 'https://www.alpha.example'


def day(n):
    return START + datetime.timedelta(days=n)


class RegisterCase(TestCase):
    def setUp(self):
        self.project = Project.objects.create(name='alpha', slug='alpha', insert_date=START)
        self.domain = Domain.objects.create(name='alpha.example', project=self.project, insert_date=START)
        self.engines = [EngineType.objects.create(engine_name=n, yaml_configuration='') for n in 'AB']
        self.user = get_user_model().objects.create_user('analyst', password='x')

    def scan(self, when, urls=(WWW,), engine=0, process=True, **fields):
        """A finished scan that saw the same finding at each of these addresses."""
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=self.engines[engine],
                                          start_scan_date=day(when), scan_status=2)
        sub = Subdomain.objects.create(name='www.alpha.example', scan_history=scan, target_domain=self.domain)
        for url in urls:
            Vulnerability.objects.create(**{
                'name': 'Exposed file', 'template_id': 'exposed-file', 'source': 'nuclei', 'type': 'http',
                'severity': 2, 'priority_tier': 3, 'scan_history': scan, 'target_domain': self.domain,
                'subdomain': sub, 'http_url': url, 'input_url': url,
                'discovered_date': day(when) + datetime.timedelta(hours=1), **fields})
        if process:
            update_lifecycle(scan.id)
        return scan

    def check(self, result, when, scan=None, **details):
        record_check(self.row(), result, day(when), details, scan=scan)
        return self.row()

    def row(self, **lookup):
        return VulnerabilityLifecycle.objects.get(domain=self.domain, **lookup)

    def changes(self, scan):
        return {kind: len(rows) for kind, rows in changes_for_scan(scan.id).items() if rows}


class IdentityTests(RegisterCase):
    def test_each_port_has_its_own_row(self):
        self.scan(1, urls=(WWW, f'{WWW}:8443/admin'))
        self.assertEqual(list(VulnerabilityLifecycle.objects.order_by('port').values_list('port', flat=True)),
                         [443, 8443])

    def test_same_port_written_differently_is_the_same_row(self):
        self.scan(1, urls=(WWW, f'{WWW}:443/a?x=1', 'httpss://www.alpha.example/b'))
        self.assertEqual(self.row().port, 443)

    def test_dns_finding_has_no_port(self):
        self.scan(1, urls=('http://www.alpha.example',), type='dns')
        self.assertIsNone(self.row().port)


class ScanTests(RegisterCase):
    def test_first_and_next_detections(self):
        first = self.scan(1)
        self.assertEqual((self.row().status, self.changes(first)), ('new', {'new': 1}))
        second = self.scan(2)
        self.assertEqual((self.row().status, self.changes(second)), ('open', {}))
        self.assertEqual(self.row().first_seen_date, day(1) + datetime.timedelta(hours=1))

    def test_scans_that_miss_a_finding_never_close_it(self):
        self.scan(1)
        self.scan(2, engine=1)
        for when in range(3, 9):
            self.scan(when, urls=(), engine=when % 2)
        row = self.row()
        self.assertEqual((row.status, row.consecutive_missing, row.times_seen), ('open', 6, 2))

    def test_processing_a_scan_twice_changes_nothing(self):
        self.scan(1)
        missed = self.scan(2, urls=())
        before = (self.row().status, self.row().consecutive_missing, VulnerabilityEvent.objects.count())
        update_lifecycle(missed.id)
        self.assertEqual((self.row().status, self.row().consecutive_missing,
                          VulnerabilityEvent.objects.count()), before)

    def test_result_does_not_depend_on_the_processing_order(self):
        scans = [self.scan(when, urls=urls, process=False)
                 for when, urls in ((1, (WWW,)), (2, ()), (3, ()), (4, (WWW,)))]
        for order in itertools.permutations(scans):
            VulnerabilityLifecycle.objects.all().delete()
            for scan in order:
                update_lifecycle(scan.id)
            row = self.row()
            self.assertEqual((row.status, row.last_seen_scan_id, row.first_seen_scan_id, row.times_seen),
                             ('open', scans[3].id, scans[0].id, 2), [s.id for s in order])

    def test_an_old_scan_processed_late_does_not_overwrite_the_description(self):
        old = self.scan(1, process=False, name='Old name')
        self.scan(2, name='Current name')
        update_lifecycle(old.id)
        self.assertEqual((self.row().name, self.row().last_vuln.name), ('Current name', 'Current name'))


class RecheckResultTests(RegisterCase):
    def test_fixed_then_back(self):
        self.scan(1)
        row = self.check('absent', 2)
        self.assertEqual((row.status, row.fix_verified), ('fixed', True))
        back = self.scan(3)
        self.assertEqual((self.row().status, self.changes(back)), ('reappeared', {'reappeared': 1}))
        self.assertEqual(self.check('present', 4).status, 'open')

    def test_every_cycle_stays_readable(self):
        scans = {}
        for when, seen in enumerate((1, 0, 1, 0, 1), start=1):
            scans[when] = self.scan(when, urls=(WWW,) if seen else ())
            if not seen:
                self.check('absent', when + .5, scan=scans[when])
        expected = {1: {'new': 1}, 2: {'fixed': 1}, 3: {'reappeared': 1}, 4: {'fixed': 1}, 5: {'reappeared': 1}}
        self.assertEqual({when: self.changes(scan) for when, scan in scans.items()}, expected)

    def test_a_check_started_before_the_last_detection_does_not_close(self):
        self.scan(1)
        self.scan(3)
        self.assertEqual(self.check('absent', 2).status, 'reappeared')
        self.assertNotEqual(self.row().status, 'fixed')

    def test_nothing_proven_means_nothing_changes(self):
        self.scan(1)
        self.scan(2)
        for when in range(3, 9):
            self.assertEqual(self.check('inconclusive', when, answered=when % 2 == 0).status, 'open')

    def test_no_longer_exposed_needs_several_checks_over_a_day(self):
        self.scan(1)
        for minute in range(5):
            self.assertEqual(self.check('unreachable', 2 + minute / 1440).status, 'open')
        self.assertEqual(self.check('unreachable', 2.5).status, 'open')
        row = self.check('unreachable', 3.1)
        self.assertEqual((row.status, row.unreachable_since), ('not_exposed', day(2)))

    def test_an_answer_restarts_the_count(self):
        self.scan(1)
        self.check('unreachable', 2)
        self.check('unreachable', 3)
        self.check('inconclusive', 3.5, answered=True)
        self.assertEqual(self.check('unreachable', 4).status, 'open')

    def test_a_service_that_answers_again_is_exposed_again(self):
        self.scan(1)
        for when in (2, 3, 4):
            self.check('unreachable', when)
        self.assertEqual(self.check('inconclusive', 5, answered=False).status, 'not_exposed')
        row = self.check('inconclusive', 6, answered=True)
        self.assertEqual((row.status, row.unreachable_since), ('open', None))

    def test_a_blocked_check_changes_nothing_except_a_site_that_answers_again(self):
        self.scan(1)
        self.assertEqual(self.check('blocked', 2, answered=True).status, 'open')
        for when in (3, 4, 5):
            self.check('unreachable', when)
        self.assertEqual(self.check('blocked', 6, answered=False).status, 'not_exposed')
        self.assertEqual(self.check('blocked', 7, answered=True).status, 'open')

    def test_a_person_confirms_only_what_the_tool_cannot_tell(self):
        self.scan(1)
        self.assertFalse(confirm_fix(self.row(), self.user), 'never checked: the tool can')
        self.check('present', 2, answered=True)
        self.assertFalse(confirm_fix(self.row(), self.user), 'still there')
        self.check('blocked', 3, answered=True)
        self.assertTrue(confirm_fix(self.row(), self.user, 'updated'))
        row, event = self.row(), VulnerabilityEvent.objects.latest('id')
        self.assertEqual((row.status, row.fix_verified), ('fixed', True))
        self.assertEqual((event.kind, event.author, event.author_name), ('confirmed', self.user, 'analyst'))
        self.assertFalse(confirm_fix(row, self.user), 'already done')
        rebuild_for_domain(self.domain.id)
        self.assertEqual(self.row().status, 'fixed')
        self.scan(61)  # after the click: seen again
        self.assertEqual(self.row().status, 'reappeared')

    def test_seen_again_after_the_blocked_check(self):
        self.scan(1)
        self.check('blocked', 2, answered=True)
        self.scan(3)
        self.assertFalse(confirm_fix(self.row(), self.user))

    def test_findings_of_other_tools_can_be_confirmed(self):
        self.scan(1, source='dalfox')
        self.assertTrue(confirm_fix(self.row(), self.user))
        self.assertEqual(self.row().status, 'fixed')

    def test_our_own_failure_does_not_count(self):
        self.scan(1)
        self.check('unreachable', 2)
        self.check('inconclusive', 2.5, answered=False)
        self.check('unreachable', 3)
        self.assertEqual(self.check('unreachable', 4).status, 'not_exposed')

    def test_a_service_switched_on_again(self):
        self.scan(1)
        for when in (2, 3, 4):
            self.check('unreachable', when)
        self.assertEqual(self.check('present', 5).status, 'reappeared')
        for when in (6, 7, 8):
            self.check('unreachable', when)
        row = self.check('absent', 9)
        self.assertEqual((row.status, row.unreachable_since), ('fixed', None))


class DecisionTests(RegisterCase):
    def test_rebuild_keeps_decisions_dates_and_checks(self):
        self.scan(1)
        record_decision(self.row(), self.user, 'risk_accepted', 'ticket 12', timezone.localdate())
        self.check('absent', 2)
        fields = ('pk', 'status', 'disposition', 'disposition_reason', 'disposition_by_id', 'disposition_at',
                  'review_date', 'first_seen_date', 'last_checked_at', 'times_seen')
        before = [getattr(self.row(), f) for f in fields]
        rebuild_for_domain(self.domain.id)
        self.assertEqual([getattr(self.row(), f) for f in fields], before)

    def test_the_journal_is_append_only(self):
        self.scan(1)
        event = VulnerabilityEvent.objects.get()
        event.result = 'absent'
        self.assertRaises(ValueError, event.save)
        self.assertRaises(ValueError, event.delete)

    def test_a_decision_ends_after_its_last_day(self):
        self.scan(1)
        today = timezone.localdate()
        record_decision(self.row(), self.user, 'risk_accepted', 'ticket 12', today)
        self.assertEqual((expire_due_decisions(), self.row().disposition), (0, 'risk_accepted'))
        record_decision(self.row(), self.user, 'risk_accepted', 'ticket 12', today - datetime.timedelta(days=1))
        self.assertEqual((expire_due_decisions(), expire_due_decisions()), (1, 0))
        row = self.row()
        self.assertEqual((row.disposition, row.review_date), ('remediate', None))
        self.assertIn('Risque accepté', row.review_note)
        self.assertEqual(row.events.filter(kind='decision').count(), 2)

    def test_a_decided_finding_raises_no_alert_but_its_fix_is_reported(self):
        first = self.scan(1)
        record_decision(self.row(), self.user, 'false_positive', 'test page')
        self.assertEqual(self.changes(first), {})
        missed = self.scan(2, urls=())
        self.check('absent', 2.5, scan=missed)
        self.assertEqual(self.changes(missed), {'fixed': 1})


class CarryOverTests(RegisterCase):
    """Data migration 0078, run on rows written by the old register."""

    def old_row(self, **fields):
        return VulnerabilityLifecycle.objects.create(**{
            'domain': self.domain, 'vuln_key': 'exposed-file|www.alpha.example', 'template_id': 'exposed-file',
            'subdomain_name': 'www.alpha.example', 'status': 'open', 'times_seen': 2,
            'first_seen_date': day(20), 'last_seen_date': day(20), 'engines_seen': [self.engines[0].id], **fields})

    def carry_over(self):
        importlib.import_module('startScan.migrations.0078_asm_journal_carry_over').carry_over(apps, None)
        # The columns written by the migration are what the journal says.
        for row in VulnerabilityLifecycle.objects.all():
            state = compute_state(row.events.all())
            self.assertEqual(
                (row.status, row.first_seen_date, row.last_seen_date, row.times_seen, row.review_note,
                 row.disposition, sorted(row.engines_seen)),
                (state.status, state.first_seen, state.last_seen, state.times_seen, state.review_note,
                 state.decision.details['disposition'] if state.decision else 'remediate', sorted(state.engines)))

    def test_one_port(self):
        scans = [self.scan(when, process=False) for when in (1, 2)]
        self.old_row(last_vuln=scans[1].vulnerability_set.get(), disposition='risk_accepted',
                     disposition_reason='ticket 12', disposition_by=self.user, disposition_at=day(3))
        self.carry_over()
        row = self.row()
        self.assertEqual((row.vuln_key, row.port), ('exposed-file|www.alpha.example|443', 443))
        self.assertEqual(row.first_seen_date, day(1) + datetime.timedelta(hours=1))
        self.assertEqual((row.disposition, row.disposition_by), ('risk_accepted', self.user))
        self.assertIn('sans date de fin', row.review_note)
        self.assertEqual(row.recheck_data['inputs'], [WWW])
        self.scan(4)
        self.assertEqual((self.row().pk, self.row().disposition), (row.pk, 'risk_accepted'))

    def test_last_seen_is_the_detection_not_the_day_it_was_processed(self):
        scans = [self.scan(when, process=False) for when in (1, 2)]
        row = self.old_row(last_vuln=scans[1].vulnerability_set.get(), last_seen_scan=scans[1])
        self.carry_over()
        self.assertEqual(self.row().last_seen_date, day(2) + datetime.timedelta(hours=1))
        # Seen later by a scan that was deleted since: the stored date is all we have.
        row.delete()
        self.old_row(last_vuln=scans[1].vulnerability_set.get(), last_seen_scan=None)
        self.carry_over()
        self.assertEqual(self.row().last_seen_date, day(20))

    def test_a_row_covering_two_ports_is_split_without_copying_the_decision(self):
        scan = self.scan(1, urls=(WWW, f'{WWW}:8443'), process=False)
        self.old_row(last_vuln=scan.vulnerability_set.get(http_url=WWW), disposition='false_positive',
                     disposition_reason='test page', disposition_by=self.user, disposition_at=day(3))
        self.carry_over()
        kept, other = self.row(port=443), self.row(port=8443)
        self.assertEqual((kept.disposition, other.disposition), ('false_positive', 'remediate'))
        self.assertIn('443, 8443', kept.review_note)
        self.assertIn('443', other.review_note)

    def test_an_old_fixed_is_kept_but_marked_as_never_verified(self):
        self.scan(1, process=False)
        self.old_row(status='fixed')
        self.carry_over()
        self.assertEqual((self.row().status, self.row().fix_verified), ('fixed', False))
        self.scan(90)
        self.assertEqual(self.row().status, 'reappeared')

    def test_a_row_whose_scans_were_deleted_learns_its_port_later(self):
        old = self.old_row(disposition='false_positive', disposition_at=day(3), disposition_reason='x')
        self.carry_over()
        self.scan(90)
        row = self.row()
        self.assertEqual((row.pk, row.port, row.disposition), (old.pk, 443, 'false_positive'))
        self.assertEqual(row.first_seen_date, day(20))
