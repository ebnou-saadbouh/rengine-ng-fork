"""The monitoring engine rechecks the known addresses, however the scan is started."""
import tempfile
from unittest import mock

from django.contrib.auth.models import User
from django.urls import reverse

from reNgine.asm.monitoring import INVENTORY_ENGINE
from reNgine.tasks.scan import initiate_scan
from scanEngine.models import EngineType
from startScan.models import ScanHistory, Subdomain
from startScan.tests.test_asm_register import RegisterCase
from targetApp.models import Organization

KNOWN = {'www.alpha.example', 'mail.alpha.example', 'old.alpha.example'}


class LaunchTests(RegisterCase):
    def setUp(self):
        super().setUp()
        self.inventory = EngineType.objects.create(
            engine_name=INVENTORY_ENGINE, yaml_configuration='vulnerability_scan: {}')
        self.other = EngineType.objects.create(
            engine_name='Another engine', yaml_configuration='vulnerability_scan: {}')
        scan = self.scan(1, process=False)
        for name in KNOWN:
            Subdomain.objects.get_or_create(name=name, scan_history=scan, target_domain=self.domain)
        self.past = set(ScanHistory.objects.values_list('pk', flat=True))
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for patch in (
                mock.patch('reNgine.tasks.scan.RENGINE_RESULTS', folder.name),
                mock.patch('reNgine.tasks.scan.send_scan_notif'),
                mock.patch('reNgine.tasks.scan.chain'),
                mock.patch('dashboard.views.messages')):
            patch.start()
            self.addCleanup(patch.stop)
        self.client.force_login(User.objects.create_superuser('root', 'r@alpha.example', 'x'))

    def post(self, view, args, engine, **data):
        """Submit the form, run the task it sent. Returns (addresses given to the scan, message)."""
        sent = []
        signature = initiate_scan.si
        with mock.patch.object(initiate_scan, 'apply_async', side_effect=lambda kwargs: sent.append(kwargs)), \
                mock.patch.object(initiate_scan, 'si', side_effect=lambda **kw: sent.append(kw) or signature(**kw)), \
                mock.patch('startScan.views.group'), mock.patch('startScan.views.messages') as messages:
            response = self.client.post(reverse(view, args=args), {'scan_mode': engine.id, **data})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(sent), 1)
        initiate_scan(**sent[0])
        scan = ScanHistory.objects.exclude(pk__in=self.past).get()
        names = set(Subdomain.objects.filter(scan_history=scan, is_imported_subdomain=True)
                    .values_list('name', flat=True))
        scan.delete()
        return names, messages.add_message.call_args[0][2]

    def form(self, engine, imported=''):
        return self.post('start_scan', [self.project.slug, self.domain.id], engine, importSubdomainTextArea=imported,
                         outOfScopeSubdomainTextarea='', filterPath='')

    def test_every_way_to_start_it(self):
        names, message = self.form(self.inventory)
        self.assertEqual(names, KNOWN)
        self.assertIn('3 adresses connues', message)
        names, message = self.post(
            'start_asm_monitoring', [self.project.slug, self.domain.id], self.inventory)
        self.assertEqual(names, KNOWN)
        self.assertIn('3 adresses connues', message)
        names, _ = self.post('start_multiple_scan', [self.project.slug], self.inventory,
                             list_of_domain_id=str(self.domain.id))
        self.assertEqual(names, KNOWN)
        organization = Organization.objects.create(
            name='org', project=self.project, insert_date=self.domain.insert_date)
        organization.domains.add(self.domain)
        names, _ = self.post('start_organization_scan', [self.project.slug, organization.id], self.inventory)
        self.assertEqual(names, KNOWN)

    def test_a_scheduled_scan_takes_the_list_of_the_day(self):
        initiate_scan(scan_history_id=0, domain_id=self.domain.id, engine_id=self.inventory.id, scan_type=0)
        scan = ScanHistory.objects.exclude(pk__in=self.past).get()
        self.assertEqual(Subdomain.objects.filter(scan_history=scan, is_imported_subdomain=True).count(), 3)

    def test_a_list_given_by_hand_is_respected(self):
        names, message = self.form(self.inventory, 'mail.alpha.example')
        self.assertEqual(names, {'mail.alpha.example'})
        self.assertNotIn('adresses connues', message)

    def test_other_engines_are_unchanged(self):
        names, message = self.form(self.other)
        self.assertEqual(names, set())
        self.assertEqual(message, 'Scan Started for alpha.example')

    def test_nothing_known_is_said(self):
        page = self.client.get(reverse('start_scan', args=[self.project.slug, self.domain.id])).content.decode()
        self.assertIn('3 adresses déjà connues', page)
        Subdomain.objects.all().delete()
        page = self.client.get(reverse('start_scan', args=[self.project.slug, self.domain.id])).content.decode()
        self.assertIn('scan complet', page)
        names, message = self.form(self.inventory)
        self.assertEqual(names, set())
        self.assertIn("Lancez d'abord un scan complet", message)
