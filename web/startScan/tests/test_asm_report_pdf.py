"""Totals written in the PDF report. Fictitious data."""
from unittest import mock

from django.urls import reverse
from django.utils import timezone

from easm.tests.base import EasmCase
from startScan.models import Vulnerability


class ReportTotalsTests(EasmCase):
    def text(self, **options):
        with mock.patch('startScan.views.HTML') as pdf:
            pdf.return_value.write_pdf.return_value = b'%PDF'
            answer = self.login(self.admin).get(reverse('create_report', args=['proj-a', self.a['scan'].id]), options)
            self.assertEqual(answer.status_code, 200)
        return ' '.join(pdf.call_args.kwargs['string'].split())

    def test_each_severity_has_its_own_total(self):
        scan = self.a['scan']
        Vulnerability.objects.filter(scan_history=scan).delete()
        for severity, n in ((4, 1), (1, 2), (0, 3)):
            for i in range(n):
                Vulnerability.objects.create(scan_history=scan, target_domain=self.a['domain'], name=f'Example {severity}-{i}', severity=severity,
                                             http_url=f'https://a.example/{i}', discovered_date=timezone.now())
        text = self.text(report_type='full')
        for wanted in ('A Total of 6 were discovered', '1 of them were Critical', '2 of them were Low severity', '3 of them were Informational'):
            self.assertIn(wanted, text)
        text = self.text(report_type='full', ignore_info_vuln='on')
        for wanted in ('A Total of 3 were discovered', '2 of them were Low severity', '0 of them were Informational'):
            self.assertIn(wanted, text)
