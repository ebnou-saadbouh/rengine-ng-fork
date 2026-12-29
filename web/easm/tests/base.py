"""Two projects, A and B (fictitious). See startScan/tests/test_access_control.py."""
from contextlib import contextmanager
from datetime import timedelta
from unittest import mock

import requests
from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone

from startScan.models import VulnerabilityEvent
from startScan.tests.test_access_control import TwoProjects


class EasmCase(TwoProjects):
    def setUp(self):
        super().setUp()
        cache.clear()
        # Nothing leaves the test: no task, no web request, no worker to call.
        for target in ('requests.get', 'requests.request', 'easm.views.settings._workers'):
            patcher = mock.patch(target, side_effect=requests.ConnectionError('closed') if target.startswith('requests') else None, return_value=0)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.c = self.login(self.pentester)
        for d in (self.a, self.b):  # the register speaks of the same address as the scan
            lc, sub = d['lifecycle'], d['sub']
            lc.subdomain_name, lc.last_vuln, lc.port, lc.severity, lc.name = sub.name, d['vuln'], 443, 4, d['vuln'].name
            lc.recheck_data = {'source': 'nuclei', 'template': 't.yaml', 'inputs': [f'https://{sub.name}/'], 'type': 'http'}
            lc.template_id = 't'
            lc.save()
            VulnerabilityEvent.objects.create(lifecycle=lc, kind='seen', scan=d['scan'], occurred_at=timezone.now() - timedelta(days=1))

    @contextmanager
    def tasks(self, answer=None):
        """Records the background tasks instead of sending them: [(name, args, kwargs)]"""
        sent = []

        def send(task, args=None, kwargs=None, **options):
            sent.append((task.name, tuple(args or ()), dict(kwargs or {})))
            return mock.Mock(get=mock.Mock(return_value=answer))
        with mock.patch('celery.app.task.Task.apply_async', autospec=True, side_effect=send):
            yield sent

    def url(self, page, *args, d=None):
        return reverse(f'easm_{page}', args=[(d or self.a)['project'].slug, *args])

    def post(self, page, *args, client=None, d=None, **form):
        return (client or self.c).post(self.url(page, *args, d=d), form)
