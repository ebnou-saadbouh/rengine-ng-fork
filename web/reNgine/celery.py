import os

import django
from celery import Celery
from celery.signals import setup_logging

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'reNgine.settings')
django.setup()

# Celery app
app = Celery('reNgine')
app.config_from_object('django.conf:settings', namespace='CELERY')
app.autodiscover_tasks()
# ASM fork: no scan stays "running" for ever after a restart. Nothing is sent outside.
app.conf.beat_schedule = {
    'close-interrupted-scans': {'task': 'close_interrupted_scans', 'schedule': 600.0, 'options': {'expire_seconds': 300}},
}


@setup_logging.connect()
def config_loggers(*args, **kwargs):
    from logging.config import dictConfig
    dictConfig(app.conf['LOGGING'])
