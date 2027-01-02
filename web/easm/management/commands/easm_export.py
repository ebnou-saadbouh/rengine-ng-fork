import json

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import translation

from dashboard.models import Project
from easm import export


class Command(BaseCommand):
    help = 'Write the findings and the exposures of a project as JSON, for another tool of the company.'

    def add_arguments(self, parser):
        parser.add_argument('project', help='short name of the project, as in the address of the pages')
        parser.add_argument('--lang', choices=('fr', 'en'), default='fr')

    def handle(self, *args, project, lang, **options):
        row = Project.objects.filter(slug=project).first()
        if row is None:
            raise CommandError(f"No project « {project} ». Known: {', '.join(Project.objects.values_list('slug', flat=True))}")
        name = getattr(settings, 'DOMAIN_NAME', '')
        with translation.override(lang):
            self.stdout.write(json.dumps(export.build(row, f'https://{name}' if name else ''), ensure_ascii=False, indent=1))
