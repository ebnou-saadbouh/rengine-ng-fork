from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from django.utils.dateparse import parse_datetime


class Command(BaseCommand):
    help = ('Remove from the ASM register what a deleted scan wrote in it. A stopped scan no longer writes '
            'anything: this is for those stopped before that fix. Only shows the lines, unless --apply.')

    def add_arguments(self, parser):
        parser.add_argument('--from', dest='start', required=True, help='local time, "2026-01-31 21:15"')
        parser.add_argument('--to', dest='end', required=True)
        parser.add_argument('--target', help='name of the target; all by default')
        parser.add_argument('--apply', action='store_true')

    def handle(self, *args, start, end, target, apply, **options):
        from reNgine.asm.lifecycle import forget_events
        from startScan.models import (
            EVENT_CHECK, EVENT_NOT_SEEN, EVENT_SEEN, EVENT_SEEN_ALONE, VulnerabilityEvent)

        try:
            period = [timezone.make_aware(parse_datetime(value)) for value in (start, end)]
        except (AttributeError, ValueError):
            raise CommandError('Date attendue : "2026-01-31 21:15"')
        # No scan: it was deleted. No author: written by the tool, not asked by a person.
        events = VulnerabilityEvent.objects.filter(
            scan=None, author=None, author_name='', kind__in=(EVENT_SEEN, EVENT_SEEN_ALONE, EVENT_NOT_SEEN, EVENT_CHECK),
            occurred_at__range=period).select_related('lifecycle__domain')
        if target:
            events = events.filter(lifecycle__domain__name=target)
        events = list(events)
        for e in events:
            self.stdout.write(f'{timezone.localtime(e.occurred_at):%d/%m/%Y %H:%M} | fiche {e.lifecycle_id} | '
                              f'{e.get_kind_display()} {e.get_result_display()} | {e.lifecycle.get_status_display()}')
        self.stdout.write(f'{len(events)} ligne(s) écrite(s) par un scan supprimé.')
        if not apply:
            self.stdout.write("Rien n'est effacé. Ajouter --apply pour effacer ces lignes.")
            return
        for before, after, lc in forget_events(events):
            self.stdout.write(f'fiche {lc} : {before} -> {after}')
        self.stdout.write(self.style.SUCCESS('Effacé.'))
