"""What the screens start or change on the scanner side. Every function receives rows
that the view has already checked: they belong to the user's project."""
import json
import os
import re
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.utils import timezone

from reNgine.definitions import ABORTED_TASK, LIVE_SCAN, RUNNING_TASK, SCHEDULED_SCAN, SUCCESS_TASK

# Test of one address -> engine made for it. The user can rename or delete an engine:
# any engine that contains the test is then used.
ONE_ADDRESS = (
    ('vulnerability_scan', 'Failles connues', 'Subscan - Vulnerabilities'),
    ('port_scan', 'Ports ouverts', 'Subscan - Port scan'),
    ('fetch_url', 'Pages du site', 'Subscan - Fetch URLs'),
    ('dir_file_fuzz', 'Fichiers oubliés', 'Subscan - File fuzzing'),
    ('waf_detection', 'Pare-feu web', 'Subscan - WAF Detection'),
    ('screenshot', 'Capture d’écran', 'Subscan - Screenshots'),
)


def start_scan(domain, engine, user, imported=(), excluded=(), path=''):
    """Same call as the former page. Returns the new scan."""
    from reNgine.settings import RENGINE_RESULTS
    from reNgine.tasks import initiate_scan
    from reNgine.utilities.database import create_scan_object
    from startScan.models import ScanHistory
    scan_id = create_scan_object(host_id=domain.id, engine_id=engine.id, initiated_by_id=user.id)
    initiate_scan.apply_async(kwargs={
        'scan_history_id': scan_id, 'domain_id': domain.id, 'engine_id': engine.id, 'scan_type': LIVE_SCAN,
        'results_dir': RENGINE_RESULTS, 'imported_subdomains': list(imported),
        'out_of_scope_subdomains': list(excluded), 'url_filter': path, 'initiated_by_id': user.id})
    return ScanHistory.objects.get(pk=scan_id)


def plan_scan(domain, engine, user, how, at, imported=(), excluded=()):
    """`how`: once (at that moment), or week, month (at that hour). These two are
    crontabs: after a night with the computer switched off, the next run comes back to
    the chosen hour."""
    from django_celery_beat.models import ClockedSchedule, CrontabSchedule, PeriodicTask
    kwargs = json.dumps({
        'domain_id': domain.id, 'engine_id': engine.id, 'scan_history_id': 0, 'scan_type': SCHEDULED_SCAN,
        'imported_subdomains': list(imported), 'out_of_scope_subdomains': list(excluded), 'initiated_by_id': user.id})
    task = PeriodicTask(name=f'{engine.engine_name} for {domain.name}: {timezone.now():%Y_%m_%d_%H_%M_%S_%f}',
                        task='initiate_scan', kwargs=kwargs)
    if how == 'once':
        task.clocked, _x = ClockedSchedule.objects.get_or_create(clocked_time=at)
        task.one_off = True
    else:
        local = timezone.localtime(at)
        when = {'minute': str(local.minute), 'hour': str(local.hour), 'timezone': timezone.get_default_timezone_name(),
                'day_of_week': str(local.isoweekday() % 7) if how == 'week' else '*',
                'day_of_month': str(local.day) if how == 'month' else '*', 'month_of_year': '*'}
        # Two identical crontabs may already exist: get_or_create would fail on them.
        task.crontab = CrontabSchedule.objects.filter(**when).first() or CrontabSchedule.objects.create(**when)
        task.start_time = at
    task.save()
    return task


RHYTHM = 'easm-rhythm'  # written in the description of the scans made by the page « Rythme »
EVERY_MINUTES = 30  # between two domains, so that the scans do not all start together


def complete_engine():
    """The engine that discovers, then checks and tests: « Tout regarder »."""
    from reNgine.asm.monitoring import COMPLETE_ENGINE
    from scanEngine.models import EngineType
    return EngineType.objects.filter(engine_name__iexact=COMPLETE_ENGINE).first()


def _rhythm_tasks(project):
    from easm.data import planned
    return [t for t in planned(project) if t.description == RHYTHM]


def rhythm_of(tasks):
    """(pace, day of the week, hour) of the scans of this page, as they are now."""
    first = next((t for t in tasks if t.enabled and t.crontab), None)
    if first is None:
        return 'hand', 1, 2
    c = first.crontab
    return 'week' if c.day_of_month == '*' else 'month', int(c.day_of_week), int(c.hour)


def set_rhythm(project, user, pace, day, hour):
    """One scheduled scan per domain: every week, or the first week of every month."""
    from django_celery_beat.models import CrontabSchedule, PeriodicTask
    from targetApp.models import Domain
    for task in _rhythm_tasks(project):
        task.delete()
    engine = complete_engine()
    if pace == 'hand' or engine is None:
        return 0
    domains = list(Domain.objects.filter(project=project).order_by('name'))
    for i, domain in enumerate(domains):
        minutes = hour * 60 + i * EVERY_MINUTES
        when = {'minute': str(minutes % 60), 'hour': str(minutes // 60 % 24), 'day_of_week': str((day + minutes // 1440) % 7),
                'day_of_month': '1-7' if pace == 'month' else '*', 'month_of_year': '*', 'timezone': timezone.get_default_timezone_name()}
        crontab = CrontabSchedule.objects.filter(**when).first() or CrontabSchedule.objects.create(**when)
        PeriodicTask.objects.create(
            name=f'{engine.engine_name} for {domain.name}: {RHYTHM} {domain.id}', task='initiate_scan', crontab=crontab, description=RHYTHM, kwargs=json.dumps({
                'domain_id': domain.id, 'engine_id': engine.id, 'scan_history_id': 0, 'scan_type': SCHEDULED_SCAN, 'imported_subdomains': [],
                'out_of_scope_subdomains': [], 'initiated_by_id': user.id}))
    return len(domains)


def extend_rhythm(project, user):
    """A new domain follows the rhythm already chosen for the others."""
    pace, day, hour = rhythm_of(sorted(_rhythm_tasks(project), key=lambda t: t.domain.name))
    if pace != 'hand':
        set_rhythm(project, user, pace, day, hour)


def _revoke(ids):
    from reNgine.celery import app
    for task_id in ids or []:
        app.control.revoke(task_id, terminate=True, signal='SIGKILL')


def stop_scan(scan, user):
    from reNgine.utilities.database import create_scan_activity
    from startScan.models import ScanActivity
    scan.scan_status, scan.stop_scan_date, scan.aborted_by = ABORTED_TASK, timezone.now(), user
    scan.save(update_fields=['scan_status', 'stop_scan_date', 'aborted_by'])
    create_scan_activity(scan.id, 'Scan aborted', SUCCESS_TASK)
    _revoke(scan.celery_ids)
    ScanActivity.objects.filter(scan_of=scan, status=RUNNING_TASK).update(status=ABORTED_TASK, time=timezone.now())


def stop_subscan(subscan):
    from startScan.models import ScanActivity
    subscan.status, subscan.stop_scan_date = ABORTED_TASK, timezone.now()
    subscan.save(update_fields=['status', 'stop_scan_date'])
    _revoke(subscan.celery_ids)
    ScanActivity.objects.filter(scan_of=subscan.scan_history, status=RUNNING_TASK, celery_id__in=subscan.celery_ids or []
                                ).update(status=ABORTED_TASK, time=timezone.now())


def _remove(*folders):
    """Delete folders of results. The files are only visible from the worker, so it is
    the one that deletes them. Nothing outside the results folder is ever accepted."""
    from reNgine.tasks import run_command
    base = os.path.normpath(settings.RENGINE_RESULTS)
    safe = [f for f in (os.path.normpath(str(x)) for x in folders if x)
            if f.startswith(base + os.sep) and re.fullmatch(r'[\w./:\-]+', f)]
    if safe:
        run_command.apply_async(args=('rm -rf -- ' + ' '.join(safe),))
    return len(safe)


def delete_scan(scan):
    _remove(scan.results_dir)
    scan.delete()


def delete_domain(domain):
    from easm.data import planned
    for task in planned(domain.project):  # they would fail at every run
        if task.domain_id == domain.id:
            task.delete()
    _remove(Path(settings.RENGINE_RESULTS) / domain.name)
    domain.delete()


def delete_screenshots(project):
    from startScan.models import EndPoint, ScanHistory
    folders = ScanHistory.objects.filter(domain__project=project).exclude(results_dir='').values_list('results_dir', flat=True)
    _remove(*(Path(f) / 'screenshots' for f in folders))
    return EndPoint.objects.filter(target_domain__project=project).exclude(
        screenshot_path=None).exclude(screenshot_path='').update(screenshot_path=None)


def test_address(host, tests):
    """Start the chosen tests on one address. Returns (started, refusal)."""
    from reNgine.asm.scope import is_subscan_allowed
    from reNgine.tasks import initiate_subscan
    from scanEngine.models import EngineType
    if host.scan_history_id is None:
        return 0, 'Le scan qui a vu cette adresse a été supprimé. Lancez « Vérifier le connu », puis réessayez.'
    allowed, reason = is_subscan_allowed(host)
    if not allowed:
        return 0, 'Cette adresse est hors du périmètre autorisé.'
    started = 0
    engines = list(EngineType.objects.all())
    for test, _label, name in ONE_ADDRESS:
        if test not in tests:
            continue
        engine = (next((e for e in engines if e.engine_name.strip().lower() == name.lower()), None)
                  or next((e for e in engines if test in e.tasks), None))
        if engine is None:
            return started, 'Aucun moteur ne contient ce test.'
        initiate_subscan.apply_async(kwargs={'subdomain_id': host.id, 'scan_type': test, 'engine_id': engine.id})
        started += 1
    return started, ''


def add_domains(project, text, description='', group=None):
    """One name, address, range or web address per line. Returns (added, [(line, why not)])."""
    import validators
    from reNgine.asm.scope import is_host_allowed
    from reNgine.utilities.data import get_ip_info, get_ips_from_cidr_range
    from startScan.models import EndPoint, IpAddress
    from targetApp.models import Domain
    from urllib.parse import urlparse
    added, refused = [], []
    for line in dict.fromkeys(x.strip() for x in re.split(r'[\s,;]+', text or '') if x.strip()):
        url, names = None, []
        if '://' in line:
            url = line if validators.url(line) else None
            name = urlparse(line).hostname if url else ''
            names = [name] if name else []
        elif validators.domain(line):
            names = [line.lower()]
        elif validators.ipv4(line) or validators.ipv6(line):
            names = [line]
        elif validators.ipv4_cidr(line) or validators.ipv6_cidr(line):
            try:
                if int(line.rsplit('/', 1)[1]) < (24 if '.' in line else 120):
                    refused.append((line, 'plage trop grande, 256 adresses au maximum'))
                    continue
                names = [str(ip) for ip in get_ips_from_cidr_range(line)]
            except (ValueError, TypeError):
                names = []
        if not names:
            refused.append((line, 'ce n’est ni un domaine, ni une IP, ni une adresse web'))
            continue
        for name in names:
            if not is_host_allowed(project, name)[0]:
                refused.append((name, 'hors du périmètre autorisé'))
                continue
            existing = Domain.objects.filter(name=name).first()
            if existing:
                # Names are unique for the whole platform: say it without naming the project.
                refused.append((name, 'déjà dans la liste' if existing.project_id == project.id else 'déjà suivi par un autre projet'))
                if existing.project_id == project.id and group is not None:
                    group.domains.add(existing)
                continue
            is_ip = bool(validators.ipv4(name) or validators.ipv6(name))
            domain = Domain.objects.create(name=name, project=project, description=description or None,
                                           ip_address_cidr=name if is_ip else None, insert_date=timezone.now())
            if group is not None:
                group.domains.add(domain)
            if is_ip and (found := get_ip_info(name)):
                ip, _x = IpAddress.objects.get_or_create(address=name)
                ip.reverse_pointer, ip.is_private, ip.version = found.reverse_pointer, found.is_private, found.version
                ip.save()
            if url:
                EndPoint.objects.get_or_create(target_domain=domain, http_url=url)
            added.append(name)
    return added, refused


def parse_moment(day, hour):
    """Date and time typed in a form, in the time zone of the server."""
    try:
        return timezone.make_aware(datetime.strptime(f'{day} {hour or "00:00"}', '%Y-%m-%d %H:%M'))
    except (TypeError, ValueError):
        return None


DEFENDER_PROMPT = """
You help the defenders of this server. You never describe how to attack it.
From the facts below (address, page title, open ports, technologies), say in {language},
in at most 200 words:
1. what to close or restrict first, and why;
2. what to update or check on the server;
3. what question to ask the team that owns it.
Use short sentences and a list. Only use the facts given. If a fact is missing, say so.
"""


def advise(host, language):
    """What to secure first on this address, written by the chosen AI model."""
    from easm.data import ports_of
    from reNgine.llm.llm import LLMAttackSuggestionGenerator
    from reNgine.llm.utils import get_default_llm_model
    writer = LLMAttackSuggestionGenerator()
    prompt = DEFENDER_PROMPT.format(language='English' if language == 'en' else 'French')
    writer.config = {**writer.config, 'prompts': {**writer.config['prompts'], 'attack': prompt}}
    facts = '\n'.join((
        f'Address: {host.name}', f'Page title: {host.page_title or "unknown"}', f'HTTP status: {host.http_status}',
        'Open ports: ' + (', '.join(f'{p.number} {p.service_name or ""}'.strip() for p in ports_of(host)) or 'none known'),
        'Technologies: ' + (', '.join(t.name for t in host.technologies.all()) or 'unknown'),
        f'Web server: {host.webserver or "unknown"}'))
    model = get_default_llm_model()
    answer = writer.get_attack_suggestion(facts, model)
    text = (answer.get('description') or '').strip() if answer.get('status') else ''
    if text:
        host.attack_surface = f'[LLM:{model}]\n{text}'
        host.save(update_fields=['attack_surface'])
    return bool(text)
