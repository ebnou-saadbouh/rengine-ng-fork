"""Targeted recheck: run the very same test again, at the same address, and say
only what was proven.

    present       the test ran and found it again
    absent        the test ran, the service answered, nothing was found (twice)
    unreachable   the name no longer exists, or nothing answers on that port
    blocked       the test was refused, or several sites stopped answering us at
                  the same time: a person must look on the server
    inconclusive  anything else

The last two never change the state of the finding.

"Nothing found" is not a proof by itself. Nuclei reports it, without any error,
when a gateway answers 502 for a stopped server, when a firewall blocks us, and
when it could not send a single request (tests that need an external callback
server). So the trace of the requests really sent and the answers are read too.

Detection only: this replays a test that a scan already ran, nothing more, and
only if the nuclei team signed it. It goes through the scope guardrail like any scan.
"""

import json
import logging
import os
import re
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

NUCLEI_TIMEOUT = 180          # seconds, for one run of one test
CONNECT_TIMEOUT = 5
RETRY_DELAY = 2
PARALLEL = 4
AFTER_SCAN_BUDGET = 600       # seconds; what is left is rechecked after the next scan
IN_PROGRESS_MINUTES = 15

# Answers of a gateway or CDN in front of a server that no longer answers.
GATEWAY_DOWN = {502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 527, 530}
BLOCKED = {401, 403, 406, 429}
# Answers to the test itself that a firewall gives. Not 401: a page that now asks
# for a password is a repair.
REFUSED = {403, 406, 429}
# Block pages sent with an ordinary code, 200 for F5 (texts known by wafw00f).
BLOCK_PAGE = re.compile(
    r'the requested url was rejected\. please consult with your administrator'
    r'|incapsula incident id|web page blocked!?.{0,2000}attack id'
    r'|access to the requested url was blocked', re.I | re.S)
# One site that goes silent is probably switched off. Several at the same time
# rather means that a firewall ignores our address.
SILENT_SITES = 2
SILENT_WINDOW = timedelta(days=7)  # only sites that still answered recently count
_SAFE_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]*$')  # no list, no wildcard


def unsigned_tests(paths):
    """Those of these tests (relative to the templates folder) that the nuclei team
    did not sign. A test that is not there is left out: nothing is known about it.
    For display and to skip them; nuclei itself verifies the signatures."""
    from reNgine.definitions import NUCLEI_DEFAULT_TEMPLATES_PATH
    unsigned = set()
    for path in {p for p in paths if p}:
        try:
            text = (Path(NUCLEI_DEFAULT_TEMPLATES_PATH) / path).read_text(errors='replace')
        except OSError:
            continue
        if not re.search(r'^# digest: ', text, re.M):
            unsigned.add(path)
    return unsigned


def is_unsigned(lc):
    from reNgine.definitions import NUCLEI
    data = lc.recheck_data or {}
    return data.get('source') == NUCLEI and bool(unsigned_tests([data.get('template')]))


def why_not_recheckable(lc):
    """Reason, in the operator's words, or '' if a recheck can be run."""
    from reNgine.definitions import NUCLEI
    from startScan.models import DISPOSITION_NOT_OURS
    data = lc.recheck_data or {}
    if lc.disposition == DISPOSITION_NOT_OURS:
        return "Cet actif n'est pas à nous : aucun test ne lui est envoyé."
    if data.get('source') != NUCLEI:
        return ('La revérification existe seulement pour les failles trouvées par Nuclei.'
                if data.get('source') else
                'Adresse exacte du test inconnue. Elle sera enregistrée au prochain scan qui voit la faille.')
    if not _SAFE_ID.match(lc.template_id or '') or not data.get('inputs'):
        return 'Test ou adresse inconnus, revérification impossible.'
    if is_unsigned(lc):
        return "Test non officiel : il n'est plus lancé."
    return ''


def can_be_confirmed(lc):
    """Whether a person may close this finding: only where the tool cannot tell, so
    that a click never hides a flaw that the test still finds."""
    from startScan.models import (
        CHECK_BLOCKED, CHECK_INCONCLUSIVE, CHECK_UNREACHABLE, DISPOSITION_NOT_OURS,
        VULN_STATUS_ACTIVE, VULN_STATUS_FIXED)
    unverified = lc.status == VULN_STATUS_FIXED and not lc.fix_verified
    if not (lc.status in VULN_STATUS_ACTIVE or unverified) or lc.disposition == DISPOSITION_NOT_OURS:
        return False
    if why_not_recheckable(lc):
        return True
    return (lc.last_check_result in (CHECK_BLOCKED, CHECK_INCONCLUSIVE, CHECK_UNREACHABLE)
            and (lc.last_seen_date is None or lc.last_checked_at > lc.last_seen_date))


def refused_by_scope(lc):
    """Reason given by the scope guardrail, or ''. The address given to the test can
    be on another host than the finding (redirects), so every host is checked."""
    from reNgine.asm.scope import is_host_allowed, is_url_allowed
    project = lc.domain.project
    checks = [is_host_allowed(project, lc.subdomain_name)]
    checks += [is_url_allowed(project, address) for address in lc.recheck_data.get('inputs') or []]
    return next((why for allowed, why in checks if not allowed), '')


# --------------------------------------------------------------------------
# Network part: no database access, so that it can run in parallel
# --------------------------------------------------------------------------

def _connect(host, port):
    """'ok', 'no_name' (the name no longer exists), 'no_answer' or 'dns_error'."""
    try:
        addresses = {(i[0], i[4]) for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except socket.gaierror as e:
        gone = (socket.EAI_NONAME, getattr(socket, 'EAI_NODATA', socket.EAI_NONAME))
        return 'no_name' if e.errno in gone else 'dns_error'
    except (UnicodeError, OSError):
        return 'dns_error'
    for family, address in addresses:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(CONNECT_TIMEOUT)
                s.connect(address)
                return 'ok'
        except OSError:
            continue
    return 'no_answer'


def _own_connection_works():
    """Is it us? Without this, a network failure on our side would, day after day,
    make every finding look 'no longer exposed'. The hosts are the ones this tool
    already contacts for KEV and EPSS (see settings.ASM_CONNECTIVITY_HOSTS)."""
    from django.conf import settings
    return any(_connect(host, 443) == 'ok' for host in settings.ASM_CONNECTIVITY_HOSTS)


def _run_nuclei(target):
    """Run the test once. Returns (matched, http codes, block page?, error or None)."""
    with tempfile.TemporaryDirectory(prefix='asm-recheck-') as tmp:
        trace, answers = os.path.join(tmp, 'trace'), os.path.join(tmp, 'answers')
        # The JSON output only has the last answer of a test, hence -store-resp.
        cmd = ['nuclei', '-duc', '-disable-unsigned-templates', '-silent', '-j', '-or', '-ot', '-ms', '-tlog', trace,
               '-store-resp', '-store-resp-dir', answers,
               '-id', target['template_id'], '-t', target['template_path'], *target['options']]
        # A list file, not -u: nuclei splits the value of -u on commas.
        addresses = os.path.join(tmp, 'targets')
        Path(addresses).write_text('\n'.join(target['inputs']))
        cmd += ['-l', addresses]
        try:
            # Without DEVNULL, nuclei waits for targets on its standard input.
            run = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                 errors='replace', timeout=NUCLEI_TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            return False, [], False, 'Le test a dépassé le temps autorisé.'
        except OSError as e:
            return False, [], False, f'Nuclei ne démarre pas ({e.strerror}).'
        lines = _json_lines(run.stdout)
        sent = _json_lines(Path(trace).read_text(errors='replace')) if os.path.exists(trace) else []
        codes, block_page = _read_answers(answers)

    if any(line.get('matcher-status') for line in lines):
        return True, codes, False, None
    error = None
    if run.returncode != 0:
        error = ("Ce test n'existe plus dans les modèles Nuclei installés, ou sa signature n'est pas valide."
                 if 'no templates provided' in run.stderr else 'Nuclei a échoué.')
    elif not sent or not lines:
        error = "Le test n'a envoyé aucune requête."
    else:
        errors = [r.get('error') for r in sent if r.get('error') not in (None, '', 'none')]
        errors += [line['error'] for line in lines if line.get('error')]
        if errors:
            error = f"Une partie du test n'a pas abouti ({str(errors[0])[:120]})."
    return False, codes, block_page, error


def _read_answers(folder):
    """Codes of all the answers kept by nuclei, and whether one is a block page."""
    codes, block_page = set(), False
    for path in Path(folder).rglob('*.txt'):
        text = path.read_text(errors='replace')
        codes.update(int(code) for code in re.findall(
            r'^\[[^\]\n]+\] Dumped HTTP response .*\n\s*HTTP/\S+ (\d{3})', text, re.M))
        block_page = block_page or bool(BLOCK_PAGE.search(text))
    return sorted(codes), block_page


def _json_lines(text):
    out = []
    for line in text.splitlines():
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            out.append(value)
    return out


def _home_page_status(target):
    """HTTP status of the site itself, None if it gives no HTTP answer."""
    import requests
    parsed = urlparse(target['inputs'][0])
    if parsed.scheme not in ('http', 'https'):
        return None
    proxies = {'http': target['proxy'], 'https': target['proxy']} if target['proxy'] else None
    try:
        # Certificates are not verified, like nuclei: a bad one is a finding, not an obstacle.
        with requests.get(f'{parsed.scheme}://{parsed.netloc}/', headers=target['headers'],
                          timeout=CONNECT_TIMEOUT * 2, allow_redirects=False, stream=True,
                          verify=False, proxies=proxies) as answer:
            return answer.status_code
    except requests.RequestException:
        return None


def check_target(target):
    """Returns (result, reason, details): `answered` when the service answered us,
    `silent` when nothing at all came back, `codes` of the answers to the test."""
    from startScan.models import (
        CHECK_ABSENT, CHECK_BLOCKED, CHECK_INCONCLUSIVE, CHECK_PRESENT, CHECK_UNREACHABLE)
    no_answer, answered = {'answered': False}, {'answered': True}

    # 1. Does anything answer? Skipped for DNS tests, where a name that does not
    # resolve can be the finding itself, and behind a proxy, which hides it.
    if target['port'] and not target['proxy']:
        state = _connect(target['host'], target['port'])
        if state != 'ok':
            time.sleep(RETRY_DELAY)
            state = _connect(target['host'], target['port'])
        if state == 'dns_error':
            return CHECK_INCONCLUSIVE, 'La résolution du nom a échoué.', no_answer
        if state != 'ok':
            if not _own_connection_works():
                return CHECK_INCONCLUSIVE, 'Notre propre connexion Internet semble coupée.', no_answer
            if state == 'no_name':
                return CHECK_UNREACHABLE, "Ce nom de domaine n'existe plus.", no_answer
            return (CHECK_UNREACHABLE, f'Rien ne répond sur le port {target["port"]}.',
                    {**no_answer, 'silent': True})

    # 2. The same test. A single "nothing found" can be a glitch: it takes two.
    for _ in range(2):
        matched, codes, block_page, error = _run_nuclei(target)
        no_answer, answered = {**no_answer, 'codes': codes}, {**answered, 'codes': codes}
        if matched:
            return CHECK_PRESENT, 'Le même test trouve encore la faille.', answered

        # 3. Was the test refused, even in part? It says nothing about the flaw then.
        if target['type'] == 'http' and (block_page or set(codes) & REFUSED):
            return (CHECK_BLOCKED, 'Le site a refusé le test : faille corrigée, ou seulement protégée '
                                   'par un pare-feu ? À vérifier sur le serveur.', answered)
        if error:
            return CHECK_INCONCLUSIVE, error, no_answer if target['proxy'] else answered

        # 4. Was it really the service that answered?
        if target['type'] == 'http':
            home = _home_page_status(target)
            unusual = home != target['usual_status']
            if (home in GATEWAY_DOWN and unusual) or (codes and set(codes) <= GATEWAY_DOWN):
                return (CHECK_UNREACHABLE,
                        f'Le serveur derrière la passerelle ne répond plus (code {home or codes[0]}).',
                        no_answer)
            if home in BLOCKED and unusual:
                return (CHECK_BLOCKED, f"Le site refuse nos requêtes, même sa page d'accueil (code {home}). "
                                       'À vérifier sur le serveur.', answered)
            if home is None or (home >= 500 and unusual) or set(codes) & GATEWAY_DOWN:
                return CHECK_INCONCLUSIVE, 'Le site répond mal, impossible de conclure.', answered
    return CHECK_ABSENT, "Le service répond et le même test ne trouve plus la faille.", answered


# --------------------------------------------------------------------------
# Database part
# --------------------------------------------------------------------------

def _build_target(lc):
    """Everything check_target needs, with the configuration of the engine that saw
    the finding last (headers, timeouts, proxy)."""
    import yaml
    from reNgine.definitions import (
        CUSTOM_HEADER, NUCLEI_DEFAULT_TEMPLATES_PATH, RETRIES, TIMEOUT,
        USE_NUCLEI_CONFIG, VULNERABILITY_SCAN)
    from reNgine.settings import DEFAULT_HTTP_TIMEOUT, DEFAULT_RETRIES
    from reNgine.utilities.command import parse_custom_header
    from reNgine.utilities.file import is_nuclei_config_valid
    from reNgine.utilities.proxy import get_random_proxy
    from startScan.models import EndPoint

    scan = lc.last_seen_scan
    engine = getattr(scan, 'scan_type', None)
    config = (yaml.safe_load(engine.yaml_configuration) if engine else None) or {}
    vuln_config = config.get(VULNERABILITY_SCAN) or {}
    headers = parse_custom_header(vuln_config.get(CUSTOM_HEADER) or config.get(CUSTOM_HEADER) or {}) or {}
    timeout = vuln_config.get(TIMEOUT) or config.get(TIMEOUT, DEFAULT_HTTP_TIMEOUT)
    retries = vuln_config.get(RETRIES) or config.get(RETRIES, DEFAULT_RETRIES)
    proxy = get_random_proxy()

    options = []
    nuclei_config = str(Path.home() / '.config' / 'nuclei' / 'config.yaml')
    if (vuln_config.get('nuclei') or {}).get(USE_NUCLEI_CONFIG) and is_nuclei_config_valid(nuclei_config):
        options += ['-config', nuclei_config]
    for name, value in headers.items():
        options += ['-H', f'{name}: {value}']
    if timeout:
        options += ['-timeout', str(int(timeout))]
    if retries:
        options += ['-retries', str(int(retries))]
    if proxy:
        options += ['-proxy', proxy]

    data = lc.recheck_data
    folder = Path(NUCLEI_DEFAULT_TEMPLATES_PATH)
    template = folder / data['template'] if data.get('template') else folder
    parsed = urlparse(data['inputs'][0])
    usual = None
    if scan is not None and parsed.netloc:
        home = f'{parsed.scheme}://{parsed.netloc}'
        usual = (EndPoint.objects.filter(scan_history=scan, http_url__in=[home, f'{home}/'])
                 .values_list('http_status', flat=True).first())
    return {
        'host': lc.subdomain_name, 'port': lc.port, 'type': data.get('type') or 'http',
        'template_id': lc.template_id, 'inputs': data['inputs'],
        # Moved by a template update: search the whole folder for the same id.
        'template_path': str(template if template.is_file() else folder),
        'options': options, 'headers': {str(k): str(v) for k, v in headers.items()},
        'proxy': proxy, 'usual_status': usual,
    }


def _stopped_answering(lc, now):
    """Whether this site still answered shortly before it went silent. A site that
    was already down for weeks says nothing about our address."""
    from reNgine.asm.lifecycle import compute_state
    state = compute_state(lc.events.all())
    return bool(state.answered_at) and (state.silent_since or now) - state.answered_at <= SILENT_WINDOW


def _silent_together(silent, checked_hosts):
    """Targets of which several sites went silent at the same time, given the findings
    that just got no answer at all: {domain id: number of sites}."""
    from django.utils import timezone
    from startScan.models import (
        CHECK_BLOCKED, CHECK_UNREACHABLE, EVENT_CHECK, VULN_STATUS_ACTIVE, VulnerabilityLifecycle)
    now, hosts = timezone.now(), {}
    for lc in silent:
        if lc.subdomain_name not in hosts.get(lc.domain_id, ()) and _stopped_answering(lc, now):
            hosts.setdefault(lc.domain_id, set()).add(lc.subdomain_name)
    for domain_id, names in hosts.items():
        # The button checks one finding: the others were checked a little earlier.
        others = VulnerabilityLifecycle.objects.filter(
            domain_id=domain_id, status__in=VULN_STATUS_ACTIVE, last_checked_at__gte=now - SILENT_WINDOW,
            last_check_result__in=(CHECK_BLOCKED, CHECK_UNREACHABLE)).exclude(subdomain_name__in=checked_hosts)
        for lc in others:
            if lc.subdomain_name in names:
                continue
            last = lc.events.filter(kind=EVENT_CHECK).last()
            if last and (last.details or {}).get('silent') and _stopped_answering(lc, now):
                names.add(lc.subdomain_name)
    return {domain_id: len(names) for domain_id, names in hosts.items() if len(names) >= SILENT_SITES}


def recheck(rows, scan=None, author=None, budget=None):
    """Recheck these register rows and write the results.

    Returns {result: count}, plus 'refused' (guardrail, unsupported test) and
    'postponed' (out of time). One failure never stops the others."""
    from django.utils import timezone
    from reNgine.asm.lifecycle import record_check
    from startScan.models import CHECK_BLOCKED, CHECK_INCONCLUSIVE

    done, jobs = {}, []
    deadline = time.monotonic() + budget if budget else None

    def count(name):
        done[name] = done.get(name, 0) + 1

    def run(target):
        if deadline and time.monotonic() > deadline:
            return None
        started_at = timezone.now()
        try:
            return started_at, check_target(target)
        except Exception as e:
            logger.exception('ASM recheck failed: %s', e)
            return started_at, (CHECK_INCONCLUSIVE, 'Erreur interne pendant la vérification.', {})

    for lc in rows:
        refusal = target = None
        try:
            refusal = why_not_recheckable(lc) or refused_by_scope(lc)
            target = None if refusal else _build_target(lc)
        except Exception as e:
            logger.exception('ASM recheck: cannot prepare finding %s: %s', lc.pk, e)
        if target is None:
            logger.warning('ASM recheck: finding %s not checked: %s', lc.pk, refusal or 'see above')
            type(lc).objects.filter(pk=lc.pk).update(check_requested_at=None)
            count('refused')
        else:
            jobs.append((lc, target))

    def write(lc, target, started_at, result, reason, details):
        try:
            record_check(lc, result, started_at, scan=scan, author=author, details={
                'reason': reason, **details, 'test': target['template_id'], 'inputs': target['inputs']})
        except Exception as e:  # finding deleted meanwhile...
            logger.exception('ASM recheck: result of finding %s not written: %s', lc.pk, e)
            result = 'failed'
        count(result)

    silent, checked_hosts = [], set()
    with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
        for (lc, target), outcome in zip(jobs, pool.map(run, [t for _, t in jobs])):
            if outcome is None:
                count('postponed')
                continue
            checked_hosts.add(lc.subdomain_name)
            started_at, (result, reason, details) = outcome
            if details.get('silent'):
                silent.append((lc, target, started_at, result, reason, details))
            else:
                write(lc, target, started_at, result, reason, details)

    # Only now is it known how many sites went silent together.
    try:
        together = _silent_together([job[0] for job in silent], checked_hosts)
    except Exception as e:
        logger.exception('ASM recheck: cannot compare the silent sites: %s', e)
        together = None
    for lc, target, started_at, result, reason, details in silent:
        if together is None:
            result, reason = CHECK_INCONCLUSIVE, 'Erreur interne pendant la vérification.'
        elif lc.domain_id in together:
            result = CHECK_BLOCKED
            reason = (f'{together[lc.domain_id]} sites ont cessé de nous répondre en même temps : un pare-feu '
                      f'bloque peut-être notre adresse. À vérifier sur le serveur.')
        write(lc, target, started_at, result, reason, details)
    return done


def recheck_after_scan(scan_history_id, skip_hosts=None, budget=AFTER_SCAN_BUDGET):
    """After a scan: recheck what it did not report but is still open, and the
    'fixed' inherited from the old rule, which nobody ever verified. Findings a
    person marked as false positive or not ours are left alone, and so are the hosts
    the operator excluded from this scan (`skip_hosts`)."""
    from django.db.models import Case, F, IntegerField, Q, Value, When
    from startScan.models import (
        DISPOSITION_FALSE_POSITIVE, DISPOSITION_NOT_OURS, EVENT_SEEN, ScanHistory,
        VULN_STATUS_ACTIVE, VULN_STATUS_FIXED, VulnerabilityEvent, VulnerabilityLifecycle)
    scan = ScanHistory.objects.filter(pk=scan_history_id).first()
    if scan is None:
        return {}
    seen = VulnerabilityEvent.objects.filter(scan=scan, kind=EVENT_SEEN).values('lifecycle')
    rows = (VulnerabilityLifecycle.objects.filter(domain_id=scan.domain_id)
            .filter(Q(status__in=VULN_STATUS_ACTIVE) | Q(status=VULN_STATUS_FIXED, fix_verified=False))
            .exclude(pk__in=seen)
            .exclude(subdomain_name__in=[h.strip().lower() for h in skip_hosts or []])
            .exclude(disposition__in=[DISPOSITION_FALSE_POSITIVE, DISPOSITION_NOT_OURS])
            .select_related('domain__project', 'last_seen_scan__scan_type')
            # The urgent ones, then the oldest check first: when time runs out, the
            # rest gets its turn after the next scan instead of never.
            .annotate(turn=Case(When(priority_tier__lte=2, then=Value(0)), default=Value(1),
                                output_field=IntegerField()))
            .order_by('turn', F('last_checked_at').asc(nulls_first=True), 'priority_tier'))
    result = recheck(rows, scan=scan, budget=budget)
    logger.info('ASM recheck after scan %s: %s', scan_history_id, result or 'nothing to recheck')
    return result
