"""Notice that a scanning tool crashed.

A tool that crashes prints nothing, exactly like a tool that finds nothing. The
step, then the scan, were therefore shown as successful although nothing had been
tested. Every command of a scan goes through reNgine.tasks.command, which reports
here how it ended. The task that ran it reads the list at its end and is marked as
failed (see RengineTask), but keeps what the tool had already found.
"""
import re
import threading
from contextlib import contextmanager

LABEL = {'nuclei': 'Nuclei', 'naabu': 'Naabu', 'httpx': 'httpx', 'ffuf': 'ffuf', 'crlfuzz': 'CRLFuzz',
         'dalfox': 'Dalfox', 's3scanner': 'S3Scanner', 'nmap': 'Nmap', 'subfinder': 'Subfinder', 'amass': 'Amass',
         'sublist3r': 'Sublist3r', 'oneforall': 'OneForAll', 'ctfr': 'CTFR', 'wafw00f': 'WAFW00F', 'EyeWitness': 'EyeWitness'}
# Checked on the installed versions: these end with 0 when a site is down, a port is
# closed or nothing is found. Anything else means that the test did not run. The
# other tools are less clear: only a missing program or a sudden end counts.
STRICT = ('nuclei', 'naabu', 'httpx', 'ffuf', 'crlfuzz')
# Two normal endings of these tools, although their code is 1.
NORMAL = {
    'naabu': 'no valid ipv4 or ipv6 targets were found',  # the names no longer exist
    'nuclei': 'no templates provided for scan',           # no test of this severity (see nuclei_scan)
}

_task = threading.local()  # local to the greenlet in gevent mode


@contextmanager
def watched():
    """Yields the list of the failures of the commands run in this block."""
    previous = getattr(_task, 'failures', None)
    _task.failures = []
    try:
        yield _task.failures
    finally:
        _task.failures = previous


def add(message):
    failures = getattr(_task, 'failures', None)
    if failures is not None and message not in failures:
        failures.append(message)


def note(cmd, return_code, errors='', output=''):
    """Called at the end of every command, except those stopped by a person."""
    if message := explain(cmd, return_code, errors, output):
        add(message)


@contextmanager
def starting(cmd):
    """Around the start of a command: a missing program ends the step with an exception."""
    try:
        yield
    except OSError as e:
        if tool := _tool(cmd):
            add(f"{LABEL[tool]} n'a pas pu démarrer : {e.strerror or e}"[:300])
        raise


def _tool(cmd):
    words = (cmd or '').split()
    name = words[0].rsplit('/', 1)[-1] if words else ''
    return name if name in LABEL else ''


def explain(cmd, return_code, errors='', output=''):
    """What to tell the operator, '' if the command ended normally."""
    tool = _tool(cmd)
    if not tool or not return_code or '-update-templates' in cmd.split():
        return ''
    not_started, killed = return_code in (126, 127), return_code < 0 or return_code > 128
    if tool in STRICT:
        if tool in NORMAL and NORMAL[tool] in (errors or ''):
            return ''
    elif not (not_started or killed):
        return ''
    if return_code in (-9, 137):
        return f"{LABEL[tool]} a été arrêté par le système, souvent par manque de mémoire."
    reason = _last_line(errors) or _last_line(output)
    return f"{LABEL[tool]} s'est arrêté en erreur (code {return_code})" + (f' : {reason}' if reason else '.')


def _last_line(text):
    text = re.sub(r'\x1b\[[0-9;]*m', '', text or '')
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    line = lines[-1] if lines else ''
    if line.startswith('{'):  # a result, not a message
        return ''
    return re.sub(r'^(\[\w+\]|\*)\s*', '', line)[:180]
