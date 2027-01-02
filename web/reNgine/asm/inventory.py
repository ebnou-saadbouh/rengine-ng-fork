"""Inventory: the addresses and their open ports, whatever happens to the scans.

The scanner describes an address once per scan (Subdomain). Deleting the scans used to
erase the addresses with them. Here:
  - KEEP_ADDRESSES: the last description of an address stays when its scan is deleted;
  - Asset: its first sighting and last answer, kept apart from the scans;
  - AssetPort: when each port was found open, and when it was closed.

A scan that was stopped leaves nothing behind: its addresses go away with it, unless
another scan knows them.
"""
import errno
import logging
import socket
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from django.db import models
from django.utils import timezone

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT = 5
# A port that stays silent on a server that says nothing at all is closed after this
# many looks, spread over at least a day (same rule as the vulnerabilities).
SILENT_LOOKS, SILENT_SPAN = 3, timedelta(hours=24)


# ------------------------------------------------------------------- addresses

def KEEP_ADDRESSES(collector, field, rows, using):
    """on_delete of Subdomain.scan_history: keep one row of each address that no other
    scan knows, without its scan. The other rows are deleted, as before."""
    from reNgine.definitions import FAILED_TASK, SUCCESS_TASK
    rows = list(rows.values_list('pk', 'target_domain', 'name', 'scan_history', 'scan_history__scan_status'))
    model, ended = field.model, (SUCCESS_TASK, FAILED_TASK)
    domains, scans = {r[1] for r in rows}, {r[3] for r in rows}
    others = model.objects.using(using).filter(target_domain__in=domains).exclude(scan_history__in=scans)
    known = set(others.filter(models.Q(scan_history=None) | models.Q(scan_history__scan_status__in=ended))
                .order_by().values_list('target_domain', 'name'))
    best = {}
    for pk, domain, name, _scan, status in rows:
        if domain is not None and status in ended and (domain, name) not in known:
            rank = (status == SUCCESS_TASK, pk)
            best[domain, name] = max(best.get((domain, name), rank), rank)
    keep = {pk for _ok, pk in best.values()}
    if keep:
        collector.add_field_update(field, None, list(model.objects.using(using).filter(pk__in=keep)))
    gone = [r[0] for r in rows if r[0] not in keep]
    if gone:
        models.CASCADE(collector, field, model.objects.using(using).filter(pk__in=gone), using)


def remember(scan_id):
    """Write the addresses seen by a finished scan, or by the test of one address."""
    from startScan.models import Asset, Subdomain
    seen = {}
    for domain, name, when, status in Subdomain.objects.filter(scan_history=scan_id, target_domain__isnull=False).exclude(
            name='').values_list('target_domain', 'name', 'discovered_date', 'http_status'):
        seen[domain, name] = (when or timezone.now(), status)
    domains = {d for d, _n in seen}
    first = {(d, n): x for d, n, x in Subdomain.objects.filter(target_domain__in=domains).order_by()
             .values('target_domain', 'name').annotate(x=models.Min('discovered_date')).values_list('target_domain', 'name', 'x')}
    known = {(a.domain_id, a.name): a for a in Asset.objects.filter(domain__in=domains)}
    new, old = [], []
    for (domain, name), (when, status) in seen.items():
        row = known.get((domain, name[:300]))
        if row is None:
            new.append(Asset(domain_id=domain, name=name[:300], first_seen=first.get((domain, name)) or when,
                             last_answered=when if status else None))
        elif status and (row.last_answered is None or row.last_answered < when):
            row.last_answered = when
            old.append(row)
    Asset.objects.bulk_create(new, ignore_conflicts=True)
    Asset.objects.bulk_update(old, ['last_answered'], batch_size=500)
    return len(new)


def forget(domain_id, name):
    """A person removes an address: nothing of it is kept."""
    from startScan.models import Asset, DnsFact, Exposure, Subdomain
    Subdomain.objects.filter(target_domain_id=domain_id, name=name).delete()
    DnsFact.objects.filter(domain_id=domain_id, name=name, kind='abandoned').delete()
    Asset.objects.filter(domain_id=domain_id, name=name).delete()
    Exposure.objects.filter(domain_id=domain_id, host=name, kind__in=('service', 'abandoned')).delete()


# ----------------------------------------------------------------------- ports

def look(ip, port):
    """One plain connection, closed at once: 'open', 'refused' (the server says no) or
    'silent' (no answer: stopped by a firewall, or server down)."""
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT):
            return 'open'
    except OSError as e:
        return 'refused' if e.errno == errno.ECONNREFUSED else 'silent'


def look_at(targets):
    """{(ip, port): answer} for a list of (ip, port), twenty at a time."""
    targets = sorted(set(targets))
    with ThreadPoolExecutor(max_workers=20) as pool:
        return dict(zip(targets, pool.map(lambda t: look(*t), targets)))


def note_look(row, answer, speaks, now):
    """Write one look at an open port. `speaks`: the same server answered elsewhere at
    that moment, so its silence is about this port only. Returns True when it is closed."""
    if answer == 'open':
        row.last_seen, row.missed, row.missed_since, row.closed_at = now, 0, None, None
    elif answer == 'refused' or speaks:
        row.closed_at = now
    else:
        row.missed, row.missed_since = row.missed + 1, row.missed_since or now
        if row.missed >= SILENT_LOOKS and now - row.missed_since >= SILENT_SPAN:
            row.closed_at = now
    row.save()
    return row.closed_at is not None


def _hide_closed(rows):
    """The screens read Port, which the scanner never cleaned: a port stayed open there
    for ever. Remove those that no address of the inventory shows open any more."""
    from startScan.models import AssetPort, Port
    for ip, number in {(r.ip, r.number) for r in rows}:
        if not AssetPort.objects.filter(ip=ip, number=number, closed_at=None).exists():
            Port.objects.filter(ip_address__address=ip, number=number).delete()


def record_ports(domain, hosts, found):
    """After a port scan. hosts: the names it looked at. found: {(name, ip): {ports}}.

    Ports known open that it does not report are looked at once more before anything is
    said: it may have missed them, or have been asked for other ports."""
    from startScan.models import Asset, AssetPort
    now = timezone.now()
    names = {h.lower() for h in hosts} | {n for n, _ip in found}
    assets = {a.name: a for a in Asset.objects.filter(domain=domain, name__in=names)}
    for name in {n for n, _ip in found} - set(assets):
        assets[name], _x = Asset.objects.get_or_create(domain=domain, name=name, defaults={'first_seen': now})
    rows = {(r.asset_id, r.ip, r.number): r for r in AssetPort.objects.filter(asset__in=assets.values())}
    for (name, ip), ports in found.items():
        for number in ports:
            row = rows.pop((assets[name].id, ip, number), None)
            if row is None:
                AssetPort.objects.get_or_create(asset=assets[name], ip=ip, number=number, defaults={'first_seen': now, 'last_seen': now})
            else:
                if row.closed_at:
                    row.first_seen = now  # opened again
                note_look(row, 'open', True, now)
    if not found:
        return []  # nothing answered anywhere: that is probably our own connection
    left = [r for r in rows.values() if r.closed_at is None]
    now_at = defaultdict(set)
    for name, ip in found:
        now_at[assets[name].id].add(ip)
    # The name leads to another server now: the old one may belong to someone else.
    moved = [r for r in left if now_at[r.asset_id] and r.ip not in now_at[r.asset_id]]
    stay = [r for r in left if r not in moved]
    answers, speaking = look_at((r.ip, r.number) for r in stay), {ip for _n, ip in found}
    closed = []
    for row in moved:
        row.closed_at = now
        row.save()
        closed.append(row)
    closed += [r for r in stay if note_look(r, answers[r.ip, r.number], r.ip in speaking, now)]
    _hide_closed(closed)
    if closed:
        logger.info('ASM inventory: %d port(s) closed for %s', len(closed), domain)
    return closed


def look_again(rows):
    """Look at a few ports now (button).
    Returns {row id: 'present' | 'absent' | 'silent' | 'offline' (our own connection is down)}"""
    from reNgine.asm.recheck import _own_connection_works
    from startScan.models import AssetPort
    now, rows = timezone.now(), list(rows)
    witnesses = defaultdict(set)
    for ip, number in AssetPort.objects.filter(ip__in={r.ip for r in rows}, closed_at=None).values_list('ip', 'number'):
        witnesses[ip].add(number)
    for row in rows:  # the usual doors of a server, to know whether it answers us at all
        witnesses[row.ip] |= {80, 443}
    answers = look_at([(ip, n) for ip, numbers in witnesses.items() for n in numbers] + [(r.ip, r.number) for r in rows])
    out, online = {}, any(a != 'silent' for a in answers.values()) or _own_connection_works()
    for row in rows:
        if not online:
            out[row.id] = 'offline'
            continue
        speaks = any(answers[row.ip, n] != 'silent' for n in witnesses[row.ip] if n != row.number)
        answer = answers[row.ip, row.number]
        closed = note_look(row, answer, speaks, now)
        out[row.id] = 'present' if answer == 'open' else 'absent' if closed else 'silent'
    _hide_closed([r for r in rows if r.closed_at])
    return out
