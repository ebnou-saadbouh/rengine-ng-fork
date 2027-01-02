"""The IP ranges of the company: who owns the addresses behind our names, and what else
the same owner has.

The Internet registries publish who each range was given to (RDAP, RFC 9082 and 9083;
the right registry is found with the list of IANA, RFC 9224). RIPEstat says which network
(AS) announces a range. Only IP addresses, AS numbers and public handles are sent to
them, and nothing at all to the ranges themselves.

A range is a question, like the other names of « À examiner » (reNgine/asm/leads.py):
  - our address is in it and its owner has a name like ours        strong
  - the registry gives it to that same owner                       medium
  - it is announced by a network whose owner has a name like ours  medium
  - several of our addresses are in it, and it is small            weak
Once a person answered « À nous », a button looks for the machines of the range.
"""
import json
import logging
import os
import re
import subprocess
import tempfile
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from ipaddress import ip_address, ip_network, summarize_address_range
from urllib.parse import quote

import requests
from django.core.cache import cache
from django.utils import timezone

logger = logging.getLogger(__name__)

REGISTRIES = 'https://data.iana.org/rdap/ipv{}.json'
ROUTES = 'https://stat.ripe.net/data/{}/data.json'
FRESH = timedelta(days=30)
AT_ONCE = 60         # questions about addresses in one go; the others wait for the next one
WIDEST = {4: 16, 6: 32}  # larger than a /16, a range belongs to an operator
SMALL = 32           # several of our addresses in a range this small mean something; a /24 of a host does not
TOO_LONG = timedelta(hours=2)

STRONG, MEDIUM, WEAK = 3, 2, 1


class Silent(Exception):
    """The registry did not answer: nothing can be said, and nothing is written."""


# ------------------------------------------------------------------ the registries

def public(ip):
    return ip.is_global


def _get(url, **params):
    """The JSON of a public registry. None when it does not know what was asked."""
    try:
        answer = requests.get(url, params=params or None, timeout=(5, 15),
                              headers={'Accept': 'application/rdap+json, application/json', 'User-Agent': 'easm'})
        if answer.status_code == 404:
            return None
        answer.raise_for_status()
        data = answer.json()
    except (requests.RequestException, ValueError) as e:
        raise Silent(f'{url}: {type(e).__name__}') from e
    if not isinstance(data, dict):
        raise Silent(f'{url}: not an object')
    data['@from'] = answer.url  # a registry may send us to another one
    return data


def _registry(ip):
    """The RDAP server in charge of an address: the longest range that contains it."""
    key = f'asm-registries-{ip.version}'
    rows = cache.get(key)
    if rows is None:
        rows = []
        for ranges, urls in (_get(REGISTRIES.format(ip.version)) or {}).get('services') or []:
            url = next((u for u in urls if u.startswith('https://')), None)
            rows += [(r, url.rstrip('/')) for r in ranges if url]
        cache.set(key, rows, 24 * 3600)
    inside = [(ip_network(r).prefixlen, url) for r, url in rows if ip in ip_network(r)]
    return max(inside)[1] if inside else None


def _card(entity):
    """(name, kind) of a contact, written as a jCard (RFC 7095)."""
    card = entity.get('vcardArray') or []
    lines = {x[0]: x[3] for x in (card[1] if len(card) > 1 else []) if len(x) > 3}
    name = lines.get('org') or lines.get('fn') or ''
    return (name[0] if isinstance(name, list) and name else name if isinstance(name, str) else '').strip(), lines.get('kind')


def _read(data, server):
    """What we keep of a range. People are left out: only organisations are named."""
    holders = [(name, e.get('handle') or '') for e in data.get('entities') or []
               for name, kind in [_card(e)] if 'registrant' in (e.get('roles') or []) and name and kind == 'org']
    lines = [line.strip() for r in data.get('remarks') or [] for line in r.get('description') or []
             if line and '@' not in line and '://' not in line][:4]
    name = (data.get('name') or '').strip()
    owner, handle = holders[0] if holders else (lines[0] if lines else name, '')
    return {'name': name[:255], 'owner': owner[:255], 'handle': handle[:100], 'server': server[:200], 'country': (data.get('country') or '')[:10],
            'about': [x[:255] for x in dict.fromkeys([name, *(n for n, _h in holders), *lines]) if x]}


def _ask_owner(ip, server):
    """Ask who an address belongs to, and write it. None when the registry has nothing."""
    from startScan.models import Network
    data = _get(f'{server}/ip/{ip}')
    try:
        first, last = ip_address(data['startAddress']), ip_address(data['endAddress'])
        if not first <= ip <= last:
            return None
    except (TypeError, KeyError, ValueError):
        return None
    now = timezone.now()
    for old in [n for n in Network.objects.filter(looked_at__lt=now - FRESH) if ip in _Span(n)]:
        old.delete()  # the range was cut or given to somebody else
    return Network.objects.update_or_create(first=str(first), last=str(last), defaults={
        **_read(data, str(data['@from']).split('/ip/')[0]), 'asn': None, 'as_name': '', 'others': None, 'announced': None, 'looked_at': now})[0]


def _ask_route(net, ip):
    """Which network announces the range on the Internet."""
    found = ((_get(ROUTES.format('network-info'), resource=str(ip), sourceapp='easm') or {}).get('data') or {}).get('asns') or []
    net.asn = int(found[0]) if found else 0
    if net.asn:
        net.as_name = (((_get(ROUTES.format('as-overview'), resource=f'AS{net.asn}', sourceapp='easm') or {}).get('data') or {}).get('holder') or '')[:255]
    net.save(update_fields=['asn', 'as_name'])


def _ask_others(net):
    """The other ranges of the same organisation: its card lists them (RFC 9083, 5.1)."""
    net.others = []
    if net.handle:
        card = _get(f'{net.server}/entity/{quote(net.handle, safe="")}') or {}
        for row in (card.get('networks') or [])[:100]:
            if row.get('startAddress') and row.get('endAddress'):
                net.others.append([row['startAddress'], row['endAddress'], row.get('name') or ''])
    net.save(update_fields=['others'])


def _ask_announced(net):
    data = (_get(ROUTES.format('announced-prefixes'), resource=f'AS{net.asn}', sourceapp='easm') or {}).get('data') or {}
    net.announced = [p['prefix'] for p in data.get('prefixes') or [] if p.get('prefix')][:200]
    net.save(update_fields=['announced'])


# ------------------------------------------------------------- is it a name like ours?

LEGAL = set('sa sas sarl sasu snc srl spa ltd limited llc inc plc gmbh ag bv nv co corp corporation company cie societe group groupe holding '
            'the of and de du la le les des et a an l d'.split())
# Alone, these words name nobody.
COMMON = set('bank banque network networks reseau net telecom telecoms service services internet data center centre datacenter cloud online web '
             'mobile digital national nationale international internationale direct customer client clients business global world africa afrique '
             'europe france hosting host server servers system systems security info mail shop app pay public office agency team'.split())
HIDDEN = re.compile(r'privacy|redact|proxy|masked|protect|withheld|disclos|whoisguard|not available|n/a|registrar', re.I)


def _words(text):
    plain = unicodedata.normalize('NFKD', text or '').encode('ascii', 'ignore').decode().lower()
    return [w for w in re.findall(r'[a-z0-9]+', plain)]


def marks(project):
    """The names we are known by: the words of our domains and of their holder."""
    from reNgine.asm.leads import registered
    from targetApp.models import Domain
    out = set()
    for d in Domain.objects.filter(project=project).select_related('domain_info__registrant', 'domain_info__registrar'):
        out.add(tuple(_words(registered(d.name).split('.')[0])))
        info = d.domain_info
        holder = (info.registrant.organization or '') if info and info.registrant else ''
        seller = (info.registrar.name or '') if info and info.registrar else ''
        if holder and not HIDDEN.search(holder):
            mark = tuple(w for w in _words(holder) if w not in LEGAL)
            if not resembles([seller], {mark}):  # bought in the name of the seller: says nothing of us
                out.add(mark)
    return {m for m in out if len(''.join(m)) >= 3 and not all(w in COMMON or w in LEGAL or len(w) < 2 for w in m)}


def resembles(texts, ours):
    """Is one of our names in these texts? All its words, or the whole of it in one piece."""
    words = {x for t in texts for w in _words(t) for x in (w, w.rstrip('0123456789'))}
    pieces = [''.join(_words(t)) for t in texts]
    return any(m and (set(m) <= words or len(''.join(m)) >= 6 and any(''.join(m) in p for p in pieces)) for m in ours)


# ------------------------------------------------------------------ what we know of them

class _Span:
    """The addresses from the first to the last one of a range."""

    def __init__(self, net):
        self.first, self.last = ip_address(net.first), ip_address(net.last)

    def __contains__(self, ip):
        return ip.version == self.first.version and self.first <= ip <= self.last

    @property
    def size(self):
        return int(self.last) - int(self.first) + 1


def _blocks(first, last):
    """A range written the usual way: 203.0.113.0/24. Empty for a range too large to be ours."""
    try:
        blocks = list(summarize_address_range(ip_address(first), ip_address(last)))
    except (ValueError, TypeError):
        return []
    return blocks if min(b.prefixlen for b in blocks) >= WIDEST[blocks[0].version] else []


def addresses(project):
    """The public addresses that our names lead to, and the ones added by a person."""
    from startScan.models import IpAddress, Subdomain
    from targetApp.models import Domain
    texts = set(IpAddress.objects.filter(is_cdn=False, ip_addresses__in=Subdomain.objects.filter(target_domain__project=project))
                .order_by().values_list('address', flat=True).distinct())
    texts |= set(Domain.objects.filter(project=project).values_list('name', flat=True))
    out = set()
    for text in texts:
        try:
            ip = ip_address(text or '')
        except ValueError:
            continue
        if public(ip):
            out.add(ip)
    return sorted(out, key=lambda ip: (ip.version, ip))


def owners(ips):
    """{address: Network} for the addresses whose owner is known, the narrowest range first."""
    from startScan.models import Network
    rows = sorted(((_Span(n), n) for n in Network.objects.all()), key=lambda x: x[0].size)
    out = {}
    for text in ips:
        try:
            ip = ip_address(str(text))
        except ValueError:
            continue
        net = next((n for span, n in rows if ip in span), None)
        if net:
            out[str(text)] = net
    return out


def suggest(project):
    """{range: [{'why', 'via', 'strength'}]}, read from what the registries already said."""
    mine = addresses(project)
    known, ours = owners(mine), marks(project)
    inside, rows = {}, {}
    for ip in mine:
        if net := known.get(str(ip)):
            inside.setdefault(net.pk, []).append(str(ip))
            rows[net.pk] = net
    out = {}

    def add(block, why, via, strength):
        reasons = out.setdefault(block, [])
        if not any(r['why'] == why for r in reasons):
            reasons.append({'why': why, 'via': via, 'strength': strength})

    for key, net in rows.items():
        like, ips = resembles(net.about, ours), inside[key]
        here = ', '.join(ips[:3]) + (f' (+{len(ips) - 3})' if len(ips) > 3 else '')
        for block in _blocks(net.first, net.last):
            if like:
                add(block, 'range', net.owner or net.name, STRONG)
            elif len(ips) >= 3 and _Span(net).size <= SMALL:
                add(block, 'range_many', net.owner or net.name, WEAK)
            if block in out and any(ip_address(ip) in block for ip in ips):
                add(block, 'range_inside', here, WEAK)
        for first, last, _name in (net.others or []) if like else []:
            for block in _blocks(first, last):
                if not any(r['why'] == 'range' for r in out.get(block, [])):  # said already, in a stronger way
                    add(block, 'range_owner', net.owner, MEDIUM)
        if net.as_name and resembles([net.as_name], ours):
            for prefix in net.announced or []:
                try:
                    block = ip_network(prefix)
                except ValueError:
                    continue
                if block.prefixlen >= WIDEST[block.version]:
                    add(block, 'range_as', f'AS{net.asn} ({net.as_name})', MEDIUM)
    # One question is enough for a range inside another one that is at least as likely.
    kept = []
    for block in sorted(out, key=lambda b: (-max(r['strength'] for r in out[b]), b.prefixlen)):
        if not any(block != k and block.version == k.version and block.subnet_of(k) for k in kept):
            kept.append(block)
    return {str(b): out[b] for b in kept}


def answered(project_id):
    """The ranges that a person answered about: [(range, Lead)], the narrowest first."""
    from startScan.models import LEAD_WAITING, Lead
    rows = [(ip_network(x.name), x) for x in Lead.objects.filter(project_id=project_id, kind='range').exclude(answer=LEAD_WAITING)]
    return sorted(rows, key=lambda x: -x[0].prefixlen)


def answer_for(ip, ranges):
    """The answer of the narrowest range that contains this address, or None."""
    asked = ip_address(ip)
    return next((x for net, x in ranges if net.version == asked.version and asked in net), None)


def hosts_of(project, block):
    """The addresses of the inventory in a range: {ip: [names]}"""
    from startScan.models import Subdomain
    net, out = ip_network(block), {}
    rows = Subdomain.objects.filter(target_domain__project=project).exclude(ip_addresses=None).order_by('name')
    for name, ip in rows.values_list('name', 'ip_addresses__address').distinct():
        try:
            if ip_address(ip or '') in net:
                out.setdefault(ip, []).append(name)
        except ValueError:
            continue
    return dict(sorted(out.items(), key=lambda x: ip_address(x[0])))


# ---------------------------------------------------------------- asking the registries

def running(project, lead=None):
    from startScan.models import NetworkSearch
    return NetworkSearch.objects.filter(project=project, lead=lead, done_at=None, asked_at__gt=timezone.now() - TOO_LONG).first()


def ask(project, user=None, lead=None):
    """Start the questions to the registries, or the search for the machines of a range,
    unless it is already running."""
    from reNgine.tasks import look_networks, sweep_network
    from startScan.models import NetworkSearch
    if row := running(project, lead):
        return row
    NetworkSearch.objects.filter(project=project, lead=lead).delete()
    row = NetworkSearch.objects.create(project=project, lead=lead, asked_by_name=user.username if user else '')
    (sweep_network if lead else look_networks).delay(row.id)
    return row


def look(search_id):
    """Ask who owns our addresses, then what else the owners that look like us have."""
    from reNgine.asm import leads
    from startScan.models import NetworkSearch
    row = NetworkSearch.objects.select_related('project').filter(pk=search_id, lead=None, done_at=None).first()
    if row is None:
        return None
    project, mute = row.project, {}

    def try_it(source, question, *args):
        """(True, answer), or (False, None). After two silences in a row, a source is left
        alone until the next time."""
        if mute.get(source, 0) < 2:
            try:
                answer, mute[source] = question(*args), 0
                return True, answer
            except Silent as e:
                mute[source] = mute.get(source, 0) + 1
                logger.warning('IP registry silent: %s', e)
        return False, None

    mine = addresses(project)
    for ip in mine:
        net = owners([ip]).get(str(ip))
        if net and timezone.now() - net.looked_at < FRESH:
            continue
        if row.asked >= AT_ONCE:
            break
        row.asked += 1
        ok, server = try_it('iana', _registry, ip)
        if server:
            ok, _net = try_it(server, _ask_owner, ip, server)
        row.silent += not ok
    ours = marks(project)
    seen = set()
    for ip, net in owners(mine).items():
        if net.pk in seen:
            continue
        seen.add(net.pk)
        if net.asn is None:
            try_it('routes', _ask_route, net, ip)
        if net.others is None and resembles(net.about, ours):
            try_it(net.server, _ask_others, net)
        if net.announced is None and net.asn and resembles([net.as_name], ours):
            try_it('routes', _ask_announced, net)
    row.problem = 'silent' if row.silent and row.silent >= row.asked / 2 else ''
    row.done_at = timezone.now()
    row.save()
    return leads.sync(project)


# ------------------------------------------------------------ the machines of our ranges

# The services that should not be open, then the usual doors: web, mail, VPN, telephony.
USUAL = (25, 53, 80, 110, 143, 443, 465, 587, 990, 993, 995, 1723, 4443, 5060, 5061, 7443, 8000, 8008, 8080, 8081, 8443, 8888, 9443, 10443)
SLICE, LARGEST_SWEEP = 256, 4096
SLICE_TIMEOUT = 15 * 60
RATE, WAIT = 150, 2  # connections at a time, like the scan, and seconds left to each to answer


def doors():
    """The ports that the search tries on each address."""
    from reNgine.asm.exposures import SENSITIVE
    return sorted({*SENSITIVE, *USUAL})


def can_sweep(block):
    net = ip_network(block)
    return net.version == 4 and net.num_addresses <= LARGEST_SWEEP


def _open_ports(ips, ports):
    """{ip: {ports}} of the machines that answer. Raises OSError when Naabu fails."""
    found = {}
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'addresses')
        with open(path, 'w') as f:
            f.write('\n'.join(ips))
        cmd = ['naabu', '-json', '-silent', '-list', path, '-p', ','.join(map(str, ports)), '-rate', str(RATE), '-timeout', f'{WAIT}s', '-retries', '1']
        try:
            run = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors='replace', timeout=SLICE_TIMEOUT, check=False)
        except subprocess.TimeoutExpired as e:
            raise OSError('naabu took too long') from e
    for line in run.stdout.splitlines():
        try:
            line = json.loads(line)
            found.setdefault(line['ip'], set()).add(int(line['port']))
        except (ValueError, KeyError, TypeError):
            continue
    if run.returncode and not found:
        raise OSError(f'naabu: {run.stderr.strip()[-300:]}')
    return {ip: p for ip, p in found.items() if ip in set(ips)}


def reverse_name(ip):
    """The name that the DNS gives to an address, '' when it has none."""
    from reNgine.asm import resolver
    try:
        return (resolver.ask(ip_address(ip).reverse_pointer, resolver.PTR).values or [''])[0][:255]
    except (resolver.NoAnswer, ValueError):
        return ''


def sweep(search_id):
    """Look for the machines of a range that a person recognised as ours, by a click.
    Ending the row stops it: nothing more is sent after the slice in progress."""
    from reNgine.asm.scope import is_host_allowed
    from startScan.models import LEAD_OURS, NetworkSearch
    mine = NetworkSearch.objects.filter(pk=search_id, done_at=None)
    row = mine.select_related('project', 'lead').first()
    if row is None or row.lead is None:
        return None
    if row.lead.answer != LEAD_OURS or not can_sweep(row.lead.name) or not is_host_allowed(row.project, row.lead.name)[0]:
        mine.update(problem='scope', done_at=timezone.now())
        return None
    ports, net = doors(), ip_network(row.lead.name)
    ips = [str(ip) for ip in (net.hosts() if net.num_addresses > 2 else net)]
    machines = []
    for start in range(0, len(ips), SLICE):
        part = ips[start:start + SLICE]
        try:
            found = _open_ports(part, ports)
        except OSError as e:
            logger.error('Search of a range failed: %s', e)
            mine.update(problem='tool', machines=machines, done_at=timezone.now())
            return None
        with ThreadPoolExecutor(max_workers=10) as pool:
            names = dict(zip(found, pool.map(reverse_name, found)))
        machines += [{'ip': ip, 'ports': sorted(found[ip]), 'name': names[ip]} for ip in sorted(found, key=ip_address)]
        if not mine.update(asked=min(start + SLICE, len(ips)), machines=machines):
            return None  # stopped by a person
    mine.update(done_at=timezone.now())
    return len(machines)
