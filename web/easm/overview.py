"""First page: the whole surface at a glance. Everything is read in one pass over the
addresses, because it is the page opened the most."""
from collections import defaultdict
from datetime import timedelta

from django.db.models import Count, Q
from django.urls import reverse
from django.utils import timezone

from easm import data, expositions, stats, story
from easm.i18n import _, counted
from reNgine.asm.exposures import SENSITIVE

DAY = timedelta(days=1)
CELLS = 3000  # squares drawn at most: beyond, the list and its filters are the right tool
STATES = {'urg': 'urgente', 'todo': 'à traiter', 'ok': 'rien à traiter', 'off': 'ne répond pas'}
LENSES = (('', 'Toutes'), ('urg', 'Urgentes'), ('todo', 'À traiter'), ('new', 'Nouvelles'), ('sens', 'Service sensible'), ('off', 'Ne répondent pas'))


def hosts(project):
    return list(data.hosts(project).select_related('target_domain').order_by('name')
                .prefetch_related('ip_addresses__ports', 'ip_addresses__geo_iso', 'technologies'))


def surface(project, rows, exposures):
    """One square per address, grouped by domain, the most urgent first:
    ({lens: number}, [{'domain', 'n', 'cells', 'size'}], number not drawn)"""
    touched, base = {h for x in exposures for h in x.hosts}, reverse('easm_asset', args=[project.slug, 0])[:-2]
    recent, rank = timezone.now() - 7 * DAY, {k: i for i, k in enumerate(STATES)}
    groups, numbers = defaultdict(list), defaultdict(int)
    for h in rows:
        up = bool(h.http_status or h.has_port)
        state = 'urg' if (h.worst or 9) <= 2 else 'todo' if h.waiting or h.name in touched else 'ok' if up else 'off'
        tags = {state}
        if h.first and h.first > recent:
            tags.add('new')
        if any(p.number in SENSITIVE for p in data.ports_of(h)):
            tags.add('sens')
        if not up:
            tags.add('off')
        for tag in tags | {''}:
            numbers[tag] += 1
        groups[h.target_domain].append({'url': f'{base}{h.pk}/', 'name': h.name, 'state': state, 'tags': ' '.join(sorted(tags)), 'word': _(STATES[state])})
    out, left = [], CELLS
    for domain, cells in sorted(groups.items(), key=lambda x: (-len(x[1]), x[0].name)):
        cells.sort(key=lambda c: (rank[c['state']], c['name']))
        out.append({'domain': domain, 'n': len(cells), 'cells': cells[:max(left, 0)]})
        left -= len(cells)
    size = 'xs' if len(rows) > 900 else 'md' if len(rows) > 250 else ''
    step = {'': 30, 'md': 23, 'xs': 15}[size]
    for line in out:  # a big domain takes the whole width, two small ones share it
        line['width'] = min(max(150, round((line['n'] * step * step * 2.2) ** .5)), 900)
    return [{'key': k, 'label': label, 'n': numbers[k]} for k, label in LENSES], [x for x in out if x['cells']], max(0, -left), size


def first_things(project, exposures, limit=7):
    """What to look at first: urgent findings, then what is exposed, then the rest."""
    todo = data.todo(project).order_by('priority_tier', '-severity', 'first_seen_date')
    urgent = list(todo.filter(priority_tier__lte=2)[:limit])
    rows = [('finding', x) for x in urgent]
    rows += [('exposition', x) for x in sorted(exposures, key=expositions.weight)[:max(2, limit - len(rows) - 2)]][:limit - len(rows)]
    if len(rows) < limit:
        rows += [('finding', x) for x in todo.exclude(pk__in=[u.pk for u in urgent])[:limit - len(rows)]]
    return rows


def frequent(project):
    """The same findings counted in four ways."""
    from startScan.models import CveId, CweId, Vulnerability, VulnerabilityTags
    current = Vulnerability.objects.filter(pk__in=data.todo(project).values('last_vuln'))

    def common(model, field):
        rows = model.objects.filter(**{f'{field}__in': current}).annotate(n=Count(field, filter=Q(**{f'{field}__in': current})))
        return [{'label': r.name, 'n': r.n, 'url': _to(project, 'search', f'?q={r.name}')} for r in rows.order_by('-n', 'name')[:8]]
    names = data.todo(project).order_by().values('name').annotate(n=Count('id')).order_by('-n', 'name')[:8]
    return {'names': [{'label': r['name'], 'n': r['n'], 'url': _to(project, 'findings', f'?q={r["name"]}')} for r in names],
            'cves': common(CveId, 'cve_ids'), 'cwes': common(CweId, 'cwe_ids'), 'tags': common(VulnerabilityTags, 'vuln_tags')}


def _to(project, name, query='', *args):
    return reverse(f'easm_{name}', args=[project.slug, *args]) + query


def activity(project, limit=8):
    """What happened lately: [{'when', 'css', 'text', 'url', 'side', 'shown': 'all find scan'}]"""
    from startScan.models import ExposureEvent
    find, scan = [], []
    for g in story.news(project, days=30, limit=limit)[0]:
        gone = g['status'] in ('fixed', 'not_exposed')
        find.append({'when': g['when'], 'css': 'ok' if gone else 'urg' if (g['tier'] or 9) <= 2 else 'todo',
                     'text': f'{_(g["label"])} : {g["name"]}' + (f' ({len(g["rows"])})' if g['more'] else ''), 'side': not g['more'],
                     'url': _to(project, 'findings', f'?status=all&q={g["name"]}') if g['more'] else _to(project, 'finding', '', g['lc'].pk)})
    for e in (ExposureEvent.objects.filter(exposure__domain__project=project, kind__in=('seen', 'back', 'worse', 'closed', 'confirmed'))
              .select_related('exposure').order_by('-at')[:limit]):
        find.append({'when': e.at, 'css': 'ok' if e.kind in ('closed', 'confirmed') else 'todo', 'side': True,
                     'text': expositions.told(e), 'url': _to(project, 'exposition', '', e.exposure_id)})
    rows = list(data.scans(project).exclude(scan_status__in=data.IN_PROGRESS)[:limit])
    changes = data.scan_changes([s.id for s in rows])
    for s in rows:
        new = changes.get(s.id, {}).get('new', 0)
        label = data.INCOMPLETE[0] if s.scan_status == 0 and s.some_done else data.SCAN_STATE[s.scan_status][0]
        scan.append({'when': s.stop_scan_date or s.start_scan_date, 'css': '' if s.scan_status == 2 else 'todo', 'side': False,
                     'text': f'{_("Scan")} {s.domain.name} : {_(label).lower()}' + (', ' + counted(new, '{n} nouvelle faille', '{n} nouvelles failles') if new else ''),
                     'url': _to(project, 'scan', '', s.id)})
    find.sort(key=lambda x: x['when'], reverse=True)
    both = sorted(find + scan, key=lambda x: x['when'], reverse=True)
    for name, some in (('all', both), ('find', find), ('scan', scan)):
        for x in some[:limit]:
            x['shown'] = f'{x.get("shown", "")} {name}'.strip()
    return [x for x in both if x.get('shown')]


def moves(project, rows):
    """Both periods at once: the page switches between them without a new request."""
    found, now = stats.moves(project, 30, rows), timezone.now()
    return [{'days': days, **{way: [(h, when) for h, when in found[way] if when > now - days * DAY] for way in ('in', 'out')}} for days in (7, 30)]
