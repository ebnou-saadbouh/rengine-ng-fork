"""ASM fork: carry the old register over into the journal, without losing anything.

For each old row (identity: test + host):
- its past detections, still present in the scans, become journal entries with
  their real dates;
- its state and its decision are written as they are. A 'fixed' of the old rule
  (two scans without it) stays 'fixed' but is marked as not verified: the next
  scan rechecks it;
- if it covered several ports it becomes one row per port. The decision stays on
  the port that was displayed and is NOT copied to the others: a note asks a
  person to decide.

Not reversible (two rows cannot be merged back): restore the backup instead.
"""
from urllib.parse import urlparse

from django.db import migrations
from django.utils import timezone

SUCCESS = 2
LABELS = {'false_positive': 'Faux positif', 'risk_accepted': 'Risque accepté',
          'wont_fix': 'Ne pas corriger'}


def _parse(url):
    url = (url or '').strip()
    if url.startswith('httpss://'):
        url = 'https://' + url[9:]
    return urlparse(url if '://' in url else 'http://' + url)


def _identity(v):
    """(old key, host, port) of a raw finding."""
    what = (v['template_id'] or '').strip().lower() or (v['name'] or '').strip().lower()[:200]
    host, port = (v['subdomain__name'] or '').strip().lower(), None
    try:
        parsed = _parse(v['http_url']) if v['http_url'] else None
        if parsed is not None:
            host = host or (parsed.hostname or '').lower()
            if (v['type'] or '').lower() != 'dns':
                port = parsed.port or {'http': 80, 'https': 443}.get(parsed.scheme)
    except ValueError:
        pass
    host = host or (v['target_domain__name'] or '').strip().lower()
    return f'{what}|{host}', host, port


def _inputs(v, host, port):
    if (v['type'] or 'http').lower() != 'http':
        return [f'{host}:{port}' if port else host]
    try:
        parsed = _parse(v['http_url'])
    except ValueError:
        return []
    if not parsed.netloc:
        return []
    base, parts = f'{parsed.scheme}://{parsed.netloc}', [p for p in parsed.path.split('/') if p]
    return [base] + [f'{base}/{"/".join(parts[:i])}' for i in range(1, len(parts) + 1)]


def carry_over(apps, schema_editor):
    Row = apps.get_model('startScan', 'VulnerabilityLifecycle')
    Event = apps.get_model('startScan', 'VulnerabilityEvent')
    Vulnerability = apps.get_model('startScan', 'Vulnerability')
    now = timezone.now()

    for domain_id in list(Row.objects.order_by().values_list('domain_id', flat=True).distinct()):
        rows = {r.vuln_key: r for r in Row.objects.filter(domain_id=domain_id).select_related('disposition_by')}
        found = {}  # old key -> port -> {'scans': {scan id: ...}, 'last': raw finding}
        raw = (Vulnerability.objects
               .filter(scan_history__domain_id=domain_id, scan_history__scan_status=SUCCESS)
               .order_by('id').values(
                   'id', 'template_id', 'name', 'type', 'http_url', 'source', 'template', 'discovered_date',
                   'subdomain__name', 'target_domain__name', 'scan_history_id',
                   'scan_history__start_scan_date', 'scan_history__scan_type_id',
                   'scan_history__scan_type__engine_name'))
        for v in raw.iterator():
            key, host, port = _identity(v)
            if key not in rows:
                continue
            v['seen_at'] = v['discovered_date'] or v['scan_history__start_scan_date']
            v['inputs'] = _inputs(v, host, port)
            group = found.setdefault(key, {}).setdefault(port, {'scans': {}, 'last': v})
            known = group['scans'].get(v['scan_history_id'])
            if known is None or v['seen_at'] >= known['seen_at']:
                group['scans'][v['scan_history_id']] = v
            if v['seen_at'] >= group['last']['seen_at']:
                group['last'] = v

        for old_key, row in rows.items():
            groups = found.get(old_key) or {}
            shown = next((p for p, g in groups.items() if g['last']['id'] == row.last_vuln_id), None)
            if shown not in groups and groups:
                shown = max(groups, key=lambda p: groups[p]['last']['seen_at'])
            split = len(groups) > 1
            decided = row.disposition != 'remediate'
            scan_exists = any(row.last_seen_scan_id in g['scans'] for g in groups.values())
            for port in sorted(groups, key=lambda p: p != shown) or [None]:
                group = groups.get(port)
                main = port == shown or group is None
                note = ''
                if main:
                    new = row
                    if split and decided:
                        note = (f'Décision prise quand les ports {_ports(groups)} étaient sur une seule '
                                f'ligne. Vérifiez qu\'elle vaut bien pour ce port.')
                    elif row.disposition in ('risk_accepted', 'wont_fix') and not row.review_date:
                        note = 'Risque accepté sans date de fin. Choisissez une date.'
                else:
                    new = Row(domain_id=domain_id, template_id=row.template_id,
                              subdomain_name=row.subdomain_name, name=row.name, severity=row.severity,
                              priority_tier=row.priority_tier, status=row.status, times_seen=0,
                              engines_seen=[], disposition='remediate')
                    if decided:
                        note = (f'Ligne séparée du port {shown or "?"}, qui porte la décision '
                                f'« {LABELS.get(row.disposition, row.disposition)} ». '
                                f'À décider pour ce port.')
                _fill(new, old_key, port, group, note, scan_exists)
                new.save()
                _write(Event, new, group, now, row if main else None, note)


def _ports(groups):
    return ', '.join(str(p or 'sans numéro') for p in sorted(groups, key=lambda p: p or 0))


def _fill(row, old_key, port, group, note, scan_exists):
    row.review_note, row.fix_verified = note, False
    if group is None:  # its scans were deleted: the port is learnt at the next detection
        row.vuln_key = f'{old_key}|?'
        return
    last, scans = group['last'], sorted(group['scans'].values(), key=lambda v: v['seen_at'])
    row.vuln_key, row.port = f'{old_key}|{port or ""}', port
    if row.first_seen_date is None or row.pk is None or scans[0]['seen_at'] < row.first_seen_date:
        row.first_seen_date, row.first_seen_scan_id = scans[0]['seen_at'], scans[0]['scan_history_id']
    # The old register stored when it processed the scan, not when the scan saw it:
    # the real date wins, unless a later scan has been deleted since.
    if (row.last_seen_date is None or scans[-1]['seen_at'] > row.last_seen_date
            or scan_exists):
        row.last_seen_date, row.last_seen_scan_id = scans[-1]['seen_at'], scans[-1]['scan_history_id']
    row.times_seen = max(row.times_seen or 0, len(scans))
    for v in scans:
        if v['scan_history__scan_type_id'] not in row.engines_seen:
            row.engines_seen = row.engines_seen + [v['scan_history__scan_type_id']]
    row.last_vuln_id = last['id']
    same_scan = [v for v in scans if v['scan_history_id'] == last['scan_history_id']]
    row.recheck_data = {
        'source': last['source'] or '', 'type': (last['type'] or '').lower(),
        'template': last['template'] or '', 'url': last['http_url'] or '',
        'inputs': list(dict.fromkeys(i for v in same_scan for i in v['inputs']))[:10]}


def _write(Event, row, group, now, decided, note):
    events = [Event(
        lifecycle_id=row.pk, kind='seen', occurred_at=v['seen_at'], scan_id=v['scan_history_id'],
        details={'engine_id': v['scan_history__scan_type_id'], 'engine': v['scan_history__scan_type__engine_name']},
    ) for v in (group or {'scans': {}})['scans'].values()]
    if decided is not None and decided.disposition_at:
        by = decided.disposition_by
        events.append(Event(
            lifecycle_id=row.pk, kind='decision', occurred_at=decided.disposition_at,
            author=by, author_name=by.username if by else '',
            details={'disposition': decided.disposition, 'reason': decided.disposition_reason or '',
                     'review_date': decided.review_date.isoformat() if decided.review_date else None}))
    events.append(Event(
        lifecycle_id=row.pk, kind='imported', occurred_at=now, details={
            'status': row.status, 'times_seen': row.times_seen, 'engines': row.engines_seen,
            'first_seen': row.first_seen_date.isoformat() if row.first_seen_date else None,
            'first_seen_scan': row.first_seen_scan_id,
            'last_seen': row.last_seen_date.isoformat() if row.last_seen_date else None,
            'last_seen_scan': row.last_seen_scan_id, 'review_note': note}))
    Event.objects.bulk_create(events)


class Migration(migrations.Migration):

    dependencies = [('startScan', '0077_asm_journal')]

    operations = [migrations.RunPython(carry_over)]
