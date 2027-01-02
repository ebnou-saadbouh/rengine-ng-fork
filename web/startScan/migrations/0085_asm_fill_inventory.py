"""Fill the inventory from the scans that are already there.

First sighting: the oldest row of each address. Ports: those shown today for the last
row of each address. Their real opening date was never stored: the date of that row is
used, which is the last time the scanner said something about them.
"""
from django.db import migrations
from django.db.models import Max, Min


def fill(apps, schema_editor):
    Subdomain, Asset, AssetPort = (apps.get_model('startScan', m) for m in ('Subdomain', 'Asset', 'AssetPort'))
    rows = Subdomain.objects.exclude(name='').filter(target_domain__isnull=False, discovered_date__isnull=False)
    ended = rows.filter(scan_history__scan_status__in=(0, 2))  # failed in part, or finished: not stopped
    answered = {(d, n): x for d, n, x in ended.filter(http_status__gt=0).order_by().values('target_domain', 'name')
                .annotate(x=Max('discovered_date')).values_list('target_domain', 'name', 'x')}
    Asset.objects.bulk_create([
        Asset(domain_id=d, name=n[:300], first_seen=x, last_answered=answered.get((d, n)))
        for d, n, x in ended.order_by().values('target_domain', 'name').annotate(x=Min('discovered_date'))
        .values_list('target_domain', 'name', 'x')], ignore_conflicts=True, batch_size=500)
    assets = {(a.domain_id, a.name): a.id for a in Asset.objects.all().only('id', 'domain_id', 'name')}
    ports = []
    last = ended.order_by('target_domain', 'name', '-id').distinct('target_domain', 'name')
    for row in last.prefetch_related('ip_addresses__ports').iterator(chunk_size=500):
        asset = assets.get((row.target_domain_id, row.name[:300]))
        for ip in row.ip_addresses.all():
            for port in ip.ports.all():
                if asset and ip.address and 0 < port.number < 65536:
                    ports.append(AssetPort(asset_id=asset, ip=ip.address[:45], number=port.number,
                                           first_seen=row.discovered_date, last_seen=row.discovered_date))
    AssetPort.objects.bulk_create(ports, ignore_conflicts=True, batch_size=500)


class Migration(migrations.Migration):
    dependencies = [('startScan', '0084_asm_inventory_exposures')]
    operations = [migrations.RunPython(fill, migrations.RunPython.noop)]
