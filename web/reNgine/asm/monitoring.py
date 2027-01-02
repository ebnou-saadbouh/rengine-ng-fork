"""ASM monitoring launcher.

Recurring ASM monitoring should re-check the domain's KNOWN subdomain
inventory, not rediscover it from scratch (passive discovery alone misses
most assets). This launcher collects every subdomain already known for the
domain and feeds them to reNgine's native initiate_scan as
`imported_subdomains`, mirroring exactly what the scan view does.

Best used with an engine that has NO `subdomain_discovery` block, so no time
is wasted rediscovering: the scan just re-checks the whole known surface
(ports, crawl, nuclei) quickly.

INVENTORY_ENGINE discovers nothing by itself: without this list it would only
look at the main domain. So initiate_scan adds the list on its own, whatever the
way the scan was started (button, Initiate Scan, Rescan, schedule...).
"""

import logging

logger = logging.getLogger(__name__)

INVENTORY_ENGINE = 'ASM - Monitoring (inventory)'
# Discovers, then looks at everything: what is known is added to what it finds, else an
# address that the public sources forgot this time would not be looked at.
COMPLETE_ENGINE = 'ASM - Monitoring (fast)'


def uses_inventory(engine):
    """True for the engine that rechecks what is known instead of discovering."""
    return (engine.engine_name or '').strip().lower() == INVENTORY_ENGINE.lower()


def adds_inventory(engine):
    """True for the two ASM engines: they always look at the known addresses."""
    return uses_inventory(engine) or (engine.engine_name or '').strip().lower() == COMPLETE_ENGINE.lower()


def inventory_message(domain_name, count):
    """What to tell the person who starts this scan."""
    if count > 1:
        return f'Scan de surveillance ASM lancé pour {domain_name} ({count} adresses connues à revérifier).'
    return (f'Scan de surveillance ASM lancé pour {domain_name}, mais seul le domaine principal est connu. '
            "Lancez d'abord un scan complet pour découvrir ses sous-domaines.")


def get_known_subdomains(domain_id):
    """Return the sorted, de-duplicated list of real subdomain names ever found
    for this domain (its inventory).

    Only names that actually belong to the domain are kept (the apex itself or
    a '*.apex' subdomain). This drops IP addresses and stray entries that some
    discovery tools store as Subdomain rows, which reNgine's import step would
    reject anyway.
    """
    from startScan.models import Subdomain
    from targetApp.models import Domain

    apex = (Domain.objects.get(pk=domain_id).name or '').strip().lower().rstrip('.')
    names = (
        Subdomain.objects
        .filter(target_domain_id=domain_id)
        .exclude(name__isnull=True)
        .exclude(name='')
        .values_list('name', flat=True)
    )
    out = set()
    for n in names:
        nn = (n or '').strip().lower().rstrip('.')
        if nn == apex or nn.endswith('.' + apex):
            out.add(nn)
    return sorted(out)


def launch_monitoring_scan(domain_id, engine_id, initiated_by_id=None):
    """Launch a monitoring scan over the domain's known subdomain inventory.

    Mirrors reNgine's own view (create_scan_object + initiate_scan.apply_async),
    passing the inventory as imported_subdomains. Returns a dict with the new
    scan_history_id, the domain name and the number of imported subdomains.
    """
    from reNgine.definitions import LIVE_SCAN
    from reNgine.settings import RENGINE_RESULTS
    from reNgine.utilities.database import create_scan_object
    from reNgine.tasks import initiate_scan
    from startScan.models import ScanHistory
    from targetApp.models import Domain

    domain = Domain.objects.get(pk=domain_id)
    inventory = get_known_subdomains(domain_id)
    logger.info('ASM monitoring: %d known subdomains for %s', len(inventory), domain.name)

    scan_history_id = create_scan_object(
        host_id=domain_id,
        engine_id=engine_id,
        initiated_by_id=initiated_by_id,
    )
    scan = ScanHistory.objects.get(pk=scan_history_id)
    kwargs = {
        'scan_history_id': scan.id,
        'domain_id': domain.id,
        'engine_id': engine_id,
        'scan_type': LIVE_SCAN,
        'results_dir': RENGINE_RESULTS,
        'imported_subdomains': inventory,
        'out_of_scope_subdomains': [],
        'url_filter': '',
        'initiated_by_id': initiated_by_id,
    }
    initiate_scan.apply_async(kwargs=kwargs)
    return {'scan_history_id': scan.id, 'domain': domain.name, 'imported': len(inventory)}
