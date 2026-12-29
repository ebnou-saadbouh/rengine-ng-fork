"""One flaw seen twice: under the name of a site, and under its IP address.

The scanner tests both on purpose, since a server can answer differently on its bare
address. When the same test finds the same thing on the same port of both, there is
one flaw to repair: the screens show one line, under the name, with "also visible by
the IP". Nothing is merged in the register, each row keeps its own history. So the
line of the IP comes back by itself when the name no longer has the flaw but the
address still does: repaired behind the name, still reachable through the IP.
"""

# IPv4 or IPv6, for the database.
ADDRESS = r'^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)$'


def pairs(rows):
    """[(row of the IP, row of the name)] among these register rows (a queryset): same
    target, same test, same port, and a name that a scan saw on this IP."""
    from startScan.models import Subdomain
    by_ip = list(rows.filter(subdomain_name__regex=ADDRESS).exclude(port=None))
    if not by_ip:
        return []
    names = {}
    for domain, name, address in Subdomain.objects.filter(
            target_domain__in={lc.domain_id for lc in by_ip},
            ip_addresses__address__in={lc.subdomain_name for lc in by_ip},
    ).order_by().values_list('target_domain', 'name', 'ip_addresses__address').distinct():
        if name and name.lower() != address:
            names.setdefault((domain, address), set()).add(name.lower())
    by_name = {}
    for lc in rows.filter(domain__in={d for d, _ in names}, port__in={lc.port for lc in by_ip},
                          subdomain_name__in={n for found in names.values() for n in found}):
        by_name[(lc.domain_id, _test(lc), lc.port, lc.subdomain_name)] = lc
    found = []
    for ip in by_ip:
        for name in sorted(names.get((ip.domain_id, ip.subdomain_name), ())):
            if lc := by_name.get((ip.domain_id, _test(ip), ip.port, name)):
                found.append((ip, lc))
    return found


def _test(lc):
    return lc.vuln_key.rsplit('|', 2)[0]


def _together(ip, lc):
    """Same decision and same state, and nothing more urgent on the side of the IP."""
    from startScan.models import VULN_STATUS_ACTIVE
    return (ip.disposition == lc.disposition
            and (ip.status == lc.status or {ip.status, lc.status} <= set(VULN_STATUS_ACTIVE))
            and (ip.priority_tier or 9) >= (lc.priority_tier or 9))


def hidden(rows):
    """{ids} of the rows of an IP already shown under a name of these rows."""
    return {ip.pk for ip, lc in pairs(rows) if _together(ip, lc)}


def one_line_each(rows):
    """These register rows without those of an IP already shown under a name."""
    return rows.exclude(pk__in=hidden(rows))


def _all_of(some):
    from startScan.models import VulnerabilityLifecycle
    return VulnerabilityLifecycle.objects.filter(domain__in={lc.domain_id for lc in some})


def also_by_ip(some):
    """{id of a row: [rows of its IP shown with it]} for these rows."""
    wanted, out = {lc.pk for lc in some}, {}
    for ip, lc in pairs(_all_of(some)):
        if lc.pk in wanted and _together(ip, lc):
            out.setdefault(lc.pk, []).append(ip)
    return out


def shown_under(ip_row):
    """The rows of the names under which this row of an IP is shown."""
    return [lc for ip, lc in pairs(_all_of([ip_row])) if ip.pk == ip_row.pk and _together(ip, lc)]


def with_their_ip(some):
    """These rows, then those of their IP: what a person decides or checks on one line
    is meant for both."""
    out = {lc.pk: lc for lc in some}
    for rows in also_by_ip(some).values():
        for ip in rows:
            out.setdefault(ip.pk, ip)
    return list(out.values())


def without_twins(some):
    """This list without the rows of an IP whose name is in the list too, whatever has
    happened to both since then."""
    here = {lc.pk for lc in some}
    if len(here) < 2:
        return some
    twins = {ip.pk for ip, lc in pairs(_all_of(some)) if ip.pk in here and lc.pk in here}
    return [lc for lc in some if lc.pk not in twins]
