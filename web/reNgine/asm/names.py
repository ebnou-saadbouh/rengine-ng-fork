"""What the public DNS says about our names: two kinds of exposures.

email: can anybody send a message in the name of this domain? Read from the SPF record
  (RFC 7208) and the DMARC record (RFC 7489), which a receiver reads too.
abandoned: a name of ours that leads to something that no longer exists. When anyone can
  create that something again, he decides what our name shows (« dangling DNS » in
  learn.microsoft.com/azure/security/fundamentals/subdomain-takeover).

Only questions to the DNS: nothing is sent to a server of ours or of anyone else. What was
read is kept in DnsFact; exposures.py compares it with the register. No answer changes
nothing. Services that answer with an error page instead of disappearing (a deleted
GitHub page...) cannot be seen here: the « takeover » tests of Nuclei look for them.
"""
import logging
import re
from concurrent.futures import ThreadPoolExecutor

from django.utils import timezone

from reNgine.asm import resolver
from reNgine.asm.leads import is_ip, registered

logger = logging.getLogger(__name__)

MOST_NAMES = 3000

# ---------------------------------------------------------------------- e-mail

# The problems of a domain, the worst first: the first one found names the exposure.
EMAIL = ('spf_open', 'no_dmarc', 'no_spf', 'spf_many', 'spf_weak', 'dmarc_none')


def _spf_problem(records):
    if not records:
        return 'no_spf'
    if len(records) > 1:  # « permerror »: receivers ignore them all (RFC 7208, 4.5)
        return 'spf_many'
    terms = records[0].lower().split()[1:]
    last = next((t for t in terms if re.fullmatch(r'[+?~-]?all', t)), '')
    if last in ('all', '+all'):
        return 'spf_open'
    return 'spf_weak' if last == '?all' or not last and not any(t.startswith('redirect=') for t in terms) else ''


def _dmarc_problem(records):
    if len(records) != 1:  # several: receivers must act as if there were none (RFC 7489, 6.6.3)
        return 'no_dmarc'
    policy = re.search(r';\s*p\s*=\s*(\w+)', records[0], re.I)
    return '' if policy and policy.group(1).lower() in ('quarantine', 'reject') else 'dmarc_none'


def email_facts(root):
    """(problem, facts) of a registered domain. Raises NoAnswer when the DNS is silent."""
    texts = resolver.ask(root, resolver.TXT)
    if not texts.exists:  # an expired domain, or a name of an internal network: no rule to expect
        raise resolver.NoAnswer(f'{root} does not exist')
    spf = [x for x in texts.values if re.match(r'v=spf1(\s|$)', x, re.I)]
    dmarc = [x for x in resolver.ask(f'_dmarc.{root}', resolver.TXT).values if re.match(r'v\s*=\s*DMARC1\s*(;|$)', x, re.I)]
    mx = sorted(x for x in resolver.ask(root, resolver.MX).values if x)
    found = {_spf_problem(spf), _dmarc_problem(dmarc)} - {''}
    problems = [p for p in EMAIL if p in found]
    return problems[0] if problems else '', {'spf': [x[:500] for x in spf[:3]], 'dmarc': [x[:500] for x in dmarc[:3]], 'mx': mx[:10], 'problems': problems}


# ------------------------------------------------------------- abandoned names

# Services where a name that was given up can be asked again by any customer.
# Documented by Microsoft for its own (same page as above); the others follow the same
# principle, known from the list github.com/EdOverflow/can-i-take-over-xyz.
CLAIMABLE = (
    'azurefd.net', 'blob.core.windows.net', 'azureedge.net', 'cloudapp.azure.com', 'cloudapp.net', 'trafficmanager.net', 'azurecontainer.io',
    'azure-api.net', 'azurewebsites.net', 'azurestaticapps.net', 'azurehdinsight.net', 'redis.cache.windows.net', 'search.windows.net', 'servicebus.windows.net',
    'database.windows.net', 'elasticbeanstalk.com', 'herokudns.com', 'herokuapp.com', 'ngrok.io', 'readthedocs.io', 'surge.sh', 'netlify.app', 'vercel.app')


def abandoned_facts(name):
    """(problem, facts) of one of our names. '' when it leads somewhere."""
    answer = resolver.ask(name)
    if answer.exists or not answer.alias:  # no alias: the name itself does not exist, so it leads nobody
        return '', {}
    end = answer.alias[-1]
    facts = {'target': end, 'chain': answer.alias[:10]}
    if any(end.endswith('.' + x) for x in CLAIMABLE):
        return 'claimable', facts
    root = registered(end)
    if root and not resolver.ask(root, resolver.SOA).exists:  # the whole domain is free: anyone can buy it
        return 'unregistered', {**facts, 'root': root}
    return 'dead_end', facts


# ------------------------------------------------------------------------ look

def _mail_root(domain):
    """The registered domain whose e-mail this target must watch, or ''. When several
    targets share it, one of them is enough."""
    from targetApp.models import Domain
    root = registered(domain.name)
    if not root:
        return ''
    same = [d for d in Domain.objects.filter(project=domain.project).order_by('id') if registered(d.name) == root]
    owner = next((d for d in same if d.name.lower() == root), same[0] if same else domain)
    return root if owner.pk == domain.pk else ''


def look(domain, kinds=('email', 'abandoned'), only=None):
    """Ask the DNS about the names of a target and keep what it says. Returns
    {(kind, name): problem}; a name that got no answer is left out."""
    from reNgine.asm.scope import is_host_allowed
    from startScan.models import Asset, DnsFact
    if is_ip(domain.name):
        return {}
    work = []
    if 'email' in kinds and (root := _mail_root(domain)):
        work.append(('email', root, email_facts))
    if 'abandoned' in kinds:
        names = Asset.objects.filter(domain=domain).order_by('-last_answered', 'name').values_list('name', flat=True)[:MOST_NAMES]
        work += [('abandoned', n, abandoned_facts) for n in ([only] if only else names) if not is_ip(n) and '*' not in n and is_host_allowed(domain.project, n)[0]]

    def one(job):
        kind, name, facts_of = job
        try:
            problem, facts = facts_of(name)
            if problem and kind == 'abandoned':  # asked twice: a passing trouble must not accuse a name
                problem, facts = facts_of(name)
            return kind, name, problem, facts
        except (resolver.NoAnswer, ValueError, UnicodeError) as e:
            logger.info('DNS, no conclusion for %s: %s', name, e)
            return None
    with ThreadPoolExecutor(max_workers=12) as pool:
        found = [x for x in pool.map(one, work) if x]
    now = timezone.now()
    known = {(f.kind, f.name): f for f in DnsFact.objects.filter(domain=domain)}
    for kind, name, problem, facts in found:
        if problem or kind == 'email' or (kind, name) in known:  # nothing to keep about the names that work
            DnsFact.objects.update_or_create(domain=domain, kind=kind, name=name, defaults={'problem': problem, 'facts': facts, 'seen_at': now})
    return {(kind, name): problem for kind, name, problem, _facts in found}
