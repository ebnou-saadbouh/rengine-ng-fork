"""Domains that someone registered and that look like ours: used to imitate a site or to
send fake messages.

variants() writes the names a person could confuse with ours (the usual ways of the tools
made for this, like dnstwist). search() asks the DNS which ones exist. Nothing is sent to
them: an existing name is a question for a person, not an attack.
Limit: a name that is registered but not yet used in the DNS cannot be seen.
"""
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from django.utils import timezone

from reNgine.asm import resolver
from reNgine.asm.leads import registered

logger = logging.getLogger(__name__)

MOST = 900          # names asked for one domain
TOO_LONG = timedelta(minutes=30)
NEAR = {'a': 'qzs', 'b': 'vn', 'c': 'xv', 'd': 'sf', 'e': 'rz', 'f': 'dg', 'g': 'fh', 'h': 'gj', 'i': 'uo', 'j': 'hk', 'k': 'jl', 'l': 'km', 'm': 'nl',
        'n': 'bm', 'o': 'ip', 'p': 'o', 'q': 'as', 'r': 'et', 's': 'dq', 't': 'ry', 'u': 'yi', 'v': 'cb', 'w': 'xq', 'x': 'wc', 'y': 'tu', 'z': 'ae'}
SAME = {'o': ('0',), 'l': ('1', 'i'), 'i': ('1', 'l'), 'm': ('rn',), 'rn': ('m',), 'w': ('vv',), 'vv': ('w',), 'd': ('cl',), 'cl': ('d',), 'e': ('3',),
        's': ('5',), 'a': ('4',), 'g': ('q',), 'q': ('g',), 'u': ('v',), 'n': ('m',)}
ENDINGS = ('com', 'net', 'org', 'co', 'info', 'biz', 'online', 'site', 'app', 'shop', 'store', 'xyz', 'top', 'io', 'eu', 'fr', 'us', 'me', 'pro', 'cloud',
           'live', 'website', 'africa', 'bank', 'mobi', 'click', 'link', 'help', 'support')
WORDS = ('login', 'secure', 'client', 'clients', 'support', 'service', 'online', 'app', 'mobile', 'pay', 'bank', 'verify', 'account', 'update', 'info', 'web')


def variants(root):
    """{name: how it was made}, the most confusing first."""
    label, ending = root.split('.', 1)
    out = {}

    def add(how, new, end=ending):
        name = f'{new}.{end}'
        if name != root and new and not new.startswith('-') and not new.endswith('-') and len(new) < 64:
            out.setdefault(name, how)
    for piece, others in SAME.items():
        at = label.find(piece)
        while at >= 0:
            for other in others:
                add('same', label[:at] + other + label[at + len(piece):])
            at = label.find(piece, at + 1)
    for end in ENDINGS:
        add('ending', label, end)
    for word in WORDS:
        for new in (f'{label}-{word}', f'{label}{word}', f'{word}-{label}'):
            add('word', new)
    # One letter away from a very short name, there are only strangers.
    for i, letter in enumerate(label if len(label) > 4 else ''):
        add('missing', label[:i] + label[i + 1:])
        add('double', label[:i] + letter + label[i:])
        if i + 1 < len(label):
            add('swap', label[:i] + label[i + 1] + letter + label[i + 2:])
            if i:
                add('hyphen', label[:i] + '-' + label[i:])
        for other in NEAR.get(letter, ''):
            add('near', label[:i] + other + label[i + 1:])
    return dict(list(out.items())[:MOST])


def _look(name):
    """{'mail', 'site'} when the name exists, False when it does not, None without an answer."""
    try:
        if not resolver.ask(name, resolver.NS).values and not resolver.ask(name, resolver.A).values:
            return False
        return {'mail': bool([x for x in resolver.ask(name, resolver.MX).values if x]), 'site': bool(resolver.ask(name, resolver.A).values)}
    except (resolver.NoAnswer, ValueError, UnicodeError):
        return None


def _liar():
    """Some networks answer something for every name: nothing could be concluded."""
    import secrets
    return bool(_look(f'easm-{secrets.token_hex(8)}.com'))


def running(project):
    from startScan.models import LookalikeSearch
    return LookalikeSearch.objects.filter(project=project, done_at=None, asked_at__gt=timezone.now() - TOO_LONG).first()


def ask(project, user):
    """Start a search, unless one is running."""
    from reNgine.tasks import search_lookalikes
    from startScan.models import LookalikeSearch
    if row := running(project):
        return row
    LookalikeSearch.objects.filter(project=project).delete()
    row = LookalikeSearch.objects.create(project=project, asked_by_name=user.username)
    search_lookalikes.delay(row.id)
    return row


def search(search_id):
    """Do the work. What a person already answered is never changed."""
    from startScan.models import Lookalike, LookalikeSearch
    from targetApp.models import Domain
    row = LookalikeSearch.objects.select_related('project').filter(pk=search_id, done_at=None).first()
    if row is None:
        return None
    project, now = row.project, timezone.now()
    ours = {registered(n) for n in Domain.objects.filter(project=project).values_list('name', flat=True)} - {''}
    work = {}
    for root in sorted(ours):
        for name, how in variants(root).items():
            if name not in ours:
                work.setdefault(name, (root, how))
    if _liar():
        row.problem = 'liar'
    else:
        names = list(work)
        with ThreadPoolExecutor(max_workers=12) as pool:
            for start in range(0, len(names), 60):
                for name, found in zip(names[start:start + 60], pool.map(_look, names[start:start + 60])):
                    row.asked += 1
                    row.silent += found is None
                    if found:
                        root, how = work[name]
                        Lookalike.objects.update_or_create(project=project, name=name, defaults={'root': root, 'how': how, 'last_seen': now, **found})
                    elif found is False:  # it existed before, it no longer does
                        Lookalike.objects.filter(project=project, name=name, answer='').delete()
                if row.silent == row.asked:  # the connection is cut: no need to insist
                    break
        if row.asked and row.silent > row.asked / 2:
            row.problem = 'silent'
    row.done_at = timezone.now()
    row.save()
    return row.asked
