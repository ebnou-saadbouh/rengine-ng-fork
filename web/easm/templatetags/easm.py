import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from django import template
from django.urls import reverse
from django.utils import timezone
from django.utils.html import escape, format_html, format_html_join
from django.utils.safestring import mark_safe

from easm import data, i18n
from easm.i18n import _, counted, html, is_english, plural, translate

register = template.Library()


@register.simple_tag
def t(text, **values):
    return html(text, **values)


@register.simple_tag
def tn(n, one, many, **values):
    return html(plural(n, one, many), n=n, **values)


@register.filter
def tr(text):
    return translate(text)


@register.simple_tag(takes_context=True)
def go(context, name, *args):
    return reverse(f'easm_{name}', args=[context['project'].slug, *args])


@register.simple_tag(takes_context=True)
def qs(context, **changes):
    """The current address with some parameters changed. page is always reset."""
    params = context['params'].copy()
    params.pop('page', None)
    for key, value in changes.items():
        params.pop(key, None)
        if value not in (None, ''):
            params[key] = value
    text = params.urlencode()
    return f'?{text}' if text else '?'


@register.simple_tag
def prio(tier):
    if not tier:
        return ''
    return format_html('<span class="chip p{0}" data-tip="{1}">P{0}</span>', tier, _(data.PRIORITY.get(tier, '')))


@register.simple_tag
def state(lc):
    if lc.disposition != 'remediate' and lc.status in ('new', 'open', 'reappeared'):
        return format_html('<span class="chip">{}</span>', _(data.DECISION.get(lc.disposition, '')))
    label, css = data.STATUS.get(lc.status, (lc.status, ''))
    return format_html('<span class="chip {}">{}</span>', css, _(label))


@register.simple_tag
def scan_state(status, some_done=False):
    """`some_done`: other steps of this scan were done, its results are real but partial."""
    label, css = data.INCOMPLETE if status == 0 and some_done else data.SCAN_STATE.get(status, ('?', ''))
    return format_html('<span class="chip {}">{}</span>', css, _(label))


@register.filter
def severity(value):
    return _(data.SEVERITY.get(value, '?'))


@register.filter
def engine(value):
    return _(data.engine_label(value))


WHY = {'Blocked by scope guardrail': 'Refusé : hors du périmètre autorisé',
       'No tasks configured': 'Ce moteur ne contient aucun test',
       'Failed to create results directory': 'Le dossier des résultats n’a pas pu être créé'}


@register.filter
def why(message):
    """Why a scan failed. The usual reasons in plain words, the others as written."""
    for start, words in WHY.items():
        if str(message or '').startswith(start):
            return _(words)
    return i18n.stored(message)


@register.simple_tag
def colon():
    """French puts a space before the colon, English does not."""
    return ':' if is_english() else '\u00a0:'


@register.filter
def stored(text):
    return i18n.stored(text)


@register.filter
def media(path):
    """Address of a file of results. Stored with or without a leading slash."""
    return '/media/' + quote(str(path or '').lstrip('/'))


@register.filter
def service(port):
    return data.service(port) or '–'


@register.filter
def http_class(code):
    code = code or 0
    return 'ok' if 200 <= code < 300 else 'warn' if code >= 500 else ''


@register.filter
def day(value, year=True):
    """28 déc., with the year when it is not this one."""
    from django.utils.formats import date_format
    from django.utils.translation import get_language
    if not value:
        return '–'
    if hasattr(value, 'hour'):
        value = timezone.localtime(value)
    english = (get_language() or 'fr').startswith('en')
    pattern = ('M j' if english else 'j b') + ('' if not year or value.year == timezone.localdate().year else (', Y' if english else ' Y'))
    return date_format(value, pattern) if english else date_format(value, pattern.replace('b', 'N'))


@register.filter
def moment(value):
    if not value:
        return '–'
    return f'{day(value)} {timezone.localtime(value):%H:%M}'


@register.filter
def ago(value):
    """How long something has been there, in whole days."""
    if not value:
        return '–'
    n = (timezone.now() - value).days
    if n < 1:
        return _('aujourd’hui')
    return _(plural(n, '{n} jour', '{n} jours'), n=n)


@register.simple_tag
def lasted(start, end=None):
    if not start:
        return '–'
    seconds = max(0, int(((end or timezone.now()) - start).total_seconds()))
    if seconds < 60:
        return f'{seconds} s'
    minutes = seconds // 60
    if minutes < 60:
        return f'{minutes} min'
    hours = minutes // 60
    if hours < 48:
        return f'{hours} h {minutes % 60:02d}'
    return _('{n} jours', n=hours // 24)


@register.filter
def size(n):
    if not n or n < 0:
        return '0'
    for unit in (_('o'), _('Ko'), _('Mo'), _('Go')):
        if n < 1024:
            return f'{n:.0f} {unit}'
        n /= 1024
    return f'{n:.0f} {_("To")}'


@register.filter
def get(mapping, key):
    return mapping.get(key) if hasattr(mapping, 'get') else None


@register.filter
def md(text):
    """Small Markdown: titles, lists, bold, code. Everything else is shown as it is.
    The text comes from scanned sites or from an AI model: it is escaped first, and
    never becomes a link or a tag of its own."""
    if isinstance(text, (list, tuple)):
        text = '\n'.join(str(x) for x in text)
    text = re.sub(r'^\[LLM:[^\]]*\]', '', str(text or '').strip()).strip()
    out, items, para, code = [], [], [], None

    def inline(line):
        line = re.sub(r'`([^`]+)`', r'<code class="mono">\1</code>', escape(line))
        return re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', line)

    def flush():
        if para:
            out.append('<p>' + '<br>'.join(para) + '</p>')
            para.clear()
        if items:
            out.append('<ul>' + ''.join(f'<li>{i}</li>' for i in items) + '</ul>')
            items.clear()
    for line in text.splitlines():
        if line.strip().startswith('```'):
            flush()
            if code is None:
                code = []
            else:
                out.append('<pre class="code">' + escape('\n'.join(code)) + '</pre>')
                code = None
        elif code is not None:
            code.append(line)
        elif not line.strip():
            flush()
        elif m := re.match(r'\s*#{1,6}\s+(.*)', line):
            flush()
            out.append(f'<h3>{inline(m[1])}</h3>')
        elif m := re.match(r'\s*(?:[-*•]|\d+[.)])\s+(.*)', line):
            if para:
                flush()
            items.append(inline(m[1]))
        else:
            if items:
                flush()
            para.append(inline(line.strip()))
    if code:
        out.append('<pre class="code">' + escape('\n'.join(code)) + '</pre>')
    flush()
    return mark_safe(''.join(out))


@register.filter
def nb(n):
    """1 284, or 1,284 in English"""
    return f'{n:,}' if is_english() else f'{n:,}'.replace(',', '\u202f')


@register.filter
def jump_list(items):
    """Pages of the menu for the quick search, as JSON inside the page."""
    from easm.menu import titles
    return mark_safe(json.dumps(titles(items), ensure_ascii=False).replace('<', '\\u003c'))


@register.filter
def top(counter, n=8):
    return data.top(counter, n)


# ----------------------------------------------------------------------- charts

@register.simple_tag
def bars(rows, link='', color='var(--c2)', limit=8):
    """Horizontal bars. rows: [{'label', 'n', 'sub'?, 'url'?, 'iso'?, 'text'?, 'color'?}]"""
    rows = list(rows)[:limit]
    if not rows:
        return format_html('<p class="mut">{}</p>', _('Rien à montrer pour le moment.'))
    top = max(r['n'] for r in rows) or 1

    def name(row):
        label = str(row['label'])
        if row.get('iso'):
            return format_html('<span data-iso="{}">{}</span>', row['iso'], label)
        if row.get('url'):
            return format_html('<a href="{}">{}</a>', row['url'], label)
        return label
    return format_html('<ul class="bars">{}</ul>', format_html_join('', (
        '<li><span class="n" title="{}">{}{}</span><i style="width:{}%;background:{}"></i><span class="v num">{}</span></li>'),
        ((r['label'], name(r), format_html('<small>{}</small>', r['sub']) if r.get('sub') else '', f"{100 * r['n'] / top:.1f}", mark_safe(r.get('color', color)), r.get('text', r['n'])) for r in rows)))


def _scale(top):
    for step in (1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000, 10000):
        if top <= step * 4:
            return step, max(step * 2, step * -(-top // step))
    return top, top


def _columns(cols, series, height=170, grouped=False):
    """One column per row of `cols`: {'name', 'tip', 'values'}, stacked from the bottom or
    side by side. series: [(label, color)], in the order of the values."""
    step, top = _scale(max([(max if grouped else sum)(c['values']) for c in cols] or [1]) or 1)
    k = height / top
    out = [f'<span class="gl" style="top:{height - v * k:.0f}px"></span><span class="gt num" style="top:{height - v * k:.0f}px">{v}</span>'
           for v in range(0, top + 1, step)]
    for c in cols:
        drawn = [(v, color) for v, (_label, color) in zip(c['values'], series) if v or grouped]
        blocks = ''.join(f'<i style="height:{max(round(v * k), 3) if v else 0}px;background:{color};border-radius:{"4px 4px 0 0" if grouped or not i else "0"}"></i>'
                         for i, (v, color) in enumerate(drawn))
        tip, tag = escape(c['tip']), f'a href="{escape(c["url"])}"' if c.get('url') else 'span tabindex="0" role="img"'
        out.append(f'<{tag} class="co{" two" if grouped else ""}" style="height:{height}px" data-tip="{tip}" aria-label="{tip}">{blocks}</{tag.split(" ")[0]}>')
    legend = ''.join(f'<span><i style="background:{color}"></i>{escape(_(label))}</span>' for label, color in series)
    names = ''.join(f'<span>{escape(c["name"])}</span>' for c in cols)
    wrap = ' w' if len(cols) < 6 else ''
    return mark_safe(f'<div class="leg">{legend}</div><div class="trend" style="margin-top:18px">{"".join(out)}</div><div class="xl{wrap}" aria-hidden="true">{names}</div>')


def _by_week(weeks, values, tip):
    every = 1 if len(weeks) <= 8 else 2
    return [{'name': day(w['end'], False) if (len(weeks) - 1 - i) % every == 0 else '', 'values': values(w),
             'tip': _('Semaine finie le {day}', day=day(w['end'])) + '\n' + tip(w)} for i, w in enumerate(weeks)]


URGENT, OTHERS = ('Urgentes (P1, P2)', 'var(--c1)'), ('Autres (P3, P4)', 'var(--c2)')


@register.simple_tag
def trend(weeks, height=170):
    """Findings to fix at the end of each week, the urgent ones on top."""
    return _columns(_by_week(weeks, lambda w: (w['urgent'], w['other']), lambda w: (
        _('{a} urgentes, {b} autres', a=w['urgent'], b=w['other']) + '\n' + _('{a} arrivées, {b} réglées', a=w['new'], b=w['fixed']))),
        [URGENT, OTHERS], height)


@register.simple_tag
def flow(weeks, height=170):
    """Findings that arrived and findings settled, week after week."""
    return _columns(_by_week(weeks, lambda w: (w['new'], w['fixed']), lambda w: _('{a} arrivées, {b} réglées', a=w['new'], b=w['fixed'])),
                    [('Arrivées', 'var(--c3)'), ('Réglées', 'var(--c2)')], height, grouped=True)


AGE = {'7': 'Moins de 7 jours', '30': '7 à 30 jours', '90': '30 à 90 jours', 'old': 'Plus de 90 jours'}


@register.simple_tag(takes_context=True)
def ages(context, rows, height=170):
    """Findings to fix, by time since their first sighting."""
    return _columns([{'name': _(AGE[r['key']]), 'values': (r['urgent'], r['other']), 'url': go(context, 'findings') + f'?age={r["key"]}',
                      'tip': _(AGE[r['key']]) + '\n' + _('{a} urgentes, {b} autres', a=r['urgent'], b=r['other'])} for r in rows],
                    [URGENT, OTHERS], height)


@register.simple_tag
def scan_weeks(weeks, height=170):
    """Finished scans per week and how they ended."""
    kinds = ('failed', 'partial', 'stopped', 'done')  # from the top of the column
    return _columns(_by_week(weeks, lambda w: [w[k] for k in kinds], lambda w: _(
        '{a} terminés, {b} incomplets, {c} échoués, {d} arrêtés', a=w['done'], b=w['partial'], c=w['failed'], d=w['stopped'])),
        [('Échoués', 'var(--c1)'), ('Incomplets', 'var(--c4)'), ('Arrêtés', 'var(--bd)'), ('Terminés', 'var(--c2)')], height)


LEFT = {'past': 'Expiré', '30': '< 30 j', '60': '30 à 60 j', '90': '60 à 90 j', 'later': '> 90 j'}


@register.filter
def left(key):
    return _(LEFT.get(key, key))


@register.filter
def remaining(days):
    """« expiré depuis 3 jours », « dans 12 jours »"""
    if days < 0:
        return counted(-days, 'expiré depuis {n} jour', 'expiré depuis {n} jours')
    return counted(days, 'dans {n} jour', 'dans {n} jours') if days else _('se termine aujourd’hui')


@register.simple_tag
def line(weeks):
    """One line: number of known addresses, week after week."""
    values = [w['n'] for w in weeks]
    low, high = min(values), max(values)
    step, span = _scale(max(high - low, 1))
    base = max(0, low - low % step)
    top = base + max(span, step * 2)
    while top < high:
        top += step
    x = lambda i: 44 + i * (540 / max(1, len(values) - 1))  # noqa: E731
    y = lambda v: 200 - (v - base) * 180 / (top - base)  # noqa: E731
    grid = ''.join(f'<path d="M36 {y(v):.0f}H590" stroke="var(--line)"/><text x="28" y="{y(v) + 4:.0f}" font-size="13" text-anchor="end" fill="var(--mut)">{v}</text>'
                   for v in range(base, top + 1, step))
    path = ' '.join(f'{"L" if i else "M"}{x(i):.0f} {y(v):.0f}' for i, v in enumerate(values))
    dots = ''.join(f'<g tabindex="0" role="img" data-tip="{escape(day(w["end"]) + " : " + str(w["n"]))}" aria-label="{escape(day(w["end"]) + " : " + str(w["n"]))}">'
                   f'<circle cx="{x(i):.0f}" cy="{y(w["n"]):.0f}" r="16" fill="transparent"/><circle cx="{x(i):.0f}" cy="{y(w["n"]):.0f}" r="4.5" fill="var(--c2)" stroke="var(--panel)" stroke-width="2"/></g>'
                   for i, w in enumerate(weeks))
    every = 1 if len(weeks) <= 6 else 2
    names = ''.join(f'<text x="{x(i):.0f}" y="224" font-size="13" text-anchor="middle" fill="var(--mut)">{day(w["end"], False)}</text>'
                    for i, w in enumerate(weeks) if (len(weeks) - 1 - i) % every == 0)
    return mark_safe(f'<svg viewBox="0 0 600 232" style="display:block;width:100%;height:auto;overflow:visible">{grid}'
                     f'<path d="{path}" fill="none" stroke="var(--c2)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>{dots}{names}</svg>')


@lru_cache(maxsize=1)
def _version():
    folder = Path(__file__).parent.parent / 'static' / 'easm'
    return hashlib.md5(b''.join((folder / name).read_bytes() for name in ('easm.css', 'easm.js'))).hexdigest()[:8]


@register.simple_tag
def version():
    """Changes with the files, so that a browser never keeps an old style."""
    return _version()


@lru_cache(maxsize=1)
def _world():
    return json.loads((Path(__file__).parent.parent / 'world.json').read_text())


@register.simple_tag
def world(countries):
    """Countries hosting the addresses. Darker: more addresses."""
    shapes, top = _world(), max(list(countries.values()) or [1])
    out = []
    for iso, path in shapes['p'].items():
        n = countries.get(iso, 0)
        level = f' class="l{3 if n > top * .66 else 2 if n > top * .33 else 1}" data-iso="{iso}" data-count="{n}" data-tip="{iso} : {n}"' if n else ''
        out.append(f'<path d="{path}"{level}/>')
    return mark_safe(f'<svg class="world" viewBox="0 0 {shapes["w"]} {shapes["h"]}" style="display:block;width:100%;height:auto" role="img" '
                     f'aria-label="{escape(_("Pays où sont hébergées les adresses"))}">{"".join(out)}</svg>')


# ------------------------------------------------------------------------ icons

_ICONS = {
    'today': '<path d="M3 11 12 4l9 7v9H3z"/>',
    'findings': '<path d="M12 3 2.5 20h19z"/><path d="M12 10v4M12 17v.5"/>',
    'assets': '<rect x="3" y="4" width="18" height="6"/><rect x="3" y="14" width="18" height="6"/><path d="M7 7h.5M7 17h.5"/>',
    'scans': '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="m12 12 6-6"/>',
    'reports': '<path d="M6 3h9l4 4v14H6z"/><path d="M9 12h7M9 16h7"/>',
    'settings': '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>',
    'find': '<circle cx="11" cy="11" r="7"/><path d="m16 16 5 5"/>',
    'down': '<path d="m6 9 6 6 6-6"/>',
    'sun': '<circle cx="12" cy="12" r="4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>',
    'moon': '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z"/>',
    'stats': '<path d="M4 20V10M10 20V4M16 20v-7M21 20H3"/>',
    'menu': '<path d="M4 7h16M4 12h16M4 17h16"/>',
    'x': '<path d="m6 6 12 12M18 6 6 18"/>',
    'up': '<path d="m6 15 6-6 6 6"/>',
    'back': '<path d="m15 6-6 6 6 6"/>',
    'wide': '<path d="M8 7 3 12l5 5M16 7l5 5-5 5M3 12h18"/>',
    'out': '<path d="M14 4h6v6M20 4l-9 9M18 14v6H4V6h6"/>',
    'fold': '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>',
}


@register.simple_tag
def icon(name, px=20):
    return mark_safe(f'<svg aria-hidden="true" width="{px}" height="{px}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">{_ICONS[name]}</svg>')


@register.filter
def is_list(value):
    return isinstance(value, (list, tuple))
