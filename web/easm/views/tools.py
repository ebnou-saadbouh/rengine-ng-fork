"""Search everywhere, small lookups, reports, account."""
import re

from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm
from django.db.models import Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils import timezone

from easm import ai, data, expositions
from easm.base import LOOKUP, REPORT, SCAN, as_json, go, language, may, number, screen, show
from easm.i18n import _

CVE = re.compile(r'^CVE-\d{4}-\d{4,7}$', re.I)
# The tools below are started by a shell: a web address is only accepted when made of
# these characters.
SAFE_URL = re.compile(r'^https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~/%\-]*)?$')
CHECKS = (
    ('whois', 'Qui possède ce domaine ou cette IP ?', 'societe.example', False),
    ('ips', 'Quelles IP ce domaine a-t-il utilisées ?', 'societe.example', False),
    ('names', 'Quel nom est derrière cette IP ?', '203.0.113.10', False),
    ('cve', 'Que dit-on de cette CVE ?', 'CVE-2024-0000', False),
    ('waf', 'Ce site est-il derrière un pare-feu ?', 'https://www.societe.example', True),
    ('cms', 'Quel logiciel fait tourner ce site ?', 'https://www.societe.example', True))


@screen(act=LOOKUP)
def search(request, project):
    from reNgine.asm.twins import one_line_each
    from startScan.models import EndPoint, IpAddress, Subdomain
    from targetApp.models import Domain
    if request.method == 'POST':
        return _check(request, project)
    q = (request.GET.get('q') or '').strip()[:200]
    context = {'q': q, 'checks': [c for c in CHECKS if not c[3] or may(request.user, SCAN)]}
    if len(q) >= 2:
        mine = Subdomain.objects.filter(target_domain__project=project)
        lcs = (one_line_each(data.every(project).filter(Q(name__icontains=q) | Q(subdomain_name__icontains=q) | Q(template_id__icontains=q)
                                             | Q(last_vuln__cve_ids__name__icontains=q)).distinct())
               .order_by('priority_tier', '-severity', 'subdomain_name'))
        hosts = data.hosts(project).filter(Q(name__icontains=q) | Q(page_title__icontains=q) | Q(cname__icontains=q)
                                           | Q(pk__in=mine.filter(ip_addresses__address__startswith=q).values('pk'))
                                           | Q(pk__in=mine.filter(technologies__name__icontains=q).values('pk'))).order_by('name')
        ips = IpAddress.objects.filter(ip_addresses__in=mine, address__startswith=q).distinct().order_by('address')
        pages = (EndPoint.objects.filter(target_domain__project=project).filter(Q(http_url__icontains=q) | Q(page_title__icontains=q))
                 .order_by('http_url', '-id').distinct('http_url'))
        context.update(
            findings=lcs[:12], n_findings=lcs.count(), hosts=hosts[:12], n_hosts=hosts.count(), ips=ips[:12], n_ips=ips.count(),
            pages=pages[:12], n_pages=pages.count(), domains=Domain.objects.filter(project=project, name__icontains=q)[:12],
            scans=data.scans(project).filter(id=number(q))[:1] if number(q) else [],
            is_cve=bool(CVE.match(q)))
        context['total'] = sum(context[k] for k in ('n_findings', 'n_hosts', 'n_ips', 'n_pages')) + len(context['domains']) + len(context['scans'])
    return show(request, 'search.html', context, 'search')


@screen()
def jump(request, project):
    """Answers of the quick search (Ctrl+K), while the person types."""
    from easm import expositions
    from reNgine.asm.twins import one_line_each
    from targetApp.models import Domain
    q, out = (request.GET.get('q') or '').strip()[:100], []
    if len(q) >= 2:
        def add(kind, page, label, pk):
            out.append({'kind': _(kind), 'label': label, 'url': reverse(f'easm_{page}', args=[project.slug, pk])})
        for d in Domain.objects.filter(project=project, name__icontains=q).order_by('name')[:3]:
            add('Domaine', 'domain', d.name, d.pk)
        rows = one_line_each(data.every(project).filter(data.ACTIVE).filter(
            Q(name__icontains=q) | Q(subdomain_name__icontains=q) | Q(last_vuln__cve_ids__name__icontains=q)).distinct())
        for lc in rows.order_by('priority_tier', '-severity', 'subdomain_name')[:5]:
            add('Faille', 'finding', f'{lc.name}, {lc.subdomain_name}', lc.pk)
        found = [x for x in expositions.dress(list(data.exposures_todo(project))) if q.lower() in f'{x.name} {" ".join(x.hosts)} {x.port or ""}'.lower()]
        for x in sorted(found, key=expositions.weight)[:4]:
            add('Exposition', 'exposition', f'{x.name}, {x.host}', x.pk)
        for h in data.hosts(project).filter(Q(name__icontains=q) | Q(ip_addresses__address__startswith=q)).distinct().order_by('name')[:6]:
            add('Adresse', 'asset', h.name, h.pk)
    return as_json({'found': out})


def _check(request, project):
    """Small lookups of the former toolbox. The two that contact a site obey the scope."""
    import validators
    from reNgine import tasks
    from reNgine.asm.scope import is_url_allowed
    kind, value = request.POST.get('kind'), (request.POST.get('value') or '').strip()[:300]
    title = dict((c[0], c[1]) for c in CHECKS).get(kind)
    context = {'q': '', 'checks': [c for c in CHECKS if not c[3] or may(request.user, SCAN)], 'kind': kind, 'value': value, 'title': title}
    rows, error = [], ''
    name_ok = validators.domain(value) or validators.ipv4(value) or validators.ipv6(value)
    try:
        if kind in ('waf', 'cms'):
            if not may(request.user, SCAN):
                error = 'Votre rôle ne permet pas cette action.'
            elif not SAFE_URL.match(value):
                error = 'Écrivez une adresse web simple, par exemple https://www.societe.example/'
            elif not is_url_allowed(project, value)[0]:
                error = 'Cette adresse est hors du périmètre autorisé.'
            elif kind == 'waf':
                found = tasks.run_wafw00f.apply_async(args=(value,)).get(timeout=60)
                rows = [('Pare-feu web', _('Aucun détecté') if 'No WAF' in found or 'rror' in found else found)]
            else:
                found = tasks.run_cmseek.apply_async(args=(value,)).get(timeout=300) or {}
                rows = [(k, found[key]) for k, key in (('Logiciel', 'cms_name'), ('Version', 'cms_version'), ('Site du logiciel', 'cms_url'),
                                                       ('Thème', 'wp_themes'), ('Extensions', 'wp_plugins'), ('Trouvé par', 'detection_param')) if found.get(key)]
        elif kind == 'whois' and name_ok:
            found = tasks.query_whois.apply_async(args=(value, False)).get(timeout=120) or {}
            owner, registrar = found.get('registrant') or {}, found.get('registrar') or {}
            dns = found.get('dns') or {}
            rows = [(k, v) for k, v in (
                ('Titulaire', owner.get('organization') or owner.get('name')), ('Pays', owner.get('country')), ('Contact', owner.get('email')),
                ('Bureau d’enregistrement', registrar.get('name')), ('Créé le', str(found.get('created') or '')[:10]),
                ('Fin', str(found.get('expires') or '')[:10]), ('Serveurs de noms', _join(found.get('nameservers'))),
                ('Adresses IP', _join(dns.get('a'))), ('Serveurs de messagerie', _join(dns.get('mx'))), ('Textes DNS', _join(dns.get('txt'))),
                ('Protections', _join(found.get('domain_statuses')))) if v]
            context['names'] = sorted(set(found.get('related_domains') or []) | set(found.get('related_tlds') or []))[:80]
        elif kind == 'ips' and validators.domain(value):
            found = tasks.query_ip_history.apply_async(args=(value,)).get(timeout=60) or []
            context['old_ips'] = [x for x in found if isinstance(x, dict)][:100]
        elif kind == 'names' and (validators.ipv4(value) or validators.ipv4_cidr(value)):
            import socket
            from reNgine.utilities.data import get_ips_from_cidr_range
            ips = [value] if validators.ipv4(value) else get_ips_from_cidr_range(value) or []
            if len(ips) > 32:
                error = 'Plage trop grande, 32 adresses au maximum.'
            for ip in ips[:32] if not error else []:
                try:
                    rows.append((ip, socket.gethostbyaddr(ip)[0]))
                except OSError:
                    if len(ips) == 1:
                        rows.append((ip, _('Aucun nom enregistré')))
        elif kind == 'cve' and CVE.match(value):
            rows = _about_cve(value.upper())
        else:
            error = 'Cette valeur n’a pas la bonne forme.'
    except Exception:
        error = 'Pas de réponse. Le service est peut-être injoignable depuis ce serveur.'
    context.update(rows=rows, error=error, answered=True,
                   nothing=not (rows or context.get('names') or context.get('old_ips') or error))
    return show(request, 'search.html', context, 'search')


def _join(value):
    if isinstance(value, dict):
        value = list(value.values())
    return ', '.join(str(v) for v in value) if isinstance(value, (list, tuple)) else (str(value) if value else '')


def _about_cve(cve):
    """CISA list kept here first, then the public CVE record (cveawg.mitre.org)."""
    import requests
    from startScan.models import KevCatalog
    rows = []
    kev = KevCatalog.objects.filter(cve_id=cve).first()
    if kev:
        rows.append(('Déjà exploitée (liste CISA)', _('Oui, ajoutée le {day}', day=f'{kev.date_added:%d/%m/%Y}' if kev.date_added else '?')))
    record = requests.get(f'https://cveawg.mitre.org/api/cve/{cve}', timeout=15).json()
    cna = (record.get('containers') or {}).get('cna') or {}
    if cna.get('title'):
        rows.append(('Titre', cna['title']))
    text = next((d.get('value') for d in cna.get('descriptions') or [] if d.get('lang', '').startswith('en')), '')
    if text:
        rows.append(('Description', text))
    products = [f"{a.get('vendor', '')} {a.get('product', '')}".strip() for a in cna.get('affected') or []]
    if products:
        rows.append(('Produits', ', '.join(dict.fromkeys(products))[:600]))
    scores = [m[k] for m in [*(cna.get('metrics') or []), *(x for a in (record.get('containers') or {}).get('adp') or [] for x in a.get('metrics') or [])]
              for k in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0') if k in m]
    if scores:
        rows.append(('Gravité (CVSS)', f"{scores[0].get('baseScore')} / 10"))
    if (record.get('cveMetadata') or {}).get('datePublished'):
        rows.append(('Publiée le', record['cveMetadata']['datePublished'][:10]))
    return rows


# ---------------------------------------------------------------------- reports

@screen(act=REPORT)
def reports(request, project):
    from scanEngine.models import VulnerabilityReportSetting
    row = VulnerabilityReportSetting.objects.first()
    if request.method == 'POST':
        row = row or VulnerabilityReportSetting()
        for field, size in (('company_name', 100), ('company_address', 255), ('company_email', 100), ('company_website', 255), ('footer_text', 200)):
            setattr(row, field, (request.POST.get(field) or '').strip()[:size])
        for field, default in (('primary_color', '#0A5A54'), ('secondary_color', '#12201D')):
            value = request.POST.get(field) or ''
            setattr(row, field, value if re.fullmatch(r'#[0-9A-Fa-f]{6}', value) else default)
        row.executive_summary_description = (request.POST.get('summary') or '').strip()
        row.show_executive_summary = bool(request.POST.get('show_summary'))
        row.show_footer = bool(request.POST.get('show_footer'))
        row.show_rengine_banner = bool(request.POST.get('show_banner'))
        row.save()
        messages.success(request, _('Présentation du rapport enregistrée.'))
        return go(project, 'reports')
    scans = data.scans(project).filter(scan_status=2)[:100]
    return show(request, 'reports.html', {
        'scans': scans, 'chosen': number(request.GET.get('scan')), 'setting': row,
        'words': ('scan_date', 'company_name', 'target_name', 'target_description', 'subdomain_count', 'vulnerability_count',
                  'critical_count', 'high_count', 'medium_count', 'low_count', 'info_count', 'unknown_count'),
    }, 'reports')


@screen()
def report_file(request, project):
    """The PDF of the former interface, for a scan of this project."""
    from startScan.views import create_report
    row = get_object_or_404(data.scans(project), pk=number(request.GET.get('scan')) or 0)
    try:
        response = create_report(request, project.slug, row.id)
    except Exception:
        messages.error(request, _('Le rapport n’a pas pu être créé.'))
        return go(project, 'reports')
    kind = 'attachment' if 'download' in request.GET else 'inline'
    response['Content-Type'] = 'application/pdf'
    response['Content-Disposition'] = f'{kind}; filename="rapport-{row.domain.name}-{row.start_scan_date:%Y-%m-%d}.pdf"'
    return response


@screen()
def summary(request, project):
    """One printable page on where the project stands today: the register, not one scan."""
    todo = data.todo(project).order_by('priority_tier', '-severity', 'first_seen_date')
    days, fixed = data.average(data.time_to_fix(project))
    hosts = data.hosts(project)
    return show(request, 'summary.html', {
        'todo': todo[:200], 'total': todo.count(), 'urgent': todo.filter(priority_tier__lte=2).count(),
        'accepted': data.findings(project).filter(data.ACTIVE, disposition='risk_accepted').order_by('review_date'),
        'weeks': data.weekly(project), 'days': days, 'fixed': fixed, 'known': hosts.count(), 'up': hosts.filter(data.UP).count(),
        'last': data.scans(project).filter(scan_status=2).first(),
        'recent_fixed': data.findings(project).filter(status='fixed').order_by('-updated_at')[:15],
        'exposed': expositions.dress(sorted(data.exposures_todo(project), key=expositions.weight)[:100]), 'ai': ai.text_about(project, 'report', ''),
    }, 'reports')


@screen()
def data_file(request, project):
    """The whole register as JSON, for another tool (see easm/export.py)."""
    import json
    from easm import export
    content = json.dumps(export.build(project, f'{request.scheme}://{request.get_host()}'), ensure_ascii=False, indent=1)
    response = HttpResponse(content, content_type='application/json; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="easm-{project.slug}-{timezone.localdate():%Y-%m-%d}.json"'
    return response


@screen(act=REPORT)
def write_summary(request, project):
    """Ask the chosen AI model to put the figures of this page into words."""
    from reNgine.asm.ai import writing
    if request.method == 'POST':
        writing.ask(project, 'report', '', request.user, language(request))
        messages.success(request, _('Demande envoyée à l’IA.'))
    return go(project, 'summary', query='#ia')


# ---------------------------------------------------------------------- account

@screen()
def about(request, project):
    from reNgine.settings import RENGINE_CURRENT_VERSION
    return show(request, 'about.html', {'version': RENGINE_CURRENT_VERSION}, '')


@screen(act='self')
def account(request, project):
    form = PasswordChangeForm(request.user, request.POST or None)
    if request.method == 'POST' and form.is_valid():
        update_session_auth_hash(request, form.save())
        messages.success(request, _('Mot de passe changé.'))
        return go(project, 'account')
    return show(request, 'account.html', {'form': form}, '')


@screen()
def ai_state(request, project, text_id):
    """A text asked to the AI: the page that waits for it reads this."""
    from startScan.models import AIText
    row = get_object_or_404(AIText, pk=text_id, project=project)
    return as_json({'state': row.status})
