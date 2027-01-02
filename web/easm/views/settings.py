"""Everything an administrator or an analyst can change."""
import os
import re
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml
from django.conf import settings as conf
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils import timezone
from django.utils.text import slugify

from dashboard.utils import get_user_groups, get_user_projects
from easm import actions, data
from easm.base import CONFIG, DECIDE, LOOKUP, RESULTS, ROLES, SCAN, SYSTEM, TARGETS, WORDS, frame, go, language, may, number, screen, show
from easm.i18n import _, counted

SAFE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._\-]{0,99}')


@screen()
def home(request, project):
    from scanEngine.models import EngineType, InstalledExternalTool, Notification, Wordlist
    from startScan.models import ScopePolicy, ScopeRule
    n = Notification.objects.first()
    return show(request, 'settings.html', {
        'engines': EngineType.objects.count(), 'lists': Wordlist.objects.count(), 'programs': InstalledExternalTool.objects.count(),
        'strict': ScopePolicy.objects.filter(project=project, strict_mode=True).exists(),
        'rules': ScopeRule.objects.filter(project=project, is_active=True).count(),
        'channels': sum(map(bool, (n.send_to_slack, n.send_to_lark, n.send_to_discord, n.send_to_telegram))) if n else 0,
        'users': get_user_model().objects.filter(is_active=True).count(), 'n_projects': get_user_projects(request.user).count(),
        'model': _model(),
    }, 'settings')


def _model():
    from dashboard.models import OllamaSettings
    row = OllamaSettings.objects.first()
    return row.selected_model if row else ''


# ---------------------------------------------------------------------- engines

@screen(act=CONFIG)
def engines(request, project):
    from scanEngine.models import EngineType
    from startScan.models import ScanHistory
    if request.method == 'POST':
        engine = get_object_or_404(EngineType, pk=number(request.POST.get('id')) or 0)
        if ScanHistory.objects.filter(scan_type=engine, scan_status__in=data.IN_PROGRESS).exists():
            messages.error(request, _('Ce moteur est utilisé par un scan en cours.'))
        else:
            engine.delete()
            messages.success(request, _('Moteur supprimé.'))
        return go(project, 'engines')
    rows = list(EngineType.objects.annotate(used=Count('scanhistory')).order_by('engine_name'))
    for e in rows:
        e.label, e.tests = _(data.engine_label(e)), [data.TEST[t] for t in _tests(e) if t in data.TEST]
        e.single = e.engine_name.lower().startswith('subscan')
        e.main = e.engine_name.strip().lower() in (data.MONITOR.lower(), data.DISCOVER.lower())
    rows.sort(key=lambda e: (not e.main, e.single, e.label.lower()))
    return show(request, 'engines.html', {'rows': rows}, 'settings')


def _tests(engine):
    try:
        return engine.tasks
    except yaml.YAMLError:
        return []


@screen(see=CONFIG, act=CONFIG)
def engine(request, project, engine_id=None):
    from scanEngine.models import EngineType
    row = get_object_or_404(EngineType, pk=engine_id) if engine_id else None
    source = EngineType.objects.filter(pk=number(request.GET.get('from')) or 0).first()
    name = row.engine_name if row else (f'{source.engine_name} (2)' if source else '')
    text = (row or source).yaml_configuration if (row or source) else (Path(conf.RENGINE_HOME) / 'config' / 'default_yaml_config.yaml').read_text()
    error = ''
    if request.method == 'POST':
        name, text = (request.POST.get('name') or '').strip()[:200], request.POST.get('yaml') or ''
        try:
            parsed = yaml.safe_load(text)
            known = [k for k in parsed if k in data.TEST] if isinstance(parsed, dict) else []
            if not isinstance(parsed, dict) or not known:
                error = _('Le texte doit contenir au moins un test connu : {names}.', names=', '.join(data.TEST))
        except yaml.YAMLError as e:
            mark = getattr(e, 'problem_mark', None)
            error = _('Le texte a une erreur à la ligne {n}.', n=mark.line + 1) if mark else _('Le texte n’est pas valide.')
        if not name:
            error = _('Le nom est obligatoire.')
        elif EngineType.objects.filter(engine_name__iexact=name).exclude(pk=row.pk if row else None).exists():
            error = _('Ce nom est déjà pris.')
        if not error:
            row = row or EngineType()
            if row.pk and row.engine_name != name and row.engine_name.strip().lower() in data.ENGINE:
                messages.warning(request, _('Ce moteur a changé de nom : les choix « Tout regarder » et « Vérifier le connu » cherchent l’ancien.'))
            row.engine_name, row.yaml_configuration = name, text
            row.save()
            messages.success(request, _('Moteur enregistré.'))
            return go(project, 'engines')
    return show(request, 'engine.html', {'row': row, 'name': name, 'text': text, 'error': error, 'tests': data.TEST}, 'settings')


# ------------------------------------------------------------------------ scope

def _patterns(text):
    """(rules, refused) typed in a form. The guard compares names and single IP
    addresses, not ranges: a small range becomes one rule per address."""
    import ipaddress
    good, refused = [], []
    for word in re.split(r'[\s,;]+', (text or '').lower()):
        if not word:
            continue
        try:
            net = ipaddress.ip_network(word, strict=False)
            if net.num_addresses > 64:
                refused.append(word)
            else:
                good += [str(ip) for ip in net]
            continue
        except ValueError:
            pass
        (good if re.fullmatch(r'(\*\.)?[a-z0-9_\-]+(\.[a-z0-9_\-]+)*\.[a-z][a-z0-9\-]+', word) else refused).append(word[:80])
    return list(dict.fromkeys(good)), refused


@screen(act=CONFIG)
def scope(request, project):
    from reNgine.asm.scope import matches
    from startScan.models import ScopePolicy, ScopeRule
    from targetApp.models import Domain
    policy = ScopePolicy.objects.filter(project=project).first()
    if request.method == 'POST':
        do = request.POST.get('do')
        rule = ScopeRule.objects.filter(project=project, pk=number(request.POST.get('id')) or 0).first()
        if do == 'mode':
            policy = policy or ScopePolicy(project=project)
            policy.strict_mode, policy.updated_at = request.POST.get('strict') == '1', timezone.now()
            policy.save()
            messages.success(request, _('Périmètre imposé.') if policy.strict_mode else _('Périmètre non imposé.'))
        elif do == 'add':
            why = (request.POST.get('reference') or '').strip()[:500]
            added = 0
            patterns, refused = _patterns(request.POST.get('patterns'))
            if refused:
                messages.error(request, _('Forme non reconnue ou plage de plus de 64 adresses : {names}.', names=', '.join(refused)))
            for pattern in patterns:
                _r, new = ScopeRule.objects.get_or_create(project=project, pattern=pattern, defaults={'mandate_reference': why})
                added += new
            if added:
                messages.success(request, counted(added, '{n} règle ajoutée.', '{n} règles ajoutées.'))
        elif do == 'toggle' and rule:
            rule.is_active = not rule.is_active
            rule.save()
            messages.success(request, _('Règle enregistrée.'))
        elif do == 'delete' and rule:
            rule.delete()
            messages.success(request, _('Règle supprimée.'))
        return go(project, 'scope')
    rules = list(ScopeRule.objects.filter(project=project).order_by('pattern'))
    domains = list(Domain.objects.filter(project=project).order_by('name').values_list('name', flat=True))
    active = [r for r in rules if r.is_active]
    for r in rules:
        r.covers = [d for d in domains if matches(d, r.pattern)]
    out = [d for d in domains if not any(matches(d, r.pattern) for r in active)]
    answer, asked = None, (request.GET.get('try') or '').strip()
    if asked:
        by = next((r for r in active if matches(asked, r.pattern)), None)
        answer = {'name': asked, 'rule': by}
    return show(request, 'scope.html', {'strict': bool(policy and policy.strict_mode), 'rules': rules, 'out': out, 'answer': answer}, 'settings')


# ------------------------------------------------------------- lists, tests, tools

CONFIGS = (('nuclei', 'Nuclei', 'config.yaml'), ('subfinder', 'Subfinder', 'config.yaml'), ('naabu', 'Naabu', 'config.yaml'),
           ('amass', 'Amass', 'config.ini'), ('theHarvester', 'theHarvester', 'api-keys.yaml'), ('gau', 'gau', 'config.toml'))


def _config_path(tool, file):
    return Path.home() / '.config' / tool / file


def _own_tests():
    """Nuclei tests and gf patterns stored directly in their folder."""
    nuclei = sorted(p.name for p in (Path.home() / 'nuclei-templates').glob('*.yaml')) if (Path.home() / 'nuclei-templates').is_dir() else []
    gf = sorted(p.stem for p in (Path.home() / '.gf').glob('*.json')) if (Path.home() / '.gf').is_dir() else []
    return nuclei, gf


@screen(see=WORDS, act=WORDS)
def lists(request, project):
    from scanEngine.models import InterestingLookupModel, Wordlist
    if request.method == 'POST':
        return _change_lists(request, project)
    nuclei, gf = _own_tests()
    custom = InterestingLookupModel.objects.filter(custom_type=True).order_by('-id').first()
    default = InterestingLookupModel.objects.filter(custom_type=False).order_by('-id').first()
    shown = None
    if (name := request.GET.get('see')) and SAFE_NAME.fullmatch(name):
        kind = request.GET.get('kind')
        path = {'gf': Path.home() / '.gf' / f'{name}.json', 'nuclei': Path.home() / 'nuclei-templates' / name}.get(kind)
        if path and path.is_file():
            shown = {'name': name, 'text': path.read_text(errors='replace')[:20000]}
    return show(request, 'lists.html', {
        'words': Wordlist.objects.order_by('name'), 'nuclei': nuclei, 'gf': gf, 'patterns': data.PATTERN, 'shown': shown,
        'custom': custom, 'default': default.keywords if default else '',
        'matched': data.hosts(project).filter(data.interesting()).count(),
    }, 'settings')


def _change_lists(request, project):
    from scanEngine.models import InterestingLookupModel, Wordlist
    do, back = request.POST.get('do'), go(project, 'lists')
    upload = request.FILES.get('file')
    if upload and upload.size > 50 * 1024 * 1024:
        messages.error(request, _('Ce fichier dépasse 50 Mo.'))
        return back
    if do == 'add_words':
        name, short = (request.POST.get('name') or '').strip()[:200], (request.POST.get('short') or '').strip()
        if not upload or not name or not re.fullmatch(r'[A-Za-z0-9_\-]{1,50}', short):
            messages.error(request, _('Il faut un nom, un nom court (lettres, chiffres, tirets) et un fichier texte.'))
        elif Wordlist.objects.filter(short_name=short).exists():
            messages.error(request, _('Ce nom court est déjà pris.'))
        else:
            text = upload.read().decode('utf-8', 'ignore')
            (Path(conf.RENGINE_WORDLISTS) / f'{short}.txt').write_text(text, encoding='utf-8')
            Wordlist.objects.create(name=name, short_name=short, count=len(text.splitlines()))
            messages.success(request, _('Liste ajoutée.'))
    elif do == 'delete_words':
        row = Wordlist.objects.filter(pk=number(request.POST.get('id')) or 0).first()
        if row:
            if re.fullmatch(r'[A-Za-z0-9_\-.]{1,60}', row.short_name):
                (Path(conf.RENGINE_WORDLISTS) / f'{row.short_name}.txt').unlink(missing_ok=True)
            row.delete()
            messages.success(request, _('Liste supprimée.'))
    elif do in ('add_nuclei', 'add_gf') and may(request.user, CONFIG):
        folder, end = (Path.home() / 'nuclei-templates', '.yaml') if do == 'add_nuclei' else (Path.home() / '.gf', '.json')
        name = os.path.basename(upload.name) if upload else ''
        if not SAFE_NAME.fullmatch(name) or not name.endswith(end):
            messages.error(request, _('Choisissez un fichier {end} au nom simple (lettres, chiffres, tirets).', end=end))
        else:
            text = upload.read().decode('utf-8', 'replace')
            try:
                valid = isinstance(yaml.safe_load(text), dict)  # JSON is also valid YAML
            except yaml.YAMLError:
                valid = False
            if valid:
                folder.mkdir(parents=True, exist_ok=True)
                (folder / name).write_text(text, encoding='utf-8')
                messages.success(request, _('Fichier ajouté : {name}.', name=name))
            else:
                messages.error(request, _('Ce fichier n’est pas valide.'))
    elif do in ('delete_nuclei', 'delete_gf') and may(request.user, CONFIG):
        name = request.POST.get('name') or ''
        path = Path.home() / ('nuclei-templates' if do == 'delete_nuclei' else '.gf') / (name if do == 'delete_nuclei' else f'{name}.json')
        if SAFE_NAME.fullmatch(name) and path.is_file():
            path.unlink()
            messages.success(request, _('Fichier supprimé.'))
    elif do == 'keywords' and may(request.user, LOOKUP):
        row = InterestingLookupModel.objects.filter(custom_type=True).order_by('-id').first() or InterestingLookupModel(custom_type=True)
        row.keywords = ', '.join(dict.fromkeys(w.strip().lower() for w in re.split(r'[,\n]+', request.POST.get('keywords') or '') if w.strip()))
        row.url_lookup, row.title_lookup = bool(request.POST.get('in_name')), bool(request.POST.get('in_title'))
        row.condition_200_http_lookup = bool(request.POST.get('only_200'))
        row.save()
        messages.success(request, _('Mots enregistrés.'))
    return back


@screen(see=SYSTEM, act=SYSTEM)
def programs(request, project):
    from scanEngine.models import InstalledExternalTool
    rows = list(InstalledExternalTool.objects.order_by('name'))
    if request.method == 'POST':
        return _change_programs(request, project, rows)
    versions = cache.get('easm-versions') or {}
    for r in rows:
        v = versions.get(r.id) or {}
        r.version, r.latest = v.get('version'), v.get('latest')
        r.behind = bool(r.version and r.latest and _numbers(r.version) < _numbers(r.latest))
    return show(request, 'programs.html', {
        'rows': rows, 'checked': versions.get('when'), 'behind': sum(r.behind for r in rows),
        'edit': next((r for r in rows if r.id == number(request.GET.get('edit'))), None)}, 'settings')


def _numbers(version):
    return tuple(int(x) for x in re.findall(r'\d+', version or '')[:3])


def _versions(rows):
    """Installed versions are read by the worker, the newest ones on GitHub."""
    import requests
    from reNgine.tasks import run_command
    asked = {r.id: run_command.apply_async(args=(r.version_lookup_command,), kwargs={'combine_output': True, 'shell': True})
             for r in rows if r.version_lookup_command}

    def newest(row):
        path = re.sub(r'^https?://github\.com/', '', row.github_url or '').strip('/')
        if not re.fullmatch(r'[\w.\-]+/[\w.\-]+', path):
            return None
        try:
            return requests.get(f'https://api.github.com/repos/{path}/releases/latest', timeout=8).json().get('tag_name')
        except Exception:
            return None
    with ThreadPoolExecutor(8) as pool:
        latest = dict(zip([r.id for r in rows], pool.map(newest, rows)))
    out = {'when': timezone.now()}
    for r in rows:
        version = None
        if r.id in asked:
            try:
                text = str(asked[r.id].get(timeout=20)[1])
                version = (re.search(r'v?\d+\.\d+(\.\d+)?', text) or [None])[0]
            except Exception:
                version = None
        out[r.id] = {'version': version, 'latest': latest.get(r.id)}
    cache.set('easm-versions', out, 7 * 86400)


def _change_programs(request, project, rows):
    from reNgine.tasks import run_command
    from scanEngine.forms import ExternalToolForm
    do, back = request.POST.get('do'), go(project, 'programs')
    row = next((r for r in rows if r.id == number(request.POST.get('id'))), None)
    folder = Path(conf.RENGINE_TOOL_GITHUB_PATH)
    if do == 'versions':
        _versions(rows)
        messages.success(request, _('Versions vérifiées.'))
    elif do == 'update' and row:
        command = (row.update_command or '').strip()
        if not command:
            messages.error(request, _('Aucune commande de mise à jour pour cet outil.'))
            return back
        cwd = None
        if command.lower() == 'git pull':
            cwd = row.github_clone_path or str(folder / (row.install_command or '').rstrip('/').split('/')[-1])
        run_command.apply_async(args=(command,), kwargs={'cwd': cwd, 'shell': True})
        cache.delete('easm-versions')
        messages.success(request, _('Mise à jour de {name} lancée. Vérifiez les versions dans quelques minutes.', name=row.name))
    elif do == 'delete' and row and not row.is_default:
        name = (row.install_command or '').rstrip('/').split('/')[-1].split('@')[0]
        if 'go install' in (row.install_command or '') and SAFE_NAME.fullmatch(name):
            run_command.apply_async(args=(f'rm -f -- /go/bin/{name}',))
        elif row.github_clone_path and os.path.normpath(row.github_clone_path).startswith(os.path.normpath(folder) + os.sep):
            run_command.apply_async(args=(f'rm -rf -- {os.path.normpath(row.github_clone_path)}',))
        row.delete()
        messages.success(request, _('Outil retiré.'))
    elif do == 'save':
        form = ExternalToolForm(request.POST, instance=row if row and not row.is_default else None)
        if not form.is_valid():
            messages.error(request, _('Vérifiez les champs : {names}.', names=', '.join(form.errors)))
            return back
        new = form.instance.pk is None
        tool = form.save(commit=False)
        command = tool.install_command.strip()
        if new and 'git clone' in command:
            name = command.rstrip('/').split('/')[-1].removesuffix('.git')
            if not SAFE_NAME.fullmatch(name):
                messages.error(request, _('Adresse GitHub non reconnue.'))
                return back
            tool.github_clone_path, tool.is_github_cloned = str(folder / name), True
            command = f'{command} {folder / name} && pip install -r {folder / name}/requirements.txt'
        tool.save()
        if new:
            run_command.apply_async(args=(command,), kwargs={'shell': True})
        messages.success(request, _('Installation lancée.') if new else _('Outil enregistré.'))
    return back


@screen(see=CONFIG, act=CONFIG)
def configs(request, project):
    """Text settings of the scanning programs (API keys of the sources, speed...)."""
    chosen = next((c for c in CONFIGS if c[0] == request.GET.get('tool')), CONFIGS[0])
    path = _config_path(chosen[0], chosen[2])
    if request.method == 'POST':
        text = (request.POST.get('text') or '').replace('\r\n', '\n')
        if chosen[2].endswith('.yaml'):
            try:
                yaml.safe_load(text)
            except yaml.YAMLError:
                messages.error(request, _('Ce texte n’est pas valide, rien n’a été changé.'))
                return go(project, 'configs', query=f'?tool={chosen[0]}')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        messages.success(request, _('Réglage de {name} enregistré.', name=chosen[1]))
        return go(project, 'configs', query=f'?tool={chosen[0]}')
    return show(request, 'configs.html', {'all': CONFIGS, 'chosen': chosen, 'path': f'~/.config/{chosen[0]}/{chosen[2]}',
                                          'text': path.read_text(errors='replace') if path.is_file() else ''}, 'settings')


# ------------------------------------------------------------- outside services

def _ollama(method, path, **kwargs):
    import requests
    from reNgine.definitions import OLLAMA_INSTANCE
    return requests.request(method, f'{OLLAMA_INSTANCE}{path}', **{'timeout': 6, **kwargs})


def _installed_models():
    """(models, version of Ollama). The version is '' when it does not answer."""
    try:
        models = _ollama('GET', '/api/tags').json().get('models', [])
        return sorted(models, key=lambda m: m['name']), _ollama('GET', '/api/version').json().get('version') or '?'
    except Exception:
        return [], ''


def _pull(model):
    """Download a model in the background. The page reads the progress in the cache."""
    import json
    key = 'easm-model-pull'
    try:
        with _ollama('POST', '/api/pull', json={'name': model, 'stream': True}, stream=True, timeout=(10, 600)) as answer:
            for line in answer.iter_lines():
                step = json.loads(line or b'{}')
                if step.get('error'):
                    cache.set(key, {'model': model, 'error': str(step['error'])[:300]}, 600)
                    return
                if step.get('total'):
                    cache.set(key, {'model': model, 'percent': round(100 * step.get('completed', 0) / step['total']),
                                    'done_size': step.get('completed', 0), 'size': step['total']}, 600)
                if step.get('status') == 'success':
                    cache.set(key, {'model': model, 'done': True}, 120)
                    return
    except Exception:
        pass
    cache.set(key, {'model': model, 'error': _('Le téléchargement s’est arrêté.')}, 600)


CHANNELS = (('slack', 'Slack', (('slack_hook_url', 'Adresse du webhook'),)), ('discord', 'Discord', (('discord_hook_url', 'Adresse du webhook'),)),
            ('telegram', 'Telegram', (('telegram_bot_token', 'Jeton du robot'), ('telegram_bot_chat_id', 'Numéro de la discussion'))),
            ('lark', 'Lark', (('lark_hook_url', 'Adresse du webhook'),)))
TOPICS = (('send_scan_status_notif', 'Début et fin des scans'), ('send_vuln_notif', 'Failles trouvées'),
          ('send_subdomain_changes_notif', 'Adresses apparues ou disparues'), ('send_interesting_notif', 'Noms sensibles'),
          ('send_scan_output_file', 'Joindre les fichiers de résultats'), ('send_scan_tracebacks', 'Joindre les erreurs techniques'))


@screen(see=CONFIG, act=CONFIG)
def services(request, project):
    from dashboard.models import NetlasAPIKey, OllamaSettings, OpenAiAPIKey
    from easm import ai
    from reNgine.llm.config import DEFAULT_GPT_MODELS
    from scanEngine.models import Notification, Proxy
    if request.method == 'POST':
        return _change_services(request, project)
    models, version = _installed_models()
    keys = {'openai': OpenAiAPIKey.objects.first(), 'netlas': NetlasAPIKey.objects.first()}
    row, proxy = Notification.objects.first(), Proxy.objects.first()
    return show(request, 'services.html', {
        'models': models, 'version': version, 'model': _model(), 'gpt': [m['name'] for m in DEFAULT_GPT_MODELS],
        'think': OllamaSettings.objects.filter(think=True).exists(), 'offer': ai.offers(models, version), 'trial': ai.trial(project), 'other': ai.other_service(),
        'pull': cache.get('easm-model-pull'), 'keys': {k: ('…' + v.key[-4:] if v and v.key else '') for k, v in keys.items()},
        'channels': [{'key': k, 'name': n, 'on': bool(row and getattr(row, f'send_to_{k}')),
                      'fields': [{'name': f, 'label': label, 'set': bool(row and getattr(row, f))} for f, label in fields]} for k, n, fields in CHANNELS],
        'topics': [{'key': k, 'label': label, 'on': getattr(row, k) if row else True} for k, label in TOPICS],
        'proxy': proxy, 'mail': {'on': bool(conf.EMAIL_HOST and conf.ASM_ALERT_EMAIL_RECIPIENTS), 'n': len(conf.ASM_ALERT_EMAIL_RECIPIENTS)},
    }, 'settings')


def _change_services(request, project):
    from dashboard.models import NetlasAPIKey, OpenAiAPIKey
    from scanEngine.models import Notification, Proxy
    do, back = request.POST.get('do'), go(project, 'services')
    if do != 'proxy' and not may(request.user, SYSTEM):
        messages.error(request, _('Votre rôle ne permet pas cette action.'))
        return back
    if do in ('key_openai', 'key_netlas'):
        kind = {'key_openai': OpenAiAPIKey, 'key_netlas': NetlasAPIKey}[do]
        value = (request.POST.get('key') or '').strip()
        if request.POST.get('remove'):
            kind.objects.all().delete()
            messages.success(request, _('Clé supprimée.'))
        elif value:
            row = kind.objects.first() or kind()
            row.key = value[:500]
            row.save()
            messages.success(request, _('Clé enregistrée.'))
    elif do == 'model':
        from easm import ai
        name = (request.POST.get('model') or '').strip()[:500]
        if name:
            ai.choose(name, bool(request.POST.get('think')))
            messages.success(request, _('Modèle choisi : {name}.', name=name))
    elif do == 'ask':
        from easm.base import language
        from reNgine.asm.ai import writing
        writing.ask(project, 'try', '', request.user, language(request))
        return go(project, 'services', query='#ia')
    elif do == 'pull':
        name = (request.POST.get('model') or '').strip()
        if re.fullmatch(r'[A-Za-z0-9._\-/]+(:[A-Za-z0-9._\-]+)?', name):
            import threading
            cache.set('easm-model-pull', {'model': name, 'percent': 0}, 600)
            threading.Thread(target=_pull, args=(name,), daemon=True).start()
            messages.success(request, _('Téléchargement lancé.'))
        else:
            messages.error(request, _('Nom de modèle non reconnu.'))
    elif do == 'drop':
        try:
            done = _ollama('DELETE', '/api/delete', json={'name': request.POST.get('model')}, timeout=30).status_code == 200
        except Exception:
            done = False
        (messages.success if done else messages.error)(request, _('Modèle supprimé.') if done else _('Le modèle n’a pas pu être supprimé.'))
    elif do == 'notify':
        row = Notification.objects.first() or Notification()
        for key, _name, fields in CHANNELS:
            on = bool(request.POST.get(f'send_to_{key}'))
            for field, _label in fields:
                if value := (request.POST.get(field) or '').strip():  # an empty field keeps the saved one
                    setattr(row, field, value[:200])
                if not getattr(row, field):
                    if on:
                        messages.warning(request, _('{name} reste éteint : il manque une information.', name=_name))
                    on = False
            setattr(row, f'send_to_{key}', on)
        for key, _label in TOPICS:
            setattr(row, key, bool(request.POST.get(key)))
        row.save()
        messages.success(request, _('Notifications enregistrées.'))
    elif do == 'try':
        messages.success(request, _('Message d’essai envoyé aux canaux allumés.')) if _try_channels() else messages.error(
            request, _('Aucun message n’est parti. Vérifiez les adresses et la connexion.'))
    elif do == 'proxy':
        row = Proxy.objects.first() or Proxy()
        row.proxies = '\n'.join(x.strip() for x in (request.POST.get('proxies') or '').splitlines() if x.strip())
        row.use_proxy = bool(request.POST.get('use_proxy')) and bool(row.proxies)
        row.save()
        messages.success(request, _('Proxy enregistré.'))
    return back


def _try_channels():
    from reNgine.utilities.notification import send_discord_message, send_lark_message, send_slack_message, send_telegram_message
    from scanEngine.models import Notification
    row, sent = Notification.objects.first(), 0
    text = _('Essai : l’interface EASM peut envoyer des messages ici.')
    for key, send in (('slack', send_slack_message), ('discord', send_discord_message), ('telegram', send_telegram_message), ('lark', send_lark_message)):
        if row and getattr(row, f'send_to_{key}'):
            try:
                send(text)
                sent += 1
            except Exception:
                continue
    return sent


@screen(see=CONFIG)
def pull_state(request, project):
    from easm.base import as_json
    state = cache.get('easm-model-pull') or {}
    return as_json({**data.live_summary(project), 'state': 'busy' if 'percent' in state else 'idle', 'percent': state.get('percent')})


# --------------------------------------------------------------------- platform

@screen(see=SYSTEM, act=SYSTEM)
def platform(request, project):
    from reNgine.asm.threats import state
    from startScan.models import Command, EndPoint, ScanHistory, Subdomain, Vulnerability
    mine = ScanHistory.objects.filter(domain__project=project)
    if request.method == 'POST':
        do, back = request.POST.get('do'), go(project, 'platform')
        if do == 'shots':
            messages.success(request, counted(actions.delete_screenshots(project), '{n} capture supprimée.', '{n} captures supprimées.'))
        elif do == 'scans':
            if mine.filter(scan_status__in=data.IN_PROGRESS).exists():
                messages.error(request, _('Un scan en cours doit d’abord être arrêté.'))
                return back
            n = mine.count()
            for scan in mine:
                actions.delete_scan(scan)
            messages.success(request, counted(
                n, '{n} scan supprimé. Le registre des failles garde sa mémoire.', '{n} scans supprimés. Le registre des failles garde sa mémoire.'))
        elif do == 'journal':
            old = Command.objects.filter(time__lt=timezone.now() - timezone.timedelta(days=30))
            n = old.count()
            old.delete()
            messages.success(request, counted(n, '{n} commande effacée du journal.', '{n} commandes effacées du journal.'))
        return back
    total, used, free = shutil.disk_usage('/')
    return show(request, 'platform.html', {
        'total': total, 'used': used, 'free': free, 'percent': round(100 * used / total) if total else 0,
        'scans': mine.count(), 'hosts': Subdomain.objects.filter(target_domain__project=project).values('name').distinct().count(),
        'pages': EndPoint.objects.filter(target_domain__project=project).count(), 'vulns': Vulnerability.objects.filter(target_domain__project=project).count(),
        'shots': EndPoint.objects.filter(target_domain__project=project).exclude(screenshot_path=None).exclude(screenshot_path='').count(),
        'commands': Command.objects.count(), 'threats': state(project),
        'version': conf.RENGINE_CURRENT_VERSION, 'online': _installed_models()[1], 'workers': _workers(),
    }, 'settings')


def _workers():
    """Is somebody there to run the scans? Kept one minute."""
    n = cache.get('easm-workers')
    if n is None:
        try:
            from reNgine.celery import app
            n = len(app.control.ping(timeout=1.5) or [])
        except Exception:
            n = 0
        cache.set('easm-workers', n, 60)
    return n


# --------------------------------------------------------------- users, projects

def _protected(me, other):
    """Same guards as the former page."""
    if other.is_superuser and not me.is_superuser:
        return _('Seul le super-administrateur peut changer un super-administrateur.')
    return ''


@screen(see=SYSTEM, act=SYSTEM)
def users(request, project):
    from dashboard.models import Project
    from rolepermissions.roles import assign_role, clear_roles
    User = get_user_model()
    if request.method == 'POST':
        do, back = request.POST.get('do'), go(project, 'users')
        other = User.objects.filter(pk=number(request.POST.get('id')) or 0).first()
        role, secret = request.POST.get('role'), request.POST.get('password') or ''
        chosen = Project.objects.filter(pk__in=[number(x) for x in request.POST.getlist('project')])
        if do != 'create' and other is None:
            messages.error(request, _('Ce compte n’existe plus.'))
            return back
        if other and (why := _protected(request.user, other)):
            messages.error(request, why)
            return back
        if do in ('toggle', 'delete') and other == request.user:
            messages.error(request, _('Vous ne pouvez pas supprimer ou désactiver votre propre compte.'))
            return back
        if do == 'toggle':
            other.is_active = not other.is_active
            other.save()
            messages.success(request, _('Compte activé.') if other.is_active else _('Compte désactivé.'))
            return back
        if do == 'delete':
            # The scans point to the person who started them: they would go with the account.
            from startScan.models import ScanHistory
            ScanHistory.objects.filter(initiated_by=other).update(initiated_by=None)
            other.delete()
            messages.success(request, _('Compte supprimé. Les scans et décisions de cette personne restent.'))
            return back
        name = (request.POST.get('username') or '').strip()
        try:
            if do == 'create':
                if not re.fullmatch(r'[\w.@+\-]{1,150}', name) or User.objects.filter(username__iexact=name).exists():
                    raise ValidationError(_('Ce nom d’utilisateur est vide, déjà pris ou contient un espace.'))
                validate_password(secret, User(username=name))
            elif secret:
                validate_password(secret, other)
            if role not in ROLES or role == 'unknown':
                raise ValidationError(_('Choisissez un rôle.'))
            if other == request.user and not other.is_superuser and role != 'sys_admin':
                raise ValidationError(_('Vous ne pouvez pas retirer votre propre rôle d’administrateur.'))
        except ValidationError as e:
            messages.error(request, ' '.join(e.messages))
            return back
        if do == 'create':
            other = User.objects.create_user(username=name, password=secret)
        elif secret:
            other.set_password(secret)
            other.save()
        clear_roles(other)
        assign_role(other, role)
        other.projects.set(chosen)
        messages.success(request, _('Compte créé.') if do == 'create' else _('Compte enregistré.'))
        return back
    rows = list(User.objects.prefetch_related('projects', 'groups').order_by('-is_active', 'username'))
    for u in rows:
        u.role = get_user_groups(u)
        u.role_name = ROLES[u.role]
        u.mine = {p.id for p in u.projects.all()}
        u.locked = _protected(request.user, u)
    return show(request, 'users.html', {'rows': rows, 'roles': [(k, v) for k, v in ROLES.items() if k != 'unknown'],
                                        'all_projects': Project.objects.order_by('name'), 'rights': _rights()}, 'settings')


RIGHTS = ((None, 'Lire les résultats de ses projets'), (SCAN, 'Lancer et arrêter des scans'), (TARGETS, 'Ajouter ou retirer des domaines'),
          (DECIDE, 'Décider sur une faille'), (RESULTS, 'Supprimer des résultats'), (CONFIG, 'Changer moteurs et périmètre'),
          (SYSTEM, 'Gérer comptes, clés et plateforme'))


def _rights():
    """What each role may do, read from the code itself."""
    from reNgine import roles
    kinds = (roles.Auditor, roles.PenetrationTester, roles.SysAdmin)
    return [(label, [p is None or bool(k.available_permissions.get(p)) for k in kinds]) for p, label in RIGHTS]


@screen(act=SYSTEM)
def projects(request, project):
    from dashboard.models import Project
    User = get_user_model()
    if request.method == 'POST':
        do, back = request.POST.get('do'), go(project, 'projects')
        row = get_user_projects(request.user).filter(pk=number(request.POST.get('id')) or 0).first()
        if do == 'delete':
            if row is None:
                return back
            if Project.objects.count() == 1:
                messages.error(request, _('C’est le dernier projet : créez-en un autre d’abord.'))
                return back
            if data.scans(row).filter(scan_status__in=data.IN_PROGRESS).exists():
                messages.error(request, _('Un scan en cours doit d’abord être arrêté.'))
                return back
            for domain in row.domain_set.all():
                actions.delete_domain(domain)
            row.delete()
            messages.success(request, _('Projet supprimé.'))
            other = get_user_projects(request.user).first()
            return go(project if row.slug != project.slug else other, 'projects')
        name, description = (request.POST.get('name') or '').strip()[:500], (request.POST.get('description') or '').strip()
        slug = slugify(name)
        if not slug or Project.objects.filter(slug=slug).exclude(pk=row.pk if row else None).exists():
            messages.error(request, _('Ce nom de projet est vide ou déjà pris.'))
            return back
        here = row is not None and row.id == project.id
        row = row or Project(insert_date=timezone.now())
        row.name, row.slug, row.description = name, slug, description
        row.save()
        row.users.set(User.objects.filter(pk__in=[number(x) for x in request.POST.getlist('user')]))
        messages.success(request, _('Projet enregistré.'))
        return go(row if here else project, 'projects')
    rows = list(get_user_projects(request.user).prefetch_related('users').annotate(n=Count('domain')).order_by('name'))
    for p in rows:
        p.members = {u.id for u in p.users.all()}
        p.todo = data.todo(p).count()
    return show(request, 'projects.html', {'rows': rows, 'people': User.objects.filter(is_active=True).order_by('username')}, 'settings')


def welcome(request):
    """First opening: no project yet."""
    from django.http import HttpResponse
    from django.template import loader
    from dashboard.models import Project
    from django.utils import translation
    if not request.user.is_authenticated:
        return redirect(f"{reverse('login')}?next=/easm/")
    if get_user_projects(request.user).exists():
        return redirect('easm_home')
    allowed, error = may(request.user, SYSTEM), ''
    with translation.override(language(request)):
        if request.method == 'POST' and allowed:
            from targetApp.models import Domain
            name = (request.POST.get('name') or '').strip()[:500]
            slug = slugify(name)
            if not slug or Project.objects.filter(slug=slug).exists():
                error = _('Ce nom de projet est vide ou déjà pris.')
            else:
                project = Project.objects.create(name=name, slug=slug, insert_date=timezone.now())
                project.users.add(request.user)
                _first_scope(project, request.POST)
                if Domain.objects.filter(project=project).exists():
                    messages.success(request, _('Projet créé. Il reste à lancer une première découverte.'))
                return go(project, 'today')
        return HttpResponse(loader.get_template('easm/welcome.html').render(
            {**frame(request), 'allowed': allowed, 'error': error, 'name': request.POST.get('name', ''), 'domains': request.POST.get('domains', '')}))


def _first_scope(project, post):
    """The names typed at the first opening are both the scope and the first domains."""
    from startScan.models import ScopePolicy, ScopeRule
    names, _refused = _patterns(post.get('domains'))
    ScopePolicy.objects.create(project=project, strict_mode=True)
    for name in names:
        ScopeRule.objects.get_or_create(project=project, pattern=name, defaults={'mandate_reference': (post.get('reference') or '').strip()[:500]})
    actions.add_domains(project, '\n'.join(n.removeprefix('*.') for n in names))
