"""What the pages show about the AI: its texts, the model in use, what it can do here."""
import re

from easm.i18n import _

TITLES = {
    'meaning': 'En clair', 'risk': 'Ce que cela risque', 'fix': 'Comment corriger', 'check': 'Comment vérifier après',
    'close': 'À fermer ou limiter d’abord', 'update': 'À mettre à jour ou vérifier', 'question': 'À demander à l’équipe qui s’en occupe',
    'changed': 'Ce qui a changé', 'first': 'À traiter en premier', 'limits': 'Ce que cela ne dit pas',
    'state': 'Où nous en sommes', 'progress': 'Depuis 30 jours', 'answer': 'Réponse',
}
# Proposed on the page: (name for Ollama, title, what to know, oldest version of Ollama that runs it)
OFFER = (
    ('qwen3.8:27b', 'Qwen 3.8 27B', 'Récent et précis. Environ 18 Go à télécharger, et 24 à 28 Go de mémoire : une carte graphique est conseillée, '
                                    'sinon chaque texte prend plusieurs minutes.', (0, 32, 12)),
    ('llama3.2:3b', 'Llama 3.2 3B', 'Petit et rapide, même sans carte graphique. Textes plus simples, à relire avec plus d’attention.', (0, 4, 0)),
)


# What the machine said -> what to do. The rest is shown as it came.
REASONS = (
    (r'\brequires more system memory|\bout of memory', 'Ce modèle demande plus de mémoire que la machine n’en a. Choisissez un modèle plus petit.'),
    (r'\btoo long and was cut', 'Le modèle a écrit trop et n’a pas fini. Essayez un modèle plus grand, ou sans « laisser réfléchir ».'),
    (r'\banswered nothing|no JSON object|part of the answer is empty|unexpected response', 'Le modèle n’a pas répondu comme demandé. Réessayez, ou choisissez un modèle plus grand.'),
    (r'no active AI provider', 'Aucun modèle n’est choisi. Choisissez-le dans Réglages, Services externes.'),
    (r'timed? ?out', 'Le modèle n’a pas répondu à temps. Il est sans doute trop lourd pour cette machine.'),
    (r'request error|Connection', 'Le serveur d’IA ne répond pas. Vérifiez qu’il est démarré.'),
    (r'HTTP 404', 'Ce modèle n’est pas installé sur le serveur d’IA.'),
    (r'HTTP 40[13]', 'Le service d’IA refuse la clé.'),
    (r'HTTP 429', 'Le service d’IA reçoit trop de demandes, ou le crédit est épuisé.'),
)


def reason(error):
    """A failure in plain words, or '' when it is not a known one."""
    return next((_(words) for pattern, words in REASONS if re.search(pattern, error or '', re.I)), '')


def text_about(project, kind, about):
    """For ai.html: the last text, the request in progress, and if a model is chosen."""
    from reNgine.asm.ai import client, writing
    out, chosen = writing.latest(project, kind, about), client.get_provider()
    if out['failed']:
        out['failed'].reason = reason(out['failed'].error)
    row = out['text']
    parts = [(TITLES[key], row.content[key]) for key, _many, _what in writing.SHAPES[kind] if row.content.get(key)] if row else []
    return {**out, 'parts': parts, 'doubts': ', '.join(row.doubts) if row else '', 'chosen': chosen, 'minutes': writing.usual_minutes(chosen.model) if chosen and out['waiting'] else None}


def version_of(text):
    """(0, 40, 26) for '0.40.26' or '0.40.26-rc1'. Empty when unknown."""
    found = re.match(r'v?(\d+)\.(\d+)\.(\d+)', text or '')
    return tuple(map(int, found.groups())) if found else ()


def offers(installed, version):
    """Models to download: {'name', 'title', 'about', 'too_old': True when this Ollama cannot run it}."""
    have, known = {m['name'] for m in installed}, version_of(version)
    return [{'name': name, 'title': title, 'about': _(about), 'too_old': bool(known) and known < oldest}
            for name, title, about, oldest in OFFER if name not in have]


def choose(name, think):
    """The same model for everything. An AIProvider row that pointed to our own Ollama
    follows, otherwise the summary of the scans would go on with the old model."""
    from dashboard.models import OllamaSettings
    from reNgine.asm.ai import client
    from reNgine.llm.config import DEFAULT_GPT_MODELS
    from startScan.models import AIProvider
    local = all(m['name'] != name for m in DEFAULT_GPT_MODELS)
    OllamaSettings.objects.update_or_create(id=1, defaults={'selected_model': name, 'use_ollama': local, 'think': think and local})
    for row in AIProvider.objects.filter(is_active=True):
        if client.is_local(row):
            if local:
                row.model = name
            else:
                row.is_active = False
            row.save(update_fields=['model', 'is_active'])


def other_service():
    """An active AIProvider outside: it goes before the choice of the page."""
    from reNgine.asm.ai import client
    from startScan.models import AIProvider
    provider = client.get_provider()
    return provider if isinstance(provider, AIProvider) and provider.pk and not client.is_local(provider) else None


def trial(project):
    """The last try of the model: its answer, its speed, and what to expect from it."""
    out = text_about(project, 'try', '')
    row = out['text']
    if row:
        out['seconds'] = max(1, round((row.done_at - row.started_at).total_seconds()))
        out['per_text'] = max(1, round(700 / row.speed / 60)) if row.speed else None  # an explanation is about 700 tokens
    return out
