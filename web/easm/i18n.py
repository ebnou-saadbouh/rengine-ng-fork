"""The two languages of the interface.

French is the language of the source: the text written in a template IS the key.
English comes from en.lang, one line per text: "français|English". A text missing
from the file is shown in French, and tests/test_i18n.py fails.
"""
import re
from functools import lru_cache
from pathlib import Path

from django.utils.html import format_html
from django.utils.safestring import mark_safe
from django.utils.translation import get_language

LANGUAGES = ('fr', 'en')


@lru_cache(maxsize=1)
def english():
    lines = (Path(__file__).parent / 'en.lang').read_text(encoding='utf-8').splitlines()
    return dict(line.split('|', 1) for line in lines if '|' in line and not line.startswith('#'))


def is_english():
    return (get_language() or 'fr').startswith('en')


def translate(text):
    if is_english():
        return english().get(str(text), text)
    return text


# Sentences that the scan code writes in the database, always in French. The words
# between braces change from one line to the other.
STORED = (
    "Cet actif n'est pas à nous : aucun test ne lui est envoyé.",
    'La revérification existe seulement pour les failles trouvées par Nuclei.',
    'Adresse exacte du test inconnue. Elle sera enregistrée au prochain scan qui voit la faille.',
    'Test ou adresse inconnus, revérification impossible.',
    "Test non officiel : il n'est plus lancé.",
    'Le test a dépassé le temps autorisé.',
    'Nuclei ne démarre pas ({x}).',
    "Ce test n'existe plus dans les modèles Nuclei installés, ou sa signature n'est pas valide.",
    'Nuclei a échoué.',
    "Le test n'a envoyé aucune requête.",
    "Une partie du test n'a pas abouti ({x}).",
    'La résolution du nom a échoué.',
    'Notre propre connexion Internet semble coupée.',
    "Ce nom de domaine n'existe plus.",
    'Rien ne répond sur le port {x}.',
    'Le même test trouve encore la faille.',
    'Le site a refusé le test : faille corrigée, ou seulement protégée par un pare-feu ? À vérifier sur le serveur.',
    'Le serveur derrière la passerelle ne répond plus (code {x}).',
    "Le site refuse nos requêtes, même sa page d'accueil (code {x}). À vérifier sur le serveur.",
    'Le site répond mal, impossible de conclure.',
    'Le service répond et le même test ne trouve plus la faille.',
    'Erreur interne pendant la vérification.',
    "Le scan s'est arrêté avant la fin. Cause la plus courante : l'outil ou l'ordinateur a redémarré.",
    "{x} s'est arrêté en erreur (code {x}).",
    "{x} s'est arrêté en erreur (code {x}) : {x}",
    "{x} n'a pas pu démarrer : {x}",
    '{x} a été arrêté par le système, souvent par manque de mémoire.',
    "Naabu n'a trouvé l'adresse IP d'aucun nom : aucun port testé. Le nom n'existe pas, ou les serveurs DNS publics "
    'ne répondent pas.',
    "Nuclei n'a lancé aucun test. Vérifiez les tests choisis dans le moteur et leur installation.",
)


@lru_cache(maxsize=1)
def _stored_patterns():
    return [(re.compile(re.escape(s).replace(r'\{x\}', '(.+)'), re.S), s) for s in STORED]


def stored(text):
    """A sentence read from the database, in the language of the reader."""
    for pattern, sentence in _stored_patterns():
        if found := pattern.fullmatch(text or ''):
            pieces = translate(sentence).split('{x}')
            return ''.join(a + b for a, b in zip(pieces, [*found.groups(), '']))
    return translate(text or '')


def _(text, **values):
    """For Python code: a plain string (escaped later by the template)."""
    text = translate(text)
    # « le 28 déc. » at the end of a sentence would give two dots.
    return re.sub(r'(?<=\w)\.\.(?= |$)', '.', text.format(**values)) if values else text


def plural(n, one, many):
    """French counts 0 and 1 as singular, English only 1."""
    single = n == 1 if is_english() else abs(n) < 2
    return one if single else many


def counted(n, one, many, **values):
    return _(plural(n, one, many), n=n, **values)


def html(text, **values):
    """For templates: our own text is trusted, the values are escaped."""
    text = translate(text)
    return mark_safe(re.sub(r'(?<=\w)\.\.(?= |$)', '.', format_html(text, **values))) if values else mark_safe(text)
