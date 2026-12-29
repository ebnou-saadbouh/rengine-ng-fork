"""French is written in the source, English in en.lang: nothing may be missing."""
import ast
import re
from collections import Counter
from pathlib import Path

from django.test import SimpleTestCase
from django.utils import translation

from easm import i18n, texts


class TranslationTests(SimpleTestCase):
    def lines(self):
        text = (Path(i18n.__file__).parent / 'en.lang').read_text(encoding='utf-8')
        return [line.split('|', 1) for line in text.splitlines() if line and not line.startswith('#')]

    def test_every_text_has_its_english(self):
        found = texts.collect()
        self.assertGreater(len(found), 900)  # the collector still sees the source
        english = dict(self.lines())
        self.assertEqual({t: where for t, where in found.items() if t not in english}, {})

    def test_file_is_clean(self):
        lines = self.lines()
        self.assertEqual([k for k, n in Counter(fr for fr, _en in lines).items() if n > 1], [])
        for french, english in lines:
            self.assertTrue(english.strip(), french)
            self.assertEqual(set(re.findall(r'\{\w*\}', french)), set(re.findall(r'\{\w*\}', english)), french)

    def test_sentences_written_by_the_recheck_are_known(self):
        """recheck.py stores French sentences in the database."""
        from reNgine.asm import recheck
        tree = ast.parse(Path(recheck.__file__).read_text(encoding='utf-8'))
        comments = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
        pieces = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values}
        logs = {id(x) for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, 'value', None) is not None
                and getattr(n.func.value, 'id', '') == 'logger' for x in ast.walk(n)}
        sentences = []
        for node in ast.walk(tree):
            if id(node) in comments | pieces | logs:
                continue
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                sentences.append(node.value)
            elif isinstance(node, ast.JoinedStr):
                sentences.append(''.join(v.value if isinstance(v, ast.Constant) else '404' for v in node.values))
        sentences = [s for s in sentences if re.match(r'[A-ZÀÉ]', s) and s.endswith('.') and ' ' in s]
        self.assertGreater(len(sentences), 18)
        with translation.override('en'):
            self.assertEqual([s for s in sentences if i18n.stored(s) == s], [])
            self.assertEqual(i18n.stored('Rien ne répond sur le port 8443.'), 'Nothing responds on port 8443.')

    def test_plural_and_punctuation(self):
        with translation.override('fr'):
            self.assertEqual([i18n.plural(n, 'une', 'des') for n in (0, 1, 2)], ['une', 'une', 'des'])
            self.assertEqual(i18n._('Vue pour la première fois le {day}.', day='28 déc.'), 'Vue pour la première fois le 28 déc.')
        with translation.override('en'):
            self.assertEqual([i18n.plural(n, 'une', 'des') for n in (0, 1, 2)], ['des', 'une', 'des'])

    def test_values_are_escaped(self):
        with translation.override('fr'):
            self.assertIn('&lt;b&gt;', i18n.html('Seulement l’adresse {host}.', host='<b>'))
