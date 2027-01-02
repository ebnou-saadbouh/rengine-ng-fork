"""Every text the interface can show, read from the source itself: the tests use it to
prove that none is missing in English."""
import ast
import re
from pathlib import Path

HERE = Path(__file__).parent
_STRING = r'"((?:[^"\\]|\\.)*)"'
# Words found in the code that are the same in every language, or that nobody sees.
_SAME = {
    'Hi @', 'Llama 3.2 3B', 'Qwen 3.8 27B', 'M j', 'MySQL', 'No WAF', 'Vary', 'X-Go', 'X-Side', 'X-Side, Cookie',
    'Amass', 'Content-Disposition', 'Content-Type', 'EASM interface', 'Elasticsearch', 'English', 'French', 'Failed to create results directory',
    'Blocked by scope guardrail', 'No tasks configured', 'Memcached', 'MongoDB', 'Naabu', 'Nuclei', 'Open ports: ', 'Oracle', 'PostgreSQL', 'Redis',
    'SQL Server', 'Scan aborted', 'Strict', 'Subfinder', 'Technologies: ', 'Telnet', 'You have been successfully logged out',
    'ASM - Monitoring (inventory)', 'Initial Scan - reNgine recommended',
}


def _shown(text):
    """A word or a sentence, not a key, a pattern or a column name."""
    if text in _SAME or text.startswith(('Subscan - ', 'scan - ', 'initial scan - ', '<')) or '\n' in text or re.search(r'[\\^]|\[A-Z', text):
        return False
    if text.startswith('{n} ') or text.count(' ') >= 4:
        return True
    return bool(re.match(r'[«]?\s?[A-ZÀÉÊ].*[a-zé]', text) or (' ' in text and re.search(r'[éèêàçùô’]', text)))


def _python(path):
    tree, skip, marked = ast.parse(path.read_text(encoding='utf-8')), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr):        # comments between quotes
            skip.add(id(node.value))
        elif isinstance(node, ast.JoinedStr):  # pieces of a longer text
            skip |= {id(x) for x in node.values}
        elif isinstance(node, ast.Call) and getattr(node.func, 'id', '') in ('_', 'plural', 'counted'):
            marked |= {id(x) for arg in node.args for x in ast.walk(arg)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
            if _shown(node.value) or (id(node) in marked and ' ' in node.value):
                yield node.value


def _template(path):
    text = path.read_text(encoding='utf-8')
    for tag in re.findall(r'\{%\s*tn?\s+(.*?)%\}', text, re.S):
        yield from re.findall(r'(?<![=\w])' + _STRING, re.sub(r'\w+=' + _STRING, '', tag))
    for tag in re.findall(r'\{%\s*include\s+(.*?)%\}', text, re.S):   # sentences given to a shared piece
        yield from (x for x in re.findall(r'\w+=' + _STRING, tag) if ' ' in x)


def collect():
    """{text: file where it is written}"""
    out = {}
    for path in sorted(HERE.rglob('*.py')):
        if not {'tests', 'migrations', 'management'} & set(path.parts) and path.name != 'texts.py':
            for text in _python(path):
                out.setdefault(text, path.name)
    for path in sorted(HERE.rglob('*.html')):
        for text in _template(path):
            out.setdefault(text, path.name)
    return out
