"""One way to talk to a language model, for every AI feature of the fork.

Two protocols:
  - Ollama (local): its own API, /api/chat. It alone gives the size of the context, the
    "thinking" of the model and a schema for the answer (github.com/ollama/ollama,
    docs/api.md and docs/capabilities/thinking.mdx);
  - everything else (OpenAI, OpenRouter, Anthropic...): the OpenAI chat format.

Which model: the one given, else the active AIProvider row, else the one chosen by the
administrator in « Services externes ».

Fail-soft: errors are returned, never raised, so an AI hiccup never breaks a scan.
"""

import json
import logging
import os
import re
import time

import requests

from reNgine.definitions import OLLAMA_INSTANCE

logger = logging.getLogger(__name__)

# Silence accepted from the server, in seconds. A large local model without a graphics
# card can take minutes to load and to read the question. The answer then comes word by
# word, so a long answer is never cut by this delay.
DEFAULT_TIMEOUT = int(os.environ.get('ASM_AI_TIMEOUT', '600'))
# Without this, Ollama keeps 4,096 tokens on a small machine and silently forgets the
# beginning of a longer question (docs/context-length.mdx).
MIN_CONTEXT, MAX_CONTEXT = 4096, 16384
THINKING_TOKENS = 4096  # what a model may write for itself before its answer


def chosen_model():
    """The choice made in « Services externes », as a provider that is not saved."""
    from dashboard.models import OllamaSettings, OpenAiAPIKey
    from startScan.models import AIProvider
    row = OllamaSettings.objects.first()
    if row is None or not row.selected_model:
        return None
    if row.use_ollama:
        provider = AIProvider(name='Ollama', base_url=f'{OLLAMA_INSTANCE}/v1', model=row.selected_model)
        provider.think = row.think
        return provider
    key = OpenAiAPIKey.objects.first()
    return AIProvider(name='OpenAI', base_url='https://api.openai.com/v1', model=row.selected_model, api_key=key.key if key else '')


def get_provider(provider=None):
    """The model to use, or None when nobody chose one."""
    if provider is not None:
        return provider
    from startScan.models import AIProvider
    rows = AIProvider.objects.filter(is_active=True)
    return rows.filter(is_default=True).first() or rows.first() or chosen_model()


def is_local(provider):
    """Served by our own Ollama: nothing leaves the server."""
    return provider.base_url.startswith(OLLAMA_INSTANCE) or bool(re.match(r'https?://[^/]+:11434(/|$)', provider.base_url))


def _tokens(text):
    return len(text) // 3  # on the safe side for French


def _ask_ollama(prov, system, prompt, max_tokens, temperature, schema):
    think = bool(getattr(prov, 'think', False))
    room = max_tokens + (THINKING_TOKENS if think else 0)
    context = min(MAX_CONTEXT, max(MIN_CONTEXT, -(-(_tokens(system + prompt) + room) // 1024) * 1024))
    payload = {
        'model': prov.model, 'stream': True, 'think': think,
        'messages': [*([{'role': 'system', 'content': system}] if system else []), {'role': 'user', 'content': prompt}],
        'options': {'num_ctx': context, 'num_predict': room, 'temperature': temperature}}
    if schema:
        payload['format'] = schema
    root = re.sub(r'/v1/?$', '', prov.base_url.rstrip('/'))
    text, speed, why = [], None, None
    with requests.post(f'{root}/api/chat', json=payload, stream=True, timeout=(10, DEFAULT_TIMEOUT)) as answer:
        if answer.status_code != 200:
            error = _http_error(answer)
            if think and 'does not support thinking' in error:
                prov.think = False
                return _ask_ollama(prov, system, prompt, max_tokens, temperature, schema)
            return None, None, error
        for line in answer.iter_lines():
            step = json.loads(line or b'{}')
            if step.get('error'):
                return None, None, str(step['error'])[:300]
            text.append((step.get('message') or {}).get('content') or '')
            if step.get('done'):
                why = step.get('done_reason')
                if step.get('eval_duration'):
                    speed = round(step.get('eval_count', 0) * 1e9 / step['eval_duration'], 2)
    return ''.join(text), speed, None if why != 'length' or not schema else 'the answer was too long and was cut'


def _ask_openai(prov, system, prompt, max_tokens, temperature, schema):
    if schema:
        system = f'{system}\n\nAnswer only with one JSON object that follows this schema:\n{json.dumps(schema)}'
    payload = {
        'model': prov.model, 'max_tokens': max_tokens, 'temperature': temperature,
        'messages': [*([{'role': 'system', 'content': system}] if system else []), {'role': 'user', 'content': prompt}]}
    headers = {'Content-Type': 'application/json'}
    if prov.api_key:
        headers['Authorization'] = f'Bearer {prov.api_key}'
    answer = requests.post(f"{prov.base_url.rstrip('/')}/chat/completions", json=payload, headers=headers, timeout=DEFAULT_TIMEOUT)
    if answer.status_code != 200:
        return None, None, _http_error(answer)
    return answer.json()['choices'][0]['message']['content'], None, None


def _http_error(answer):
    body = (answer.text or '')[:300]  # truncated: it may echo the key or a long error page
    try:
        body = json.loads(answer.text)['error']
        body = body if isinstance(body, str) else body.get('message') or str(body)
    except (ValueError, KeyError, TypeError, AttributeError):
        pass
    return f'HTTP {answer.status_code}: {body}'[:300]


def chat(prompt, system=None, provider=None, max_tokens=None, temperature=None, schema=None):
    """Ask one question. Never raises.

    Returns {'status': bool, 'text': str, 'error': str or None, 'provider': name or None,
    'model': name, 'local': bool, 'seconds': float, 'speed': tokens per second or None}.
    """
    prov, done = None, {'status': False, 'text': '', 'error': None, 'provider': None, 'model': '', 'local': True, 'seconds': 0, 'speed': None}
    try:
        prov = get_provider(provider)
    except Exception as e:
        logger.error('Cannot read which AI model to use: %s', e)
    if prov is None:
        return {**done, 'error': 'no active AI provider configured'}
    done.update(provider=prov.name, model=prov.model, local=is_local(prov))
    if not prompt or not isinstance(prompt, str):
        return {**done, 'error': 'prompt must be a non-empty string'}
    ask = _ask_ollama if done['local'] else _ask_openai
    start = time.monotonic()
    try:
        text, done['speed'], error = ask(prov, system or '', prompt, max_tokens if max_tokens is not None else prov.max_tokens,
                                         temperature if temperature is not None else prov.temperature, schema)
    except requests.RequestException as e:
        text, error = None, f'request error: {e}'
    except (ValueError, KeyError, IndexError, TypeError, AttributeError) as e:
        text, error = None, f'unexpected response shape: {e}'
    done['seconds'] = round(time.monotonic() - start, 1)
    # Some servers leave the thoughts of the model in the answer.
    text = re.sub(r'<think>.*?</think>', '', text or '', flags=re.S).strip()
    if not error and not text:
        error = 'the model answered nothing'
    if error:
        logger.error('AI request failed (%s, %s): %s', prov.name, prov.model, error)
        return {**done, 'error': error[:300]}
    return {**done, 'status': True, 'text': text}


def ping(provider=None):
    """Quick check: ask the model to reply with one word."""
    return chat('Reply with exactly the single word: pong', 'You are a terse health-check endpoint.', provider, max_tokens=10)
