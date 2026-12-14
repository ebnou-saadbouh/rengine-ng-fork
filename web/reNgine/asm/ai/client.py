"""OpenAI-compatible chat client for the ASM AI layer.

One code path for every provider that speaks the OpenAI chat format
(/v1/chat/completions): OpenAI, Anthropic, OpenRouter, local Ollama, ...
A provider is an AIProvider row (base_url + api_key + model). Fail-soft:
errors are returned, never raised, so an AI hiccup never breaks a scan.
"""

import logging
import os

import requests

logger = logging.getLogger(__name__)

# Local models (CPU, no GPU) can be slow to load and generate, especially large
# ones. The digest is a background task, so a generous timeout is fine. Tunable
# via the ASM_AI_TIMEOUT environment variable (seconds).
DEFAULT_TIMEOUT = int(os.environ.get('ASM_AI_TIMEOUT', '600'))


def get_provider(provider=None):
    """Return the AIProvider to use.

    Explicit provider wins; otherwise the active default; otherwise the first
    active one; otherwise None.
    """
    if provider is not None:
        return provider
    from startScan.models import AIProvider
    qs = AIProvider.objects.filter(is_active=True)
    return qs.filter(is_default=True).first() or qs.first()


def chat(prompt, system=None, provider=None, max_tokens=None, temperature=None):
    """Send a single-turn chat request to an OpenAI-compatible endpoint.

    Returns a dict: {'status': bool, 'text': str, 'error': str|None,
    'provider': str|None}. Never raises.
    """
    prov = get_provider(provider)
    if prov is None:
        return {'status': False, 'text': '', 'error': 'no active AI provider configured', 'provider': None}

    if not prompt or not isinstance(prompt, str):
        return {'status': False, 'text': '', 'error': 'prompt must be a non-empty string', 'provider': prov.name}

    url = prov.base_url.rstrip('/') + '/chat/completions'
    messages = []
    if system:
        messages.append({'role': 'system', 'content': system})
    messages.append({'role': 'user', 'content': prompt})

    payload = {
        'model': prov.model,
        'messages': messages,
        'max_tokens': max_tokens if max_tokens is not None else prov.max_tokens,
        'temperature': temperature if temperature is not None else prov.temperature,
    }
    headers = {'Content-Type': 'application/json'}
    if prov.api_key:
        headers['Authorization'] = f'Bearer {prov.api_key}'

    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=DEFAULT_TIMEOUT)
    except requests.RequestException as e:
        logger.error('AI request failed (%s): %s', prov.name, e)
        return {'status': False, 'text': '', 'error': f'request error: {e}', 'provider': prov.name}

    if resp.status_code != 200:
        # Body is truncated: it may echo the key or a long error page.
        body = (resp.text or '')[:300]
        logger.error('AI endpoint %s returned %s: %s', prov.name, resp.status_code, body)
        return {'status': False, 'text': '', 'error': f'HTTP {resp.status_code}: {body}', 'provider': prov.name}

    try:
        data = resp.json()
        text = data['choices'][0]['message']['content']
    except (ValueError, KeyError, IndexError, TypeError) as e:
        return {'status': False, 'text': '', 'error': f'unexpected response shape: {e}', 'provider': prov.name}

    return {'status': True, 'text': (text or '').strip(), 'error': None, 'provider': prov.name}


def ping(provider=None):
    """Quick connectivity check: ask the model to reply with one word."""
    return chat(
        prompt='Reply with exactly the single word: pong',
        system='You are a terse health-check endpoint.',
        provider=provider,
        max_tokens=10,
    )
