"""Multi-tier AI provider orchestration: Gemini API -> Ollama Local -> Rule-based Fallback."""
import json
import os
import urllib.request
from ..core.config import DEFAULT_PROMPTS, get_gemini_key, get_gemini_model
from .redaction import redact_secrets


def ollama_host():
    return os.environ.get('OLLAMA_HOST', 'http://localhost:11434').rstrip('/')


def ollama_available():
    try:
        req = urllib.request.Request(f'{ollama_host()}/api/tags')
        with urllib.request.urlopen(req, timeout=2) as r:
            data = json.load(r)
            models = [m['name'] for m in data.get('models', [])]
            target = os.environ.get('OLLAMA_MODEL', '').strip()
            if target:
                for m in models:
                    if m == target or m.startswith(target):
                        return True, m
            # Prefer a general chat model over code-only models when OLLAMA_MODEL is unset
            for preferred in ('llama3.2', 'llama3.1', 'llama3', 'mistral', 'qwen2.5', 'gemma2'):
                for m in models:
                    if m.startswith(preferred):
                        return True, m
            if models:
                return True, models[0]
            return False, 'no models found'
    except Exception as e:
        return False, str(e)


def gemini_query(prompt, system_prompt=None):
    k = get_gemini_key()
    if not k:
        return None, 'GEMINI_API_KEY not set'
    sys_text = redact_secrets(system_prompt or DEFAULT_PROMPTS['system'])
    safe_prompt = redact_secrets(prompt)
    url = f'https://generativelanguage.googleapis.com/v1beta/models/{get_gemini_model()}:generateContent'
    body = json.dumps({
        'system_instruction': {'parts': [{'text': sys_text}]},
        'contents': [{'role': 'user', 'parts': [{'text': safe_prompt}]}],
        'generationConfig': {'temperature': 0.2, 'maxOutputTokens': 2048},
    }).encode()
    try:
        req = urllib.request.Request(url, body, {'Content-Type': 'application/json', 'x-goog-api-key': k})
        with urllib.request.urlopen(req, timeout=int(os.environ.get('GEMINI_TIMEOUT', '20'))) as r:
            return json.load(r)['candidates'][0]['content']['parts'][0]['text'].strip(), None
    except Exception as e:
        return None, f'Gemini call failed ({type(e).__name__})'


def ollama_query(prompt, system_prompt=None):
    ok, model_or_err = ollama_available()
    if not ok:
        return None, f'Ollama not available ({model_or_err})', None
    sys_text = redact_secrets(system_prompt or DEFAULT_PROMPTS['system'])
    safe_prompt = redact_secrets(prompt)
    url = f'{ollama_host()}/api/generate'
    payload = {
        'model': model_or_err,
        'system': sys_text,
        'prompt': safe_prompt,
        'stream': False,
        'options': {'temperature': 0.2, 'num_predict': 512},
    }
    timeout = int(os.environ.get('OLLAMA_TIMEOUT', '30'))
    try:
        body = json.dumps(payload).encode()
        req = urllib.request.Request(url, data=body, headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            res = json.load(r)
            ans = res.get('response', '').strip()
            if ans:
                return ans, None, model_or_err
            return None, 'Ollama returned empty response', model_or_err
    except Exception as e:
        return None, f'Ollama call failed ({type(e).__name__})', model_or_err


def query_ai(prompt, system_prompt=None):
    """Tiered AI check: (1) Gemini API -> (2) Ollama Local Models -> (3) Rule-based fallback."""
    notes = []
    if get_gemini_key():
        ans, err = gemini_query(prompt, system_prompt)
        if ans:
            return ans, 'gemini', get_gemini_model(), None
        if err:
            notes.append(err)
    else:
        notes.append('Gemini key not configured')

    ans, err, o_model = ollama_query(prompt, system_prompt)
    if ans:
        return ans, 'ollama', o_model, '; '.join(notes) if notes else None
    if err:
        notes.append(err)

    return None, 'rules', 'rule-engine', '; '.join(notes)
