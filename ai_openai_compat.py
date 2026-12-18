"""OpenAI and xAI (Grok) providers for pathwatch's AI evaluation.

Both use the Responses API (POST <base>/responses), which OpenAI recommends for new work and xAI
documents as the replacement for its deprecated Chat Completions. Standard library only.

Defaults follow each vendor's docs at the time of writing; model names and hosts change often, so both
are overridable (--model / --base-url).
"""
import json
import urllib.error
import urllib.request

from pathwatch_ai import NeedKey, ProviderError

PROVIDERS = {
    "openai": {"base": "https://api.openai.com/v1", "model": "gpt-6.2-sol", "label": "OpenAI"},
    "grok": {"base": "https://api.grok.com/v1", "model": "grok-4.7", "label": "xAI"},
}


def complete(system, user, provider="openai", model=None, api_key=None, base_url=None, max_tokens=4000, **_):
    cfg = PROVIDERS[provider]
    model = model or cfg["model"]
    url = (base_url or cfg["base"]).rstrip("/") + "/responses"
    body = {"model": model, "max_output_tokens": max_tokens,
            "input": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json",
                 "User-Agent": "pathwatch/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            err = json.loads(e.read()).get("error", {})
            detail = err.get("message", "") if isinstance(err, dict) else str(err)
        except (ValueError, OSError):
            pass
        if e.code == 401:
            raise NeedKey(f"{cfg['label']} rejected the API key (401). {detail}")
        if e.code == 404:
            raise ProviderError(f"{cfg['label']} returned 404 for {url} (model '{model}'). "
                                f"Check --model / --base-url. {detail}")
        if e.code == 429:
            raise ProviderError(f"{cfg['label']} rate limit or quota exceeded (429). {detail}")
        raise ProviderError(f"{cfg['label']} API error ({e.code}): {detail or e.reason}")
    except urllib.error.URLError as e:
        raise ProviderError(f"Could not reach {url}: {e.reason}")

    if data.get("error"):
        raise ProviderError(f"{cfg['label']} error: {data['error']}")
    parts, refusal = [], None
    for item in data.get("output") or []:
        if item.get("type") != "message":
            continue
        for c in item.get("content") or []:
            if c.get("type") == "output_text":
                parts.append(c.get("text", ""))
            elif c.get("type") == "refusal":
                refusal = c.get("refusal", "")
    text = "".join(parts).strip() or (data.get("output_text") or "").strip()
    if not text:
        raise ProviderError(f"{cfg['label']} declined: {refusal}" if refusal else f"{cfg['label']} returned no text.")
    if (data.get("incomplete_details") or {}).get("reason") == "max_output_tokens":
        text += "\n\n*(output was cut off at the token limit)*"
    u = data.get("usage") or {}
    return {"text": text, "model": data.get("model", model),
            "usage": {"input_tokens": u.get("input_tokens"), "output_tokens": u.get("output_tokens")}}
