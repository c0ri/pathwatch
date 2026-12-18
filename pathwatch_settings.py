"""User settings and API keys for pathwatch.

Stored in ~/.config/pathwatch/settings.json (folder 0700, file 0600), outside the project directory so it can
never be committed. Keys are only written to disk when the user ticks "remember"; otherwise they live in
memory for the life of the process. Keys are never logged, returned to the browser, or put in the report.
"""
import json
import os
import tempfile
from pathlib import Path

CONF_DIR = Path(os.environ.get("PATHWATCH_CONFIG_DIR") or Path.home() / ".config" / "pathwatch")
FILE = CONF_DIR / "settings.json"
KEY_ENV = {"claude": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY", "grok": "XAI_API_KEY"}
PROVIDERS = tuple(KEY_ENV)
DEFAULTS = {"provider": "claude", "models": {}, "base_urls": {}, "hours": 6, "notes": "",
            "redact_ips": True, "redact_owners": False}

_session = {}  # provider -> key held in memory only


def _read():
    try:
        return json.loads(FILE.read_text())
    except (OSError, ValueError):
        return {}


def _write(data):
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CONF_DIR, 0o700)
    fd, tmp = tempfile.mkstemp(dir=CONF_DIR)  # created 0600
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, FILE)
    os.chmod(FILE, 0o600)


def load():
    """Settings with defaults filled in. Never includes keys."""
    raw = _read()
    s = {**DEFAULTS, **{k: v for k, v in raw.items() if k in DEFAULTS}}
    s["models"] = {p: str(m) for p, m in (s.get("models") or {}).items() if p in PROVIDERS}
    s["base_urls"] = {p: str(u) for p, u in (s.get("base_urls") or {}).items() if p in PROVIDERS}
    return s


def save(new):
    """Validate and store non-secret settings, keeping any saved keys untouched."""
    cur = _read()
    s = load()
    if new.get("provider") in PROVIDERS:
        s["provider"] = new["provider"]
    for field in ("models", "base_urls"):
        if isinstance(new.get(field), dict):
            s[field] = {p: str(v).strip()[:200] for p, v in new[field].items() if p in PROVIDERS and str(v).strip()}
    if new.get("hours") in (1, 3, 6, 24):
        s["hours"] = new["hours"]
    if isinstance(new.get("notes"), str):
        s["notes"] = new["notes"][:1000]
    for flag in ("redact_ips", "redact_owners"):
        if isinstance(new.get(flag), bool):
            s[flag] = new[flag]
    _write({**s, "keys": cur.get("keys") or {}})
    return s


def key_source(provider):
    """Where a usable key would come from: session | saved | env | None. Never returns the key."""
    if _session.get(provider):
        return "session"
    if (_read().get("keys") or {}).get(provider):
        return "saved"
    if os.environ.get(KEY_ENV[provider]):
        return "env"
    return None


def resolve_key(provider, env_name=None):
    """The key to use: explicit env var name > memory > saved file > the provider's default env var."""
    if env_name and os.environ.get(env_name):
        return os.environ[env_name]
    return _session.get(provider) or (_read().get("keys") or {}).get(provider) or os.environ.get(KEY_ENV[provider]) or None


def set_key(provider, key, remember):
    key = (key or "").strip()
    if provider not in PROVIDERS:
        raise ValueError("unknown provider")
    if len(key) < 8 or len(key) > 500 or any(c.isspace() for c in key):
        raise ValueError("That doesn't look like an API key (no spaces, 8-500 characters).")
    _session[provider] = key
    if remember:
        data = _read()
        data.setdefault("keys", {})[provider] = key
        _write({**load(), "keys": data["keys"]})


def clear_key(provider):
    _session.pop(provider, None)
    data = _read()
    if (data.get("keys") or {}).pop(provider, None) is not None:
        _write({**load(), "keys": data["keys"]})
