"""Claude provider for pathwatch's AI evaluation.

Uses the official Anthropic SDK (`pip install anthropic`), imported lazily so pathwatch itself
needs no dependencies. Credentials resolve the SDK's usual way: ANTHROPIC_API_KEY, or a browser
sign-in from `ant auth login`; an explicit key can be passed in (never stored).
"""
from pathwatch_ai import NeedKey, ProviderError

DEFAULT_MODEL = "claude-opus-5-5"
# Models that accept the server-side refusal fallback, so a safety-classifier decline is retried
# automatically on a fallback model instead of failing the analysis.
FALLBACK_MODELS = ("claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5",
                   "claude-fable-5", "claude-fable-5-1", "claude-fable-5-2")
EFFORT_PREFIXES = ("claude-opus-5", "claude-sonnet-5", "claude-fable-5", "claude-haiku-5")


def complete(system, user, model=None, api_key=None, max_tokens=16000, **_):
    try:
        import anthropic
    except ImportError:
        raise ProviderError("The Claude provider needs the Anthropic SDK. Install it in the project venv: "
                            "python3 -m venv .venv && .venv/bin/pip install -r requirements.txt, "
                            "then run pathwatch with .venv/bin/python (OpenAI and Grok need nothing extra).")
    model = model or DEFAULT_MODEL
    kwargs = {"model": model, "max_tokens": max_tokens, "system": system,
              "messages": [{"role": "user", "content": user}]}
    if model.startswith(EFFORT_PREFIXES):
        kwargs["output_config"] = {"effort": "medium"}  # thinking is adaptive; effort sets depth
    try:
        client = anthropic.Anthropic(api_key=api_key) if api_key else anthropic.Anthropic()
        if model in FALLBACK_MODELS:
            resp = client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kwargs)
        else:
            resp = client.messages.create(**kwargs)
    except TypeError as e:  # SDK raises this when no credential could be resolved at all
        if "authentication" in str(e).lower():
            raise NeedKey("No Anthropic credentials found (set ANTHROPIC_API_KEY, or run `ant auth login`).")
        raise
    except anthropic.AuthenticationError:
        raise NeedKey("Anthropic rejected the credentials (401). Check the key, or sign in again with `ant auth login`.")
    except anthropic.PermissionDeniedError:
        raise ProviderError("The Anthropic key lacks permission for this request (403).")
    except anthropic.NotFoundError:
        raise ProviderError(f"Model '{model}' was not found. Pass a valid one with --model.")
    except anthropic.RateLimitError:
        raise ProviderError("Anthropic rate limit hit even after retries. Try again shortly.")
    except anthropic.BadRequestError as e:
        raise ProviderError(f"Anthropic rejected the request: {e.message}")
    except anthropic.APIStatusError as e:
        raise ProviderError(f"Anthropic API error ({e.status_code}): {e.message}")
    except anthropic.APIConnectionError:
        raise ProviderError("Could not reach the Anthropic API. Check your network connection.")

    if resp.stop_reason == "refusal":
        cat = getattr(getattr(resp, "stop_details", None), "category", None)
        raise ProviderError(f"Claude declined this request (category: {cat}).")
    text = "".join(b.text for b in resp.content if b.type == "text").strip()
    if not text:
        raise ProviderError("Claude returned no text.")
    if resp.stop_reason == "max_tokens":
        text += "\n\n*(output was cut off at the token limit)*"
    return {"text": text, "model": resp.model,
            "usage": {"input_tokens": resp.usage.input_tokens, "output_tokens": resp.usage.output_tokens}}
