"""
openai_client.py -- Sends the sanitized prompt to OpenAI's Chat Completions
API using only Python's standard library (no third-party HTTP client), and
returns the model's reply text.

Set LOCAL_MODE=true and OPENAI_API_KEY=<your key> to skip Secrets Manager
entirely and run this against the real OpenAI API from a plain laptop, no
AWS account needed. Without LOCAL_MODE, the key is always fetched from
Secrets Manager, unchanged from the deployed behavior.
"""
import json
import os
import urllib.error
import urllib.request

_LOCAL_MODE = os.environ.get("LOCAL_MODE", "false").strip().lower() in ("1", "true", "yes")

_SECRET_ID = os.environ.get("OPENAI_SECRET_ID", "gateway/openai-api-key")
_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
_ENDPOINT = "https://api.openai.com/v1/chat/completions"

_api_key_cache = None

if not _LOCAL_MODE:
    import boto3

    _secrets_client = boto3.client("secretsmanager")


class OpenAIError(Exception):
    """Raised when the call to OpenAI fails for any reason (network, timeout, bad response)."""
    pass


def _get_api_key():
    """Fetches the OpenAI API key, caching it on the execution context so
    only the first request per warm Lambda instance pays for the network
    call. In LOCAL_MODE, reads OPENAI_API_KEY directly instead of calling
    Secrets Manager at all.
    """
    # Lazily fetched and cached on the execution context: only requests that
    # actually clear the rate-limit/prompt-injection/secrets checks pay for a
    # Secrets Manager call, and warm invocations reuse the cached value.
    global _api_key_cache
    if _api_key_cache is None:
        if _LOCAL_MODE:
            _api_key_cache = os.environ["OPENAI_API_KEY"].strip()
        else:
            secret = _secrets_client.get_secret_value(SecretId=_SECRET_ID)["SecretString"]
            _api_key_cache = secret.strip()
    return _api_key_cache


def ask(prompt):
    """Sends `prompt` to the configured OpenAI model and returns its reply
    text, or raises OpenAIError if the request fails.
    """
    payload = json.dumps(
        {
            "model": _MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 300,
        }
    ).encode("utf-8")

    request = urllib.request.Request(
        _ENDPOINT,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {_get_api_key()}",
        },
    )

    try:
        # Phase 6.8: reduced from 8s to fit within the Lambda's own tightened
        # 6s Timeout (infra/template.yaml), leaving margin for the rest of
        # the guard-check pipeline and invocation overhead around this call.
        with urllib.request.urlopen(request, timeout=4) as resp:
            data = json.loads(resp.read())
    except Exception:
        # Deliberately not chaining/logging the original exception: it can
        # contain the request object (including the Authorization header)
        # in its message, e.g. http.client's "Invalid header value" error.
        # Never let a secret-bearing string reach logs or a response body.
        raise OpenAIError("openai_request_failed") from None

    return data["choices"][0]["message"]["content"]
