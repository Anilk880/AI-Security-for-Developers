"""
openai_client.py -- Sends the sanitized prompt to OpenAI's Chat Completions
API using only Python's standard library (no third-party HTTP client), and
returns the model's reply text. Reads the API key from the OPENAI_API_KEY
environment variable -- no cloud account or secrets manager needed.
"""
import json
import os
import urllib.error
import urllib.request

_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
_ENDPOINT = "https://api.openai.com/v1/chat/completions"


class OpenAIError(Exception):
    """Raised when the call to OpenAI fails for any reason (network, timeout, bad response)."""
    pass


def _get_api_key():
    """Reads the API key from the OPENAI_API_KEY environment variable."""
    try:
        return os.environ["OPENAI_API_KEY"].strip()
    except KeyError:
        raise OpenAIError("OPENAI_API_KEY environment variable is not set") from None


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
        with urllib.request.urlopen(request, timeout=8) as resp:
            data = json.loads(resp.read())
    except Exception:
        # Deliberately not chaining/logging the original exception: it can
        # contain the request object (including the Authorization header)
        # in its message, e.g. http.client's "Invalid header value" error.
        # Never let a secret-bearing string reach logs or a response body.
        raise OpenAIError("openai_request_failed") from None

    return data["choices"][0]["message"]["content"]
