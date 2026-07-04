# Production Reference Implementation

A production-style reference implementation of every guard covered in the
book, wired together into one gateway (`src/handler.py`) that you run
yourself — no cloud account, no database, no secrets manager.

```
production/
├── src/        The gateway itself: rate limiter, prompt/secrets/PII guards,
│               cost guard, audit log, agent guardrails, and handler.py
│               (the entry point that wires them all together).
├── scripts/    check_dependencies.py -- a supply-chain guard that fails
│               the build if src/ imports anything outside the stdlib.
├── tests/      Full pytest suite. Every OpenAI call is mocked here, so
│               running these tests needs no API key and makes no network
│               calls.
└── webapp/     A small browser chat widget for manually testing the
                gateway. See webapp/README.md.
```

## Setup

```bash
cd code/production
pip install -r requirements.txt
```

## Running the tests (no API key needed)

```bash
python3 -m pytest -v tests/
```

Every test mocks `openai_client.ask()` and the gateway secret directly, so
this suite makes zero network calls and needs no environment variables at
all.

## Running the gateway for real, without the browser widget

The gateway only needs two environment variables at runtime:

- `OPENAI_API_KEY` — your real OpenAI API key.
- `GATEWAY_SHARED_SECRET` — any string you make up yourself. It's just
  checked against itself locally; it's not sent anywhere. It exists so
  `handler.py` has the same shape it would in a real deployment, where a
  caller must present a shared secret to reach it.

Export them in your shell (never hard-code a real key in a file you might
commit):

```bash
export OPENAI_API_KEY=sk-...your-real-key...
export GATEWAY_SHARED_SECRET=any-string-you-like
```

Then call `handler.handler(event, None)` directly from a Python shell or
script — this is the same function the webapp and the book's Part 3
chapters call, just without the browser in front of it:

```python
import sys, json
sys.path.insert(0, "src")
import handler

event = {
    "headers": {
        "x-gateway-secret": "any-string-you-like",  # must match GATEWAY_SHARED_SECRET
        "x-api-key": "some-client-id",               # any string identifying the caller
    },
    "body": json.dumps({"prompt": "What is the capital of Japan?"}),
    "requestContext": {"http": {"sourceIp": "127.0.0.1"}},
}
result = handler.handler(event, None)
print(result["statusCode"], result["body"])
```

Every guard in `src/` runs exactly as it would anywhere else this code
runs — rate limiting, prompt-injection detection, secrets/PII scanning,
cost/DoS limits, and audit logging — with the only real network call
being the actual HTTPS request to OpenAI.

## Want a browser instead of a Python shell?

See [`webapp/README.md`](webapp/README.md) for the chat-widget demo, which
wraps the same `handler.py` call above behind a small local FastAPI server.

## Supply-chain check

```bash
python3 scripts/check_dependencies.py
```

Fails (non-zero exit, prints the offending import) if anything under
`src/` imports a package outside the Python standard library.
