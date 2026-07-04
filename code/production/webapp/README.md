# Gateway Chatbot Webapp (manual testing tool)

A small local FastAPI app that simulates a real client-website chatbot
widget, for manually testing the gateway through a browser instead of
curl/AWS CLI commands. It runs in one of two modes.

**This is a testing tool, not a production deployment.** It's meant to run
on your own machine, not be exposed publicly.

## Mode 1 — LOCAL_MODE (no AWS account needed)

```
Browser (chat widget)  --same-origin-->  FastAPI (this app, localhost)  --in-process function call-->  handler.py  --HTTPS-->  OpenAI
```

`handler.py` runs directly inside this same process — the full guard
pipeline (rate limiting, prompt-injection, secrets, PII redaction, cost,
audit logging) executes exactly as it would on a real deployment, using an
in-memory rate limiter and a plain environment variable for the OpenAI key
instead of DynamoDB/Secrets Manager. The only real network call is the
actual HTTPS request to OpenAI.

Setup:
```
python3 -m venv ~/.venvs/gateway-webapp
~/.venvs/gateway-webapp/bin/pip install fastapi uvicorn httpx boto3
```

Create `webapp/.env` (git-ignored, never commit this):
```
LOCAL_MODE=true
OPENAI_API_KEY=<your real OpenAI API key>
GATEWAY_SHARED_SECRET=<any string you like -- it's just checked against itself locally>
```

Run it:
```
cd webapp
~/.venvs/gateway-webapp/bin/uvicorn app:app --host 127.0.0.1 --port 8088
```

## Mode 2 — against a real, deployed AWS gateway

```
Browser (chat widget)  --same-origin-->  FastAPI (this app, localhost)  --HTTPS + x-gateway-secret-->  Lambda Function URL  --HTTPS-->  OpenAI
```

The browser never talks to AWS directly and never sees the shared secret —
only this local FastAPI process holds it.

Create `webapp/.env` instead like this (no `LOCAL_MODE` line, or set it to
`false`):
```
FUNCTION_URL=<the FunctionUrl from sam deploy's Outputs>
GATEWAY_SHARED_SECRET=<contents of .secrets/gateway_shared_secret.txt>
```

Then run it the same way as Mode 1 above.

## Either way

Open **http://127.0.0.1:8088/** in your browser and click the chat bubble
in the bottom-right corner.

## What to try
See `docs/what-we-built-and-how-to-test-it.md` Part B, Option 1 for a list
of test messages (clean question, prompt-injection attempt, fake secret,
PII, and a rapid-fire flood to trigger the rate limiter) and what each
should look like in the widget.

## Notes
- Each browser tab gets its own random session ID (stored in
  `sessionStorage`), which is sent as `x-api-key` to the gateway — so the
  rate limiter treats each tab as a separate "visitor."
- If `webapp/.env` is missing or the Lambda's shared secret was rotated,
  every message will come back as a `403 unauthorized` blocked bubble — that
  means the *proxy* is sending a stale/missing secret, not that the gateway
  itself is broken. Check `docs/aws-debugging-guide.md` if unsure.
