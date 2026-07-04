# Gateway Chatbot Webapp (manual testing tool)

A small local FastAPI app that simulates a real client-website chatbot
widget, for manually testing the deployed gateway
through a browser instead of curl/AWS CLI commands.

**This is a testing tool, not a production deployment.** It's meant to run
on your own machine, not be exposed publicly.

## How it's wired

```
Browser (chat widget)  --same-origin-->  FastAPI (this app, localhost)  --HTTPS + x-gateway-secret-->  Lambda Function URL  --HTTPS-->  OpenAI
```

The browser never talks to AWS directly and never sees the shared secret —
only this local FastAPI process holds it (read from `webapp/.env`, which is
git-ignored).

## Setup (one-time)

```
python3 -m venv ~/.venvs/gateway-webapp
~/.venvs/gateway-webapp/bin/pip install fastapi uvicorn httpx
```

Create `webapp/.env` (git-ignored, never commit this):
```
FUNCTION_URL=<the FunctionUrl from sam deploy's Outputs>
GATEWAY_SHARED_SECRET=<contents of .secrets/gateway_shared_secret.txt>
```

## Run it

```
cd webapp
~/.venvs/gateway-webapp/bin/uvicorn app:app --host 127.0.0.1 --port 8088
```

Then open **http://127.0.0.1:8088/** in your browser and click the chat
bubble in the bottom-right corner.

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
