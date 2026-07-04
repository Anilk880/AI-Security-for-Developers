"""
app.py -- A small local FastAPI demo server for trying the gateway through a
browser chat bubble instead of curl.

Two modes:
- LOCAL_MODE=true (default: false): calls handler.handler() directly,
  in-process -- no AWS at all, just OPENAI_API_KEY and GATEWAY_SHARED_SECRET.
  This is the easiest way to click through the gateway with zero cloud setup.
- LOCAL_MODE unset/false: forwards each chat message to a real, deployed AWS
  gateway (FUNCTION_URL) and relays the response back, unchanged from before.

Either way, all the actual security logic lives in src/ -- this file is
just a browser-friendly front end for it.
"""
import json
import os
import sys
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


def _load_env(path):
    """A minimal hand-rolled ".env" file loader (KEY=value per line), so
    local testing doesn't require installing the third-party python-dotenv
    package.
    """
    if not os.path.exists(path):
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip())


_load_env(os.path.join(os.path.dirname(__file__), ".env"))

LOCAL_MODE = os.environ.get("LOCAL_MODE", "false").strip().lower() in ("1", "true", "yes")

if LOCAL_MODE:
    # Run the exact same handler.py the deployed Lambda uses, in-process.
    # handler.py itself must also see LOCAL_MODE=true (set in the same
    # shell/`.env`) so it reads OPENAI_API_KEY/GATEWAY_SHARED_SECRET
    # directly instead of trying to reach Secrets Manager.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
    import handler as gateway_handler

    GATEWAY_SHARED_SECRET = os.environ["GATEWAY_SHARED_SECRET"]
else:
    import httpx

    FUNCTION_URL = os.environ["FUNCTION_URL"]
    GATEWAY_SHARED_SECRET = os.environ["GATEWAY_SHARED_SECRET"]

app = FastAPI()
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def index():
    """Serves the chat demo webpage (static/index.html)."""
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.post("/api/chat")
async def chat(request: Request):
    """
    Receives {prompt, session_id} from the browser and runs it through the
    gateway -- either in-process (LOCAL_MODE) or by forwarding to the real,
    deployed AWS gateway -- then relays the response straight back.
    """
    payload = await request.json()
    prompt = payload.get("prompt", "")
    session_id = payload.get("session_id") or str(uuid.uuid4())

    if LOCAL_MODE:
        event = {
            "headers": {
                "x-gateway-secret": GATEWAY_SHARED_SECRET,
                "x-api-key": session_id,
            },
            "body": json.dumps({"prompt": prompt}),
            "requestContext": {"http": {"sourceIp": "127.0.0.1"}},
        }
        result = gateway_handler.handler(event, None)
        return JSONResponse(
            status_code=result["statusCode"],
            content=json.loads(result["body"]),
        )

    async with httpx.AsyncClient(timeout=15) as client:
        try:
            resp = await client.post(
                FUNCTION_URL,
                json={"prompt": prompt},
                headers={
                    "Content-Type": "application/json",
                    "x-gateway-secret": GATEWAY_SHARED_SECRET,
                    "x-api-key": session_id,
                },
            )
        except httpx.RequestError:
            return JSONResponse(
                status_code=502, content={"error": "gateway_unreachable"}
            )

    return JSONResponse(status_code=resp.status_code, content=resp.json())
