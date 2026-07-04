"""
app.py -- A small local FastAPI demo server for trying the gateway through a
browser chat bubble instead of curl. Runs handler.py directly, in-process --
no cloud account needed, just a real OPENAI_API_KEY. All the actual
security logic lives in src/; this file is just a browser-friendly front
end for it.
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

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import handler as gateway_handler  # noqa: E402  (import must follow sys.path setup above)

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
    Receives {prompt, session_id} from the browser, runs it through
    handler.py in-process, and relays the response straight back.
    """
    payload = await request.json()
    prompt = payload.get("prompt", "")
    session_id = payload.get("session_id") or str(uuid.uuid4())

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
