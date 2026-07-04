"""
app.py -- A small local FastAPI demo server for trying the gateway through a
browser chat bubble instead of curl. Purely a convenience wrapper: it just
forwards each chat message to the real, deployed AWS gateway (FUNCTION_URL)
and relays the response back. All the actual security logic lives in src/.
"""
import os
import uuid

import httpx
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
    Receives {prompt, session_id} from the browser, forwards it to the real
    AWS gateway (attaching the shared secret and using session_id as the
    caller's api_key), and relays the gateway's response straight back.
    """
    payload = await request.json()
    prompt = payload.get("prompt", "")
    session_id = payload.get("session_id") or str(uuid.uuid4())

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
