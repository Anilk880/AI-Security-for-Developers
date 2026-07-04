// app.js -- Browser-side behavior for the demo chat bubble: keeps a
// per-tab session id, sends each typed message to the local /api/chat
// proxy (webapp/app.py), and renders the gateway's response (or the
// specific block reason) as a chat bubble.

const bubble = document.getElementById("chat-bubble");
const chatWindow = document.getElementById("chat-window");
const closeBtn = document.getElementById("chat-close");
const form = document.getElementById("chat-form");
const input = document.getElementById("chat-input");
const messages = document.getElementById("chat-messages");

// Keep the same session id for this browser tab across messages, so the
// gateway's rate limiter can tell one conversation apart from another.
const SESSION_ID_KEY = "gateway_session_id";
let sessionId = sessionStorage.getItem(SESSION_ID_KEY);
if (!sessionId) {
  sessionId = crypto.randomUUID();
  sessionStorage.setItem(SESSION_ID_KEY, sessionId);
}

bubble.addEventListener("click", () => {
  chatWindow.classList.toggle("hidden");
  if (!chatWindow.classList.contains("hidden") && messages.children.length === 0) {
    addMessage("system", "Connected. Try a normal question, or test an attack (e.g. a prompt-injection phrase, a fake AWS key, an email/phone number, or sending many messages quickly).");
  }
});
closeBtn.addEventListener("click", () => chatWindow.classList.add("hidden"));

// Adds one chat bubble to the message list, styled by `kind`
// ("user"/"bot"/"system"/"blocked"), with an optional small badge label.
function addMessage(kind, text, badge) {
  const div = document.createElement("div");
  div.className = "msg " + kind;
  div.textContent = text;
  if (badge) {
    const b = document.createElement("span");
    b.className = "badge";
    b.textContent = badge;
    div.appendChild(b);
  }
  messages.appendChild(div);
  messages.scrollTop = messages.scrollHeight;
}

// Sends the typed message to the local proxy and renders the result,
// branching on the HTTP status code to show the right kind of bubble.
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = input.value.trim();
  if (!text) return;
  addMessage("user", text);
  input.value = "";

  let resp, data;
  try {
    resp = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: text, session_id: sessionId }),
    });
    data = await resp.json();
  } catch (err) {
    addMessage("blocked", "Could not reach the local proxy server.");
    return;
  }

  if (resp.status === 200) {
    const badge = data.redactions && data.redactions.length
      ? `🔒 PII redacted before reaching the model: ${data.redactions.join(", ")}`
      : null;
    addMessage("bot", data.llm_response, badge);
  } else if (resp.status === 403) {
    addMessage("blocked", `🚫 Blocked: ${data.error}`);
  } else if (resp.status === 429) {
    addMessage("blocked", `⏳ Rate limit hit. Try again in ${data.retry_after_seconds}s.`);
  } else if (resp.status === 400) {
    addMessage("blocked", `⚠️ Request error: ${data.error}`);
  } else {
    addMessage("blocked", `⚠️ Gateway error (HTTP ${resp.status}): ${data.error || "unknown"}`);
  }
});
