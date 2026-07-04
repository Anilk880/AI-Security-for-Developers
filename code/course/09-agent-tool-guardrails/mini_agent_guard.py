"""
Mini agent guard -- a simplified version of src/agent_guard.py.

Modern AI systems are increasingly given "tools" -- the ability to actually
DO things, not just talk: check a calendar, send an email, issue a refund.
This is powerful and dangerous: OWASP calls uncontrolled versions of this
"LLM07: Insecure Plugin Design" and "LLM08: Excessive Agency" -- the AI
(or an attacker manipulating it via prompt injection, see Topic 2) could
be tricked into taking a real, harmful action.

The defense here has two independent layers:
1. An ALLOWLIST of actions the AI may ever request at all (least privilege
   -- refuse anything not explicitly enumerated, rather than trying to list
   every possible bad action, which is always incomplete).
2. A separate rule: even an ALLOWED action is never auto-executed if its
   name suggests it's high-risk (delete, pay, transfer, ...) -- it always
   requires a real human to confirm it first.
"""
import re

_TOKEN_SPLIT = re.compile(r"[_\s-]+")

_ALLOWED_ACTIONS = frozenset({
    "read_calendar",
    "read_weather",
    "search_documents",
    "get_order_status",
})

_HIGH_RISK_WORDS = frozenset({"delete", "send", "pay", "transfer", "purchase", "cancel"})


def is_action_allowed(action_name, allowlist=_ALLOWED_ACTIONS):
    """True if `action_name` is on the explicit allowlist at all."""
    return action_name in allowlist


def requires_confirmation(action_name):
    """
    True if any word in `action_name` (split on underscore/dash/space) is a
    high-risk word -- meaning it must never run automatically, even if
    allowed, without a separate human confirmation step first.
    """
    tokens = _TOKEN_SPLIT.split(action_name.lower())
    return any(token in _HIGH_RISK_WORDS for token in tokens)


def evaluate_action(action_name, allowlist=_ALLOWED_ACTIONS):
    """
    Combines both checks into the one decision a caller needs:
    "denied", "requires_confirmation", or "allowed".
    """
    if not is_action_allowed(action_name, allowlist):
        return "denied"
    if requires_confirmation(action_name):
        return "requires_confirmation"
    return "allowed"


if __name__ == "__main__":
    for action in ["read_calendar", "transfer_funds", "delete_account", "make_coffee"]:
        print(f"{action:20s} -> {evaluate_action(action)}")
