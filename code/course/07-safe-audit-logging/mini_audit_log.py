"""
Mini audit logger -- a simplified version of src/audit_log.py.

Every guard in this course needs to record what it decided ("blocked
request from X for reason Y") so a human can review it later. But the log
itself must never become a NEW leak -- so this module only ever writes
category/decision information, one-way-hashed identifiers, and booleans --
never a raw prompt, secret, or PII value.
"""
import hashlib
import json
import os
import time


def hash_hint(value):
    """
    A short, one-way hint derived from an identifying value (an API key, an
    IP address). Safe to put in a log line -- you can tell "these two log
    lines are the same client" without ever being able to reverse the hash
    back to the original value.
    """
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def is_shadow_mode(check_name):
    """
    True if `check_name` (e.g. "prompt_guard") is configured to log-only
    rather than actually block, via a `<CHECK_NAME>_SHADOW_MODE` environment
    variable. Lets a brand-new check be soft-launched: watch its decisions
    in logs for a while, see how often it WOULD have blocked real traffic,
    and only flip it to a hard block once you trust it.
    """
    env_var = f"{check_name.upper()}_SHADOW_MODE"
    return os.environ.get(env_var, "false").strip().lower() in ("1", "true", "yes")


def log_event(check, decision, client_hint=None, would_block=None, **extra):
    """
    Builds one structured JSON record describing a single guard decision and
    returns it (the real version also prints it -- see docstring note below).
    Callers must only ever pass CATEGORICAL information through `extra`
    (e.g. which redaction type fired, a count, a boolean) -- never a raw
    prompt, secret, or PII value -- or the whole point of a "safe to read"
    audit log is defeated.
    """
    record = {"ts": time.time(), "check": check, "decision": decision}
    if client_hint is not None:
        record["client_hint"] = client_hint
    if would_block is not None:
        record["would_block"] = would_block
    record.update(extra)
    return record


if __name__ == "__main__":
    client_hint = hash_hint("api-key-12345")
    print("client_hint:", client_hint)

    event = log_event("prompt_guard", "blocked", client_hint=client_hint)
    print("log line:", json.dumps(event, sort_keys=True))

    os.environ["PROMPT_GUARD_SHADOW_MODE"] = "true"
    print("prompt_guard shadow mode on?", is_shadow_mode("prompt_guard"))
