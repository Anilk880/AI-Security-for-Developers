# 07 — Safe Audit Logging

## The concept, from zero

Every guard we've built so far (rate limiter, prompt guard, secrets guard,
PII redactor, cost guard) makes a decision: allow, block, or redact. Someone
needs to be able to look back later and answer "what happened, and when?"
That record is called an **audit log**.

The tricky part: **the log itself must never become a new leak.** If our
prompt-injection guard logs the *entire message* it just blocked, and that
message happened to contain a real secret or someone's phone number, we've
just moved the sensitive data into a second place (often a long-retention
one) instead of protecting it.

## Why it matters (the attack story)

Imagine the secrets guard (Topic 3) correctly blocks a message containing a
real AWS key — but logs `f"blocked message: {message}"` to make debugging
easier. That log line, sitting in a logging system for months, *is* the
leak, just one step removed. The fix isn't to skip logging (you'd lose all
visibility into what your guards are doing) — it's to log only safe,
categorical information: *which* check fired, *what kind* of thing was
found, a one-way hint of *who* sent it — never the sensitive value itself.

## How it works: hashing + categorical fields only

**One-way hashing** (`hash_hint`) — SHA-256 is a *cryptographic hash
function*: feed it any input, and it deterministically produces a
fixed-length, effectively-random-looking output. Two important properties:
1. The **same input always produces the same output** — so you can tell "log
   line A and log line B came from the same client" by comparing hints.
2. It is **not reversible** — there's no way to compute the original value
   back from the hash. You can hide behind it, but you can't recover it.

**Categorical logging** (`log_event`) — the function only accepts specific,
named fields (`check`, `decision`, `client_hint`, `would_block`) plus a
catch-all `**extra` for anything else the *caller* chooses to add. The
safety guarantee here is a **discipline**, not an automatic enforcement:
this module trusts every caller to only ever put safe things — a redaction
*type*, a count, a boolean — into `extra`, never a raw prompt or secret.
(You'll prove this trust-based limitation to yourself in the test cases
below.)

**Shadow mode** (`is_shadow_mode`) — reads an environment variable like
`PROMPT_GUARD_SHADOW_MODE=true` to decide whether a check should currently
just *log* what it would have done, instead of actually blocking. This is
how you safely roll out a brand-new, untested guard: watch its decisions in
production logs for a while, measure its false-positive rate, and only then
flip it to actually enforce.

## Walk through the code

Open `mini_audit_log.py`:
- `hash_hint(value)` — `hashlib.sha256(value.encode()).hexdigest()[:12]` —
  hash the value, then keep just the first 12 hex characters (short enough
  to read in a log line, still effectively unique for this purpose).
- `is_shadow_mode(check_name)` — builds the expected env var name
  (`f"{check_name.upper()}_SHADOW_MODE"`) and checks if it's set to a
  truthy-looking string.
- `log_event(...)` — builds a plain dict with the decision's core fields,
  merges in anything from `**extra`, and returns it. (The real version also
  `print()`s it as JSON — most process managers and log collectors capture
  standard output automatically, so no separate logging library is needed
  at all.)

## Run it yourself

```bash
cd code/course/07-safe-audit-logging
python3 mini_audit_log.py
```

You'll see a hashed client hint, a JSON-shaped log record, and shadow mode
being toggled on via an environment variable.

## Test cases

| Test | Input | Expected |
|---|---|---|
| `test_hash_hint_is_short_and_deterministic` | same value hashed twice | identical 12-character output both times |
| `test_hash_hint_never_contains_the_original_value` | a secret string | original text not present in the hash |
| `test_different_values_produce_different_hints` | two different clients | two different hints |
| `test_shadow_mode_defaults_to_off` | no env var set | `False` |
| `test_shadow_mode_can_be_turned_on_via_env_var` | env var set to `"true"` | `True` |
| `test_log_event_includes_the_core_fields` | a basic event | `check`, `decision`, `client_hint`, `ts` all present |
| `test_log_event_only_includes_would_block_when_provided` | with/without `would_block` | field only appears when explicitly passed |
| `test_attack_attempt_a_careless_caller_passing_a_raw_secret_through_extra` | a caller passing a raw secret via `extra` | it ends up in the record — a documented limitation |

## Test steps

```bash
cd code/course/07-safe-audit-logging
python3 -m pytest -v test_mini_audit_log.py
# or:
python3 test_mini_audit_log.py
```

**Now think about, rather than code, this question:** since `log_event`
can't stop a careless caller from leaking a secret through `**extra`, where
should that discipline actually be enforced? (Answer: at every *call site*
in `handler.py` — this is why, in the real project, every single place that
calls `audit_log.log_event` is written to pass only safe fields, and that
rule is documented directly in the function's own docstring as a contract
for callers, not something the function itself can check.)

## Where this lives in the real project

`production/src/audit_log.py` — identical `hash_hint`/`is_shadow_mode`/`log_event`
functions; `log_event` additionally calls `print(json.dumps(record,
sort_keys=True))` so the record lands in whatever process's standard
output is watching the running gateway.
Every guard in `production/src/handler.py` — rate limiter, prompt guard, secrets guard,
PII redactor, cost guard — calls this same `log_event` function after making
its decision.
</content>
