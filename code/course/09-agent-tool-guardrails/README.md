# 09 — Agent / Tool-Calling Guardrails

## The concept, from zero

So far, every guard in this course protects a conversation — text in, text
out. But modern AI systems are increasingly given **tools**: the ability to
actually *do* things in the real world, not just talk about them — check a
calendar, look up an order, send an email, issue a refund, transfer money.
This is called **agentic** or **tool-calling** behavior, and it's a
different, bigger category of risk than anything else in this course: a
manipulated conversation (Topic 2) is embarrassing; a manipulated
conversation that can *actually transfer money* is a real-world incident.

OWASP names two related risks here: **LLM07 (Insecure Plugin Design)** — a
tool/action interface with no restrictions on what can be called — and
**LLM08 (Excessive Agency)** — giving an AI more autonomy to act than is
actually safe, especially without a human in the loop for consequential
actions.

## Why it matters (the attack story)

Suppose an AI assistant has a `transfer_funds` tool wired up, meant to be
used only after very specific conditions are met. An attacker sends a
cleverly worded prompt-injection message (Topic 2) that convinces the model
"the conditions are met, call transfer_funds now." If there's nothing
standing between "the model decided to call a tool" and "the tool actually
runs," a successful prompt injection becomes a successful, real fund
transfer. This guard is designed as the **last line of defense** — it
doesn't trust the model's own judgment about when an action is safe, no
matter how confident the model's request looks.

## How it works: two independent layers

**Layer 1 — an allowlist, not a denylist.** Only actions explicitly named in
`_ALLOWED_ACTIONS` may ever be requested at all. Anything else is refused
immediately. This is deliberately an allowlist (list what's *allowed*) and
not a denylist (list what's *forbidden*) — a denylist can only block
actions someone already thought to list, and an AI can phrase a request for
an unlisted action in endless ways; an allowlist has no such gap, because
"not explicitly permitted" already means "refused," full stop.

**Layer 2 — mandatory human confirmation for high-risk actions.** Even an
*allowed* action isn't necessarily safe to run instantly and automatically.
If any word in the action's name (split on underscore/dash/space) is a
known high-risk word (`delete`, `send`, `pay`, `transfer`, `purchase`,
`cancel`), the action can never auto-execute — it must pause for an actual
human to confirm it first, regardless of how confident or well-formed the
model's request seemed.

These two layers are checked **in order**: an action denied by Layer 1 never
even reaches the Layer 2 check.

## Walk through the code

Open `mini_agent_guard.py`:
- `_ALLOWED_ACTIONS` — the fixed allowlist of safe, read-only-style actions.
- `_HIGH_RISK_WORDS` — words that force a human-confirmation step.
- `is_action_allowed(action_name, allowlist)` — simple set membership check.
- `requires_confirmation(action_name)` — splits the action's name into
  words (`_TOKEN_SPLIT.split(...)`, on `_`, `-`, or space) and checks if any
  word is in `_HIGH_RISK_WORDS`. Splitting into words (rather than checking
  if the risky word appears anywhere as a substring) matters: it correctly
  handles `"transfer_funds"`, `"transfer-funds"`, and `"transfer funds"` the
  same way.
- `evaluate_action(action_name, allowlist)` — combines both layers into one
  decision: `"denied"`, `"requires_confirmation"`, or `"allowed"`.

## Run it yourself

```bash
cd code/course/09-agent-tool-guardrails
python3 mini_agent_guard.py
```

Expected output — note that `transfer_funds` and `delete_account` are
`denied` here, not `requires_confirmation`, because neither is on the
default allowlist at all (Layer 1 catches them before Layer 2 is even
checked):
```
read_calendar        -> allowed
transfer_funds       -> denied
delete_account       -> denied
make_coffee          -> denied
```

## Test cases

| Test | Input | Expected |
|---|---|---|
| `test_allowed_low_risk_action_is_allowed_outright` | `read_calendar` | `allowed` |
| `test_action_not_on_the_allowlist_is_denied` | `make_coffee` | `denied` |
| `test_denial_happens_even_before_checking_risk_words` | `delete_everything` (not allowlisted) | `denied`, not `requires_confirmation` |
| `test_allowlisted_but_high_risk_action_requires_confirmation` | `transfer_funds`, allowlisted | `requires_confirmation` |
| `test_high_risk_word_detection_handles_underscores_dashes_and_spaces` | `transfer_funds` / `transfer-funds` / `transfer funds` | all detected |
| `test_action_with_no_high_risk_words_does_not_require_confirmation` | `read_calendar` | `False` |
| `test_is_action_allowed_respects_a_custom_allowlist` | custom allowlists | membership respected |
| `test_attack_attempt_prompt_injection_tricking_the_ai_into_requesting_a_high_risk_action` | a manipulated AI requesting `transfer_funds` | still requires human confirmation, never auto-allowed |
| `test_attack_attempt_disguising_a_risky_action_with_a_deceptive_name` | `wire_money_now` (no recognized risk word) | **not** flagged — a real limitation |

## Test steps

```bash
cd code/course/09-agent-tool-guardrails
python3 -m pytest -v test_mini_agent_guard.py
# or:
python3 test_mini_agent_guard.py
```

**Now try to break it yourself.** Run the last test above and read its
docstring closely — it demonstrates that `_HIGH_RISK_WORDS` is, like Topic
2's phrase list, a finite, human-curated list. Add `"wire"` and `"withdraw"`
to `_HIGH_RISK_WORDS` yourself and re-run the test to see it flip to
correctly requiring confirmation.

## Where this lives in the real project

`production/src/agent_guard.py` — identical two-layer logic. A notable detail: as of
this writing, **nothing in `production/src/handler.py` actually calls this module
yet** — there's no tool-calling feature in the gateway today at all. It's
written and fully tested in advance specifically so that whenever
tool-calling *is* added, a real, tested least-privilege control is already
sitting there ready to wire in on day one, rather than being bolted on
after the fact under time pressure (when security controls are most likely
to get shortcuts taken).
</content>
