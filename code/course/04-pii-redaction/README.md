# 04 — PII Redaction

## The concept, from zero

"PII" (Personally Identifiable Information) is any piece of data that
identifies a specific real person: an email address, phone number, credit
card number, government ID number.

Unlike Topics 2-3, we're not trying to **block** the request here — a user
asking "can you help me write an email to alex@example.com?" is a totally
normal, harmless message. We just don't want that email address forwarded
as-is to a third-party AI provider if we can avoid it. So instead of
blocking, we **redact**: replace the sensitive part with a label like
`[REDACTED_EMAIL]`, and let the (now-cleaned) message continue.

## Why it matters (the attack story)

It's not always an "attack" — often it's just an ordinary user pasting a
support ticket, a form submission, or a customer record into a chat box
that happens to contain someone's phone number or email. Every one of those
values, once sent to a third-party AI provider, is now sitting on servers
outside your control. Redacting it first means the AI still gets useful
context ("the user wants help contacting someone") without the actual
sensitive value ever leaving your system.

## How it works: ordered pattern replacement

Like Topics 2-3, this uses regexes — but this time each match is **replaced**,
not just detected. The order patterns run in matters: we check the more
specific/longer shapes (email, credit card) before shorter, more general
ones, so that once something is already replaced with a placeholder like
`[REDACTED_EMAIL]`, a later, more general pattern can't accidentally
re-match leftover digits from an already-redacted value.

## Walk through the code

Open `mini_pii_redactor.py`:
- `_ORDERED_PATTERNS` — a list of `(label, regex)` pairs, in the order they
  must run.
- `redact(text)` — loops over each pattern in order. `pattern.sub(_sub,
  text)` finds every match of that pattern and replaces it by calling
  `_sub` on each one.
- The inner `_sub` function is a **closure**: a small function defined
  *inside* `redact`, so it can "reach out" and remember variables from its
  surrounding scope (like `found`, the list we're building up) without
  needing to pass them in as arguments each time. `label=label` in its
  parameter list is a small but important Python trick — it captures the
  *current* loop's label value at definition time, avoiding a classic bug
  where every closure created inside a loop would otherwise all share
  whatever the *last* loop iteration's value was.
- Returns `(text, found)` — the cleaned text, plus a list of *what kinds* of
  things were found (never the actual values) — safe to write straight into
  a log line.

## Run it yourself

```bash
cd code/course/04-pii-redaction
python3 mini_pii_redactor.py
```

You'll see three examples: one with an email + phone getting redacted, one
with a credit card getting redacted, and one ordinary sentence passing
through completely unchanged.

## Test cases

| Test | Input | Expected |
|---|---|---|
| `test_ordinary_text_is_unchanged` | a plain sentence | unchanged, `found == []` |
| `test_email_is_redacted` | `alex@example.com` | replaced with `[REDACTED_EMAIL]` |
| `test_indian_mobile_phone_number_is_redacted` | `9876543210` | replaced with `[REDACTED_PHONE_NUMBER]` |
| `test_credit_card_number_is_redacted` | `4111 1111 1111 1111` | replaced with `[REDACTED_CREDIT_CARD]` |
| `test_multiple_pii_types_in_one_message_are_all_found` | email + phone in one message | both found and both redacted |
| `test_the_original_value_never_appears_in_the_found_list` | any PII value | `found` contains only the label, never the value |
| `test_attack_attempt_pii_split_across_odd_spacing_still_matches_common_formats` | `+91-9876543210` | still recognized as a phone number |

## Test steps

```bash
cd code/course/04-pii-redaction
python3 -m pytest -v test_mini_pii_redactor.py
# or:
python3 test_mini_pii_redactor.py
```

**Now try to break it yourself.** Add this test:

```python
def test_attack_attempt_email_with_extra_spaces_evades_the_pattern():
    # The regex has no allowance for spaces inside the address itself.
    cleaned, found = redact("alex @ example . com")
    assert found == []  # not caught -- a real, documented limitation
```

This **passes** — meaning the attack works. It shows a genuine limitation
of pattern-based redaction: enough reformatting defeats a regex that expects
a specific shape. This is why PII redaction is treated as a best-effort
*data-minimization* layer, not an ironclad guarantee — same spirit as the
entropy false-positive tradeoff you saw in Topic 3.

## Where this lives in the real project

`production/src/pii_redactor.py` — same ordered-replacement idea, with two more Indian
ID patterns added (`PAN_ID`, `AADHAAR_ID`) before the phone-number pattern,
for the same "more specific first" reason. In `production/src/handler.py`, `redact()`
is called **twice**: once on the user's incoming message (before it reaches
the AI), and once again on the AI's own reply (in case the model repeats
back something sensitive from earlier in the conversation).
</content>
