# 06 — Cost / Denial-of-Service Guard

## The concept, from zero

AI providers like OpenAI charge per **token** — a token is roughly a chunk
of a word (not a whole word, not a single character; think "word-ish
piece"). The more tokens in your request (and the model's reply), the more
it costs, and the longer it takes.

This guard estimates roughly how many tokens a message will cost *before*
sending it to the AI, and rejects anything absurdly oversized. This is
sometimes called **OWASP LLM04: Model Denial of Service** — a category of
attack where someone deliberately sends huge/expensive requests to run up
your bill or slow your service down for everyone else, distinct from
Topic 1's "too many requests" rate limiting (this is about the size/cost of
a *single* request, not how *often* they arrive).

## Why it matters (the attack story)

A malicious (or just careless) script pastes an entire 500-page document
into a single "please summarize this" request, over and over. Even at a
low rate (well under Topic 1's rate limit), each request alone is
expensive. Without a per-request size/cost cap, someone can run up a large
bill or exhaust your AI provider's usage quota with just a handful of
oversized requests.

## How it works: a cheap, approximate estimate

Getting an *exact* token count requires a real tokenizer library matching
the specific AI model's vocabulary — extra weight and a dependency this
project deliberately avoids (see Topic 8). Instead, we use a well-known rule
of thumb for English text: **roughly 4 characters ≈ 1 token.** It doesn't
need to be exact — its only job is to catch requests that are *grossly*
over budget, not to bill precisely.

## Walk through the code

Open `mini_cost_guard.py`:
- `_CHARS_PER_TOKEN_ESTIMATE = 4` — the rule-of-thumb constant.
- `estimate_tokens(text)` — `len(text) // 4`, with a floor of 1 (even an
  empty/tiny message "costs" at least one token, avoiding a division-derived
  zero that could look like "free").
- `check_cost(text, max_tokens=None)` — compares the estimate against a
  budget (configurable via the `MAX_ESTIMATED_TOKENS` environment variable,
  or an explicit `max_tokens` argument for testing).

## Run it yourself

```bash
cd code/course/06-cost-dos-guard
python3 mini_cost_guard.py
```

Expected output — a short question passes, a 25,000-character wall of text
is blocked:
```
short_text: 7 estimated tokens -- OK
huge_text:  6250 estimated tokens -- BLOCKED
```

## Test cases

| Test | Input | Expected |
|---|---|---|
| `test_short_text_is_within_budget` | a short question | within budget |
| `test_estimate_uses_roughly_4_chars_per_token` | 4 chars / 40 chars | 1 / 10 estimated tokens |
| `test_empty_or_tiny_text_still_counts_as_at_least_one_token` | `""`, `"a"` | 1 token (never 0) |
| `test_oversized_text_is_rejected` | 25,000-char text | over budget, rejected |
| `test_custom_budget_can_be_tighter_than_default` | 100-char text, budgets of 30 vs 20 | passes tighter cap, fails stricter one |
| `test_attack_attempt_a_single_request_designed_to_maximize_llm_spend` | a 100,000-char "summarize this" request | rejected |

## Test steps

```bash
cd code/course/06-cost-dos-guard
python3 -m pytest -v test_mini_cost_guard.py
# or:
python3 test_mini_cost_guard.py
```

**Now try to break it yourself.** Add this test:

```python
def test_attack_attempt_many_medium_sized_requests_instead_of_one_huge_one():
    # Cost guard only looks at ONE request at a time -- it has no memory
    # across requests. 100 requests each just under budget would all pass
    # this check individually.
    text = "x" * 15_000  # ~3750 estimated tokens -- just under a 4000 budget
    assert check_cost(text, max_tokens=4000) is True
```

This **passes**, exposing a real limitation: this guard has no memory of
*previous* requests — it can't tell that the same client sent 100 of these
in a row. That's exactly what Topic 1's rate limiter is for. These two
guards are complementary, not redundant: one bounds *how expensive a single
request can be*, the other bounds *how often requests can arrive at all*.

## Where this lives in the real project

`production/src/cost_guard.py` — identical estimate-and-compare logic. In
`production/src/handler.py`, this check runs **after** PII redaction (Topic 4) — it
checks the cost of the *cleaned* prompt, not the raw one, so redaction
placeholders (which are short) don't inflate the estimate. It's a distinct
check from the raw byte-size cap that runs much earlier in `handler.py` —
that earlier cap protects the gateway's *own* CPU from spending time on huge
payloads before even getting this far; this one protects the *billed AI
backend* specifically.
</content>
