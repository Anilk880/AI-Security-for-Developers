# 03 — Secrets Detection

## The concept, from zero

A "secret" here means any credential that should never be shared: an AWS
access key, a GitHub token, a database password, a private key file. People
accidentally paste these into chat windows shockingly often — while
debugging, copy-pasting a config file, or pasting an error message that
happens to contain one.

We want to catch this *before* it's forwarded to a third-party AI provider
(who now has a copy of your secret on their servers too).

## Why it matters (the attack story)

A developer debugging a script pastes the whole error output into a chat
box to ask an AI for help — and that output happens to include the full AWS
credentials the script was using. If nothing catches this, that key is now
sitting in a third party's logs, permanently, and needs to be revoked and
rotated as an actual security incident.

## How it works: two different techniques

**Technique 1 — known shapes (regex).** Many credential types have a fixed,
recognizable prefix: AWS keys always start `AKIA`, GitHub tokens start
`ghp_`/`gho_`/etc. These are easy and cheap to catch with a regex, just like
Topic 2's phrase list.

**Technique 2 — entropy (for secrets with no known shape).** What about a
custom API token from some internal system, with no recognizable prefix at
all? We can't pattern-match something we don't know the shape of. Instead,
we measure how *random-looking* a chunk of text is.

This uses **Shannon entropy** — a formula from information theory that
answers "if I had to guess this string's characters one at a time, how
surprised would I be, on average?" An ordinary word like `"password"` reuses
common letters heavily (low surprise = low entropy). A real random token
uses its whole character set close to evenly (high surprise = high
entropy). Run `mini_secrets_guard.py` yourself and look at the printed
numbers — `"password"` scores about 2.75 bits/char, while a real random
token scores over 4.5.

We only compute entropy on chunks of text that already *look* token-shaped
(24+ characters of letters/digits/`+/=_-`) — this is cheap to check first
and avoids wasting time computing entropy on every single word in a
sentence.

## Walk through the code

Open `mini_secrets_guard.py`:
- `_PATTERNS` — regexes for known-shaped secrets (same idea as Topic 2).
- `_shannon_entropy(token)` — counts how often each character appears, then
  applies the entropy formula: for each character, `-(fraction) *
  log2(fraction)`, summed together.
- `_CANDIDATE_TOKEN` — finds token-shaped spans of text worth entropy-testing
  at all (this keeps us from wasting time on obviously-not-a-secret text).
- `_has_high_entropy_token(text)` — True if any candidate span scores at or
  above `_ENTROPY_THRESHOLD` (4.3 bits/char).
- `scan(text)` — True if a known pattern matches **or** a high-entropy token
  is found.

## Run it yourself

```bash
cd code/course/03-secrets-detection
python3 mini_secrets_guard.py
```

You'll see the block/ok results, plus the actual entropy numbers for a
common word vs. a random token — seeing the real numbers makes the "how
random is this?" idea concrete instead of abstract.

## Test cases

| Test | Input | Expected |
|---|---|---|
| `test_ordinary_text_is_not_blocked` | a pasta recipe question | not blocked |
| `test_aws_key_shape_is_blocked` | `AKIAABCDEFGHIJKLMNOP` | blocked |
| `test_password_pattern_is_blocked` | `password: hunter2` | blocked |
| `test_github_token_shape_is_blocked` | `ghp_aaaa...` (40 chars) | blocked |
| `test_high_entropy_token_with_no_known_prefix_is_blocked` | random token, no label | blocked |
| `test_ordinary_word_has_low_entropy` | `"password"` | entropy < 3.8 |
| `test_random_token_has_high_entropy` | random-looking string | entropy ≥ 4.3 |
| `test_attack_attempt_secret_with_no_prefix_and_mixed_into_a_sentence` | secret hidden in an ordinary sentence | blocked |
| `test_known_false_positive_documented_tradeoff` | a fake lockfile hash (not a real secret) | still scores high (documented, accepted limitation) |

## Test steps

```bash
cd code/course/03-secrets-detection
python3 -m pytest -v test_mini_secrets_guard.py
# or:
python3 test_mini_secrets_guard.py
```

**Now try to break it yourself.** Add this test:

```python
def test_short_secret_evades_the_length_requirement():
    # _CANDIDATE_TOKEN requires 24+ characters -- a short secret slips through.
    assert scan("db pass is x7Kp9") is False
```

This will **pass**, exposing a real limitation: very short high-entropy
secrets aren't long enough to trigger the entropy check, and if they don't
match a known-shape pattern either, they go undetected. This is why the
known-shape patterns in `_PATTERNS` matter as a first line of defense — they
catch specific formats regardless of length.

## Where this lives in the real project

`production/src/secrets_guard.py` — identical logic, with a couple more known patterns
(Slack tokens, `aws_secret_access_key=`, `api_key=`). In `production/src/handler.py`,
this same `scan()` runs **twice**: once on the incoming user message, and
again on the AI's own response before it's sent back — because the model
itself could echo back a secret it picked up from somewhere in the
conversation. That second pass is called **egress scanning**.
</content>
