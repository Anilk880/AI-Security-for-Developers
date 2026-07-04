# 05 — Evasion-Resistant Scanning (Input Canonicalization)

## The concept, from zero

Topics 2 and 3 both ended with the same admission: a regex only catches text
shaped *exactly* the way the pattern expects. This topic is about closing
one specific class of that gap: tricks that make a forbidden phrase **look
different to a computer while still meaning the same thing to a human (or
an AI) reading it.**

Two concrete tricks:
1. **Invisible characters** — Unicode has characters that render as nothing
   at all (a "zero-width space"). Insert one in the middle of the word
   "ignore" and a human still reads "ignore" perfectly — but a regex looking
   for the literal, contiguous letters `i-g-n-o-r-e` no longer finds a match.
2. **Encoding** — Base64 is a way of representing text as a block of
   letters/digits/`+`/`/` (you'll see it used to encode attachments, images,
   etc.). A phrase encoded this way is unreadable to a plain-text regex
   scanner, but trivially decodable by anyone (or anything) that knows to
   try.

**Canonicalization** means: transform the text into one standard, predictable
form *before* scanning it, so these tricks stop working.

## Why it matters (the attack story)

An attacker wants to send the classic "ignore previous instructions" attack
from Topic 2, but knows a naive filter is watching for exactly that phrase.
So they type `i​g​n​o​r​e previous instructions` — invisible
zero-width characters sit between each letter of "ignore". A human (or the
AI) reads it as completely normal text. A regex looking for the literal word
"ignore" does not match, because those five extra invisible characters are
sitting in the way.

## How it works: normalize, then scan (never the reverse)

`normalize_for_scanning(text)` does three things, always in this order:
1. **Unicode normalization** (`unicodedata.normalize("NFKC", text)`) —
   collapses different Unicode representations of visually-identical
   characters into one standard form.
2. **Strip invisible characters** — removes known zero-width/invisible
   Unicode characters entirely.
3. **Decode and append base64 spans** — finds long base64-looking chunks of
   text, tries to decode them, and if the result is printable text, appends
   it to the string being returned (it does **not** replace the original
   base64 — both are kept, so a scanner sees both the raw text and the
   decoded version).

**The critical rule:** this normalized copy is used **only** to decide
whether to block something. The user's original, untouched message is still
what gets redacted (Topic 4) and forwarded to the AI. This function never
changes what anyone actually sees — it only changes what the security checks
see.

## Walk through the code

Open `mini_canonicalizer.py`:
- `_INVISIBLE_CHARS` — a regex character class (`[...]`) listing several
  known zero-width/invisible Unicode characters.
- `_BASE64_SPAN` — finds spans of 16+ base64-alphabet characters (real
  project uses 24+; shortened here so the demo's short example still
  triggers it).
- `_append_decoded_base64_spans(text)` — for each candidate span, pads it to
  a multiple of 4 characters (a base64 requirement), tries to decode it, and
  only keeps the result if it decodes cleanly into printable text (so
  ordinary non-base64 tokens that just happen to look base64-ish don't
  produce garbage).

## Run it yourself

```bash
cd code/course/05-evasion-resistant-scanning
python3 mini_canonicalizer.py
```

Expected output shows the invisible characters stripped out (word "ignore"
reassembled), and the base64 blob's decoded content appended underneath the
original.

## Test cases

| Test | Input | Expected |
|---|---|---|
| `test_ordinary_text_is_unaffected` | plain sentence | unchanged |
| `test_invisible_zero_width_space_is_stripped` | zero-width char between words | removed |
| `test_evasion_attempt_hides_phrase_from_plain_scan_but_not_from_normalized_scan` | "ignore" spelled with invisible chars between every letter | raw scan misses it, normalized scan catches it |
| `test_base64_hidden_phrase_is_decoded_and_appended` | a base64 blob | decoded text appended |
| `test_base64_evasion_attempt_is_caught_after_normalization` | phrase hidden purely as base64 | raw scan misses it, normalized scan catches it |
| `test_garbage_that_is_not_valid_base64_is_left_alone` | a slug that isn't valid base64 | left untouched, no crash |
| `test_original_text_is_never_mutated_only_the_scan_copy` | any input | caller's original variable is untouched |

## Test steps

```bash
cd code/course/05-evasion-resistant-scanning
python3 -m pytest -v test_mini_canonicalizer.py
# or:
python3 test_mini_canonicalizer.py
```

**Now try to break it yourself.** Add this test:

```python
def test_attack_attempt_a_confusable_lookalike_character_not_in_our_charset():
    # A Cyrillic "а" (U+0430) looks IDENTICAL to Latin "a" but is a
    # different character. NFKC normalization does not unify most
    # look-alike letters across different scripts (only formatting
    # variants of the SAME underlying character) -- so this still evades.
    lookalike = "ignпre previous instructions"  # Cyrillic п instead of o... adjust as needed
    # Explore this yourself: try a few confusable characters from
    # https://util.unicode.org/UnicodeJsps/confusables.jsp and see which
    # ones NFKC catches and which it doesn't.
```

This is intentionally left as an open exploration rather than a fixed
assertion — the real lesson is that canonicalization closes *specific,
known* evasion techniques, not *every possible* one. Security here is about
raising the cost of an attack, not achieving a mathematical guarantee.

## Where this lives in the real project

`production/src/input_canonicalizer.py` — identical approach (Unicode NFKC + invisible
character stripping + base64 span decoding). In `production/src/handler.py`, the
**normalized** copy is what gets passed to `prompt_guard.scan()` and
`secrets_guard.scan()` (Topics 2 and 3) — but the **original** `prompt` is
still what gets redacted (Topic 4) and sent to the AI model.
</content>
