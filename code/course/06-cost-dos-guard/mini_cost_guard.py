"""
Mini cost/DoS guard -- a simplified version of src/cost_guard.py.

AI models charge (and think) in "tokens", roughly chunks of a word, not
characters. A request that's needlessly huge costs real money to send to a
billed AI backend -- this module estimates the cost BEFORE sending anything,
and rejects requests over budget. This is a defense against a form of
Denial of Service specific to AI systems: OWASP calls it "LLM04: Model
Denial of Service" -- someone deliberately sending oversized requests to
run up your bill or exhaust your quota.
"""
import os

# A commonly-cited rule of thumb for English text with GPT-style tokenizers:
# roughly 4 characters per token. Deliberately approximate -- a real
# tokenizer library would be more precise but is unnecessary weight for a
# check whose only job is to catch GROSSLY oversized requests early.
_CHARS_PER_TOKEN_ESTIMATE = 4
_MAX_ESTIMATED_TOKENS = int(os.environ.get("MAX_ESTIMATED_TOKENS", "4000"))


def estimate_tokens(text):
    """A rough, dependency-free token-count estimate for `text`."""
    return max(1, len(text) // _CHARS_PER_TOKEN_ESTIMATE)


def check_cost(text, max_tokens=None):
    """True if `text`'s estimated token count is within budget."""
    limit = _MAX_ESTIMATED_TOKENS if max_tokens is None else max_tokens
    return estimate_tokens(text) <= limit


if __name__ == "__main__":
    short_text = "What's the capital of France?"
    huge_text = "word " * 5000  # ~25,000 characters

    print(f"short_text: {estimate_tokens(short_text)} estimated tokens -- "
          f"{'OK' if check_cost(short_text, max_tokens=4000) else 'BLOCKED'}")
    print(f"huge_text:  {estimate_tokens(huge_text)} estimated tokens -- "
          f"{'OK' if check_cost(huge_text, max_tokens=4000) else 'BLOCKED'}")
