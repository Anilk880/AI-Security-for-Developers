"""
Mini secrets guard — a simplified version of src/secrets_guard.py.

Catches two kinds of leaked credentials:
1. Secrets with a recognizable *shape* (an AWS key always starts "AKIA",
   a GitHub token always starts "ghp_", etc.) -- caught with regex.
2. Secrets with NO recognizable shape at all -- caught by measuring how
   "random-looking" a chunk of text is (Shannon entropy).
"""
import math
import re

_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),                 # AWS access key id
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),        # GitHub token
    re.compile(r"(?i)\bpassword\s*[:=]\s*\S+"),       # "password: something"
    re.compile(r"-----BEGIN[ A-Z]*PRIVATE KEY-----"), # PEM private key header
]

# Candidate "secret-shaped" chunks: base64/base64url-ish characters, 24+ long.
_CANDIDATE_TOKEN = re.compile(r"[A-Za-z0-9+/=_.-]{24,}")
_ENTROPY_THRESHOLD = 4.3  # bits per character


def _shannon_entropy(token):
    """
    Measures how random/unpredictable a string looks, in bits per character.
    Plain English words ("password", "hello") repeat common letters a lot,
    so they score LOW. A random API token or JWT uses its whole alphabet
    close to evenly, so it scores HIGH -- typically 4.7-5.5 for real secrets,
    vs. 3.4-3.8 for ordinary words/hex hashes/identifiers.
    """
    if not token:
        return 0.0
    counts = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _has_high_entropy_token(text):
    return any(
        _shannon_entropy(match.group(0)) >= _ENTROPY_THRESHOLD
        for match in _CANDIDATE_TOKEN.finditer(text)
    )


def scan(text):
    """True if `text` contains a known-shaped secret OR a high-entropy token."""
    return any(p.search(text) for p in _PATTERNS) or _has_high_entropy_token(text)


if __name__ == "__main__":
    examples = [
        "What's a good recipe for pasta?",
        "Here's my key: AKIAABCDEFGHIJKLMNOP",
        "password: hunter2",
        "here's a random token: kX9pL2vQ7mN4wR8tY1zA3bC6dE0fG5hJ",
    ]
    for text in examples:
        print(f"{'BLOCKED' if scan(text) else 'ok     '} -- {text!r}")
    print(f"\nEntropy of 'password' = {_shannon_entropy('password'):.2f} bits/char (low)")
    print(f"Entropy of 'kX9pL2vQ7mN4wR8tY1zA3bC' = {_shannon_entropy('kX9pL2vQ7mN4wR8tY1zA3bC'):.2f} bits/char (high)")
