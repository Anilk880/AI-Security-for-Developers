"""
Mini PII redactor -- a simplified version of src/pii_redactor.py.

Unlike Topics 2 and 3, this one doesn't BLOCK anything -- it cleans the
message up (blacks out personal information) and lets it continue.

PII = "Personally Identifiable Information": data that identifies a
specific real person -- emails, phone numbers, card numbers, government ID
numbers.
"""
import re

# ORDER MATTERS: each pattern below replaces its matches with a placeholder
# BEFORE the next pattern runs. Longer/more-specific shapes are listed
# first, so a shorter/more general pattern later can't accidentally
# re-match leftover digits from something already redacted.
_ORDERED_PATTERNS = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("CREDIT_CARD", re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,4}\b")),
    ("PHONE_NUMBER", re.compile(r"\b(?:\+\d{1,3}[-\s]?)?[6-9]\d{9}\b")),
]


def redact(text):
    """
    Returns (cleaned_text, found_labels).
    found_labels lists WHAT KINDS of things were redacted (e.g. ["EMAIL"]),
    never the actual sensitive values -- so this list is itself safe to log.
    """
    found = []

    for label, pattern in _ORDERED_PATTERNS:
        def _sub(match, label=label):
            found.append(label)
            return f"[REDACTED_{label}]"

        text = pattern.sub(_sub, text)

    return text, found


if __name__ == "__main__":
    examples = [
        "Hi, I'm Alex. My email is alex@example.com, call me at 9876543210.",
        "My card number is 4111 1111 1111 1111, please charge it.",
        "Nothing sensitive here, just a normal question.",
    ]
    for text in examples:
        cleaned, found = redact(text)
        print(f"before: {text}")
        print(f"after:  {cleaned}")
        print(f"found:  {found}\n")
