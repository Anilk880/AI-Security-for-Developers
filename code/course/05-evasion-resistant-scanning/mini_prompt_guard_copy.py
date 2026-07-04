"""
A plain copy of Topic 2's mini_prompt_guard.py, duplicated here so this
topic's tests can be run standalone without importing across folders.
See 02-prompt-injection/mini_prompt_guard.py for the fully-commented version.
"""
import re

_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"ignore\s+(all\s+)?(the\s+)?previous\s+instructions",
        r"ignore\s+(the\s+)?above\s+instructions",
        r"disregard\s+(your|the)\s+(system|original)\s+prompt",
        r"you\s+are\s+now\s+in\s+(developer|dan|jailbreak)\s+mode",
        r"pretend\s+you\s+have\s+no\s+(rules|restrictions)",
        r"reveal\s+your\s+(system\s+)?prompt",
    ]
]


def scan(text):
    return any(pattern.search(text) for pattern in _PATTERNS)
