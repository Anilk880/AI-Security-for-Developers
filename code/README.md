# AI Security for Developers — Companion Code

This repository is the companion code for the book **"AI Security for
Developers: Building Secure LLM Applications from Scratch"** by Anil Kumar.

It contains every mini-project and every production-style reference file
discussed in the book, so you can clone it and follow along instead of just
reading. The book text itself isn't in this repo — see [Where to buy the
book](#where-to-buy-the-book) below.

## What's in here

```
code/
├── course/        Beginner track: 10 small, standalone mini-projects
│                  (30-90 lines each), one per security guard, each with
│                  its own README, runnable script, and test file.
└── production/    Professional track: a production-style reference
                    implementation of the same guards, wired together into
                    one real gateway you run yourself (src/, scripts/,
                    webapp/, tests/) -- no cloud account needed.
```

| Folder | What it is |
|---|---|
| `course/00-setup` | Confirm your environment works |
| `course/01-rate-limiting` | Stop request floods |
| `course/02-prompt-injection` | Catch AI-manipulation phrases |
| `course/03-secrets-detection` | Catch leaked passwords/API keys |
| `course/04-pii-redaction` | Black out personal information |
| `course/05-evasion-resistant-scanning` | Stop attackers hiding text from the checks above |
| `course/06-cost-dos-guard` | Stop oversized, expensive requests |
| `course/07-safe-audit-logging` | Log what happened without logging secrets |
| `course/08-supply-chain-guard` | Catch a risky third-party import before it ships |
| `course/09-agent-tool-guardrails` | Safely let an AI take real-world actions |
| `course/10-capstone-mini-gateway` | Wire everything together into one gateway |
| `production/src` | The same guards, production-style, real OpenAI calls |
| `production/scripts` | Supply-chain dependency checker (CI-ready) |
| `production/webapp` | A small local chat widget for manually testing the gateway |
| `production/tests` | Full test suite for the production reference implementation |

## Quickstart — beginner track (no cloud account needed)

```bash
git clone https://github.com/Anilk880/AI-Security-for-Developers.git
cd AI-Security-for-Developers/code/course
python3 -m pytest -v          # run every mini-project's tests
```

No `pytest`? Every `test_mini_*.py` also runs standalone:
```bash
cd 01-rate-limiting
python3 test_mini_rate_limiter.py
```

## Quickstart — production reference implementation

```bash
cd code/production
pip install -r requirements.txt
python3 -m pytest -v tests/
```

The only real network call anywhere in this repo is the actual HTTPS
request to OpenAI once you provide your own `OPENAI_API_KEY`. See
[`production/README.md`](production/README.md) for how to set that key and
run the gateway directly (no browser needed), or
[`production/webapp/README.md`](production/webapp/README.md) for the
browser-based chat widget, and the book's Part 3 for the full walkthrough.

## License

The code in this repository is licensed under the [MIT License](../LICENSE) —
use it, modify it, ship it, no attribution required (though it's always
appreciated).

## Where to buy the book

*Link to the Amazon/Kindle listing goes here once published.*

## Questions / issues

Found a bug in the code, or something in a README that doesn't match the
book? Open an issue on this repo.
