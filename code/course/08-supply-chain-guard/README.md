# 08 — Supply Chain Guard

## The concept, from zero

Almost no real project writes 100% of its own code — it relies on
third-party packages (installed via `pip install ...`). A **supply chain
attack** doesn't target your code at all — it targets a package you (or a
package you depend on) installed. If that package is compromised (a
malicious update, a hijacked maintainer account, a typo-squatted name), the
malicious code runs with all the same permissions your own code has, the
moment you `import` it.

The gateway's defense is deliberately blunt: **a strict allowlist of exactly
which modules may be imported at all**, checked automatically by a script,
rather than trusted to a developer remembering "oh right, we don't add new
dependencies here."

## Why it matters (the attack story)

A future contributor, trying to solve some formatting problem, runs `pip
install some-helpful-package` and adds `import some_helpful_package` to a
file. That package looked legitimate on PyPI, has thousands of downloads —
but three weeks later its maintainer's account is compromised and a
malicious update goes out. Any project that already had that import sitting
in its code silently pulls in the compromised version on its next
dependency install. A project with **zero** third-party dependencies (this
project's actual goal) has zero surface area for this specific attack.

## How it works: parse the code, don't run it

We need to find every `import` statement in a `.py` file — but we must
**never execute the file** to do this (executing untrusted code to check if
it's safe is backwards). Python's built-in `ast` module (Abstract Syntax
Tree) solves this: `ast.parse(source_code)` reads the code's *structure* —
every statement, expression, and import — without running a single line of
it.

`ast.walk(tree)` then visits **every node** in that structure, including
ones nested deep inside functions or conditionals — not just the top level
of the file. This matters: a risky import hidden inside a function body
still executes the moment that function is called, so a checker that only
looked at a file's first few lines could be fooled.

## Walk through the code

Open `mini_dependency_checker.py`:
- `_ALLOWED_TOP_LEVEL_MODULES` — the fixed allowlist.
- `_top_level_module(name)` — `"os.path"` → `"os"`; we only need the
  outermost package to be on the allowlist, submodules are implied.
- `find_disallowed_imports(source_code, ...)` — parses the code, then for
  every `ast.Import` node (`import x`) and `ast.ImportFrom` node (`from x
  import y`), extracts the top-level module name and checks it against the
  allowlist. `node.module is None` for `ast.ImportFrom` means a relative
  import (`from . import sibling`) — always a same-project import, never a
  third-party risk, so it's skipped entirely.

## Run it yourself

```bash
cd code/course/08-supply-chain-guard
python3 mini_dependency_checker.py
```

Expected output:
```
Safe code disallowed imports:  []
Risky code disallowed imports: [('requests', 2), ('some_random_pkg', 3)]
```

## Test cases

| Test | Input | Expected |
|---|---|---|
| `test_only_stdlib_allowed_imports_pass_clean` | `os`, `re`, `hashlib` | no disallowed imports |
| `test_a_third_party_import_is_flagged` | `import requests` | flagged |
| `test_from_import_of_a_disallowed_package_is_flagged` | `from some_random_pkg import ...` | flagged |
| `test_line_number_of_the_disallowed_import_is_reported` | one disallowed import on line 2 | `[("requests", 2)]` |
| `test_relative_imports_are_never_flagged` | `from . import sibling_module` | never flagged |
| `test_dotted_submodule_import_only_checks_the_top_level_package` | `import os.path` | not flagged (top-level `os` is allowed) |
| `test_a_custom_allowlist_can_be_passed_in` | `requests` with a custom allowlist including it | not flagged |
| `test_attack_attempt_disguising_a_risky_import_inside_a_function_body` | risky import nested inside a function | still caught |

## Test steps

```bash
cd code/course/08-supply-chain-guard
python3 -m pytest -v test_mini_dependency_checker.py
# or:
python3 test_mini_dependency_checker.py
```

**Now try to break it yourself.** Add this test:

```python
def test_attack_attempt_a_dynamic_string_based_import_is_invisible_to_ast():
    # __import__("requests") or importlib.import_module("requests") never
    # appears as an ast.Import/ast.ImportFrom node at all -- this static
    # checker cannot see it.
    code = 'requests = __import__("requests")\n'
    assert find_disallowed_imports(code) == []  # misses it entirely
```

This **passes**, revealing a genuine blind spot: this checker only catches
the standard `import`/`from...import` syntax, not dynamic, string-based
imports. That's an accepted trade-off for a lightweight, dependency-free
static check — it raises the bar significantly (catches the overwhelming
majority of real, accidental dependency additions) without claiming to
catch deliberately obfuscated ones.

## Where this lives in the real project

`production/scripts/check_dependencies.py` — same `ast`-based approach, with two
additions: (1) the allowlist also includes `boto3`/`botocore` (which ship
built into the AWS Lambda runtime, so importing them adds no deployment
weight) and (2) it automatically includes every module already present
under `production/src/` as a "local, not third-party" import, so `handler.py`
importing `prompt_guard` is never flagged as disallowed. Run it for real
with `python production/scripts/check_dependencies.py` — it's meant to be wired into a
CI pipeline, failing a build the moment anyone adds an unvetted dependency.
</content>
