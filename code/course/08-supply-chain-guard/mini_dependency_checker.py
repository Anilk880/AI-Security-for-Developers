"""
Mini supply-chain guard -- a simplified version of scripts/check_dependencies.py.

A "supply chain attack" doesn't attack your code directly -- it attacks a
THIRD-PARTY PACKAGE your code depends on. If an attacker compromises a
popular pip package, everyone who installs it (and imports it) inherits the
compromise. OWASP calls this "LLM05: Supply Chain Vulnerabilities".

The gateway's defense is simple: a strict, explicit ALLOWLIST of modules that
may be imported at all, checked automatically rather than trusted to memory.
This module parses Python source code (without running it!) to find every
`import` statement and flags anything not on the allowlist.
"""
import ast

# Everything genuinely free to use: the Python standard library modules this
# course's mini-projects actually need, plus nothing else.
_ALLOWED_TOP_LEVEL_MODULES = frozenset({
    "ast", "base64", "hashlib", "json", "math", "os", "re", "time", "unicodedata",
})


def _top_level_module(name):
    """"a.b.c" -> "a" -- we only care about the outermost package name."""
    return name.split(".")[0]


def find_disallowed_imports(source_code, allowed_modules=_ALLOWED_TOP_LEVEL_MODULES, filename="<string>"):
    """
    Parses `source_code` into an Abstract Syntax Tree (a structured
    representation of the code, without executing any of it) and walks
    every `import` / `from ... import` statement, collecting any whose
    top-level module isn't in `allowed_modules`. Returns a list of
    (module_name, line_number) tuples.
    """
    tree = ast.parse(source_code, filename=filename)
    disallowed = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = _top_level_module(alias.name)
                if mod not in allowed_modules:
                    disallowed.append((mod, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            if node.module is None:
                continue  # relative import, e.g. "from . import x"
            mod = _top_level_module(node.module)
            if mod not in allowed_modules:
                disallowed.append((mod, node.lineno))
    return disallowed


if __name__ == "__main__":
    safe_code = "import os\nimport re\nfrom hashlib import sha256\n"
    risky_code = "import os\nimport requests\nfrom some_random_pkg import do_thing\n"

    print("Safe code disallowed imports: ", find_disallowed_imports(safe_code))
    print("Risky code disallowed imports:", find_disallowed_imports(risky_code))
