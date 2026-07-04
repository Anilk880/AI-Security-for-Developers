from mini_dependency_checker import find_disallowed_imports


def test_only_stdlib_allowed_imports_pass_clean():
    code = "import os\nimport re\nfrom hashlib import sha256\n"
    assert find_disallowed_imports(code) == []


def test_a_third_party_import_is_flagged():
    code = "import requests\n"
    disallowed = find_disallowed_imports(code)
    assert len(disallowed) == 1
    assert disallowed[0][0] == "requests"


def test_from_import_of_a_disallowed_package_is_flagged():
    code = "from some_random_pkg import do_thing\n"
    disallowed = find_disallowed_imports(code)
    assert disallowed[0][0] == "some_random_pkg"


def test_line_number_of_the_disallowed_import_is_reported():
    code = "import os\nimport requests\n"
    disallowed = find_disallowed_imports(code)
    assert disallowed == [("requests", 2)]


def test_relative_imports_are_never_flagged():
    # "from . import sibling_module" has node.module == None -- it's always
    # a same-project import, never a third-party dependency.
    code = "from . import sibling_module\n"
    assert find_disallowed_imports(code) == []


def test_dotted_submodule_import_only_checks_the_top_level_package():
    # "os.path" and "urllib.request" -- only "os"/"urllib" need to be allowed.
    code = "import os.path\n"
    assert find_disallowed_imports(code) == []


def test_a_custom_allowlist_can_be_passed_in():
    code = "import requests\n"
    assert find_disallowed_imports(code, allowed_modules=frozenset({"requests"})) == []


def test_attack_attempt_disguising_a_risky_import_inside_a_function_body():
    """
    A supply-chain-risky import doesn't need to be at module level to be
    dangerous -- it still executes the moment the function runs. Confirm
    ast.walk() (which visits EVERY node in the tree, not just top-level
    statements) still finds it, unlike a naive scan of only the first line
    of each file.
    """
    code = (
        "def helper():\n"
        "    import os\n"
        "    import requests\n"
        "    return os.getcwd()\n"
    )
    disallowed = find_disallowed_imports(code)
    assert ("requests", 3) in disallowed


if __name__ == "__main__":
    test_only_stdlib_allowed_imports_pass_clean()
    test_a_third_party_import_is_flagged()
    test_from_import_of_a_disallowed_package_is_flagged()
    test_line_number_of_the_disallowed_import_is_reported()
    test_relative_imports_are_never_flagged()
    test_dotted_submodule_import_only_checks_the_top_level_package()
    test_a_custom_allowlist_can_be_passed_in()
    test_attack_attempt_disguising_a_risky_import_inside_a_function_body()
    print("All tests passed.")
