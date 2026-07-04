import os

from mini_audit_log import hash_hint, is_shadow_mode, log_event


def test_hash_hint_is_short_and_deterministic():
    h1 = hash_hint("api-key-12345")
    h2 = hash_hint("api-key-12345")
    assert h1 == h2  # same input always produces the same hint
    assert len(h1) == 12


def test_hash_hint_never_contains_the_original_value():
    h = hash_hint("super-secret-api-key")
    assert "super-secret-api-key" not in h


def test_different_values_produce_different_hints():
    assert hash_hint("client-a") != hash_hint("client-b")


def test_shadow_mode_defaults_to_off():
    os.environ.pop("SOME_CHECK_SHADOW_MODE", None)
    assert is_shadow_mode("some_check") is False


def test_shadow_mode_can_be_turned_on_via_env_var():
    os.environ["SOME_CHECK_SHADOW_MODE"] = "true"
    assert is_shadow_mode("some_check") is True
    del os.environ["SOME_CHECK_SHADOW_MODE"]


def test_log_event_includes_the_core_fields():
    record = log_event("prompt_guard", "blocked", client_hint="abc123")
    assert record["check"] == "prompt_guard"
    assert record["decision"] == "blocked"
    assert record["client_hint"] == "abc123"
    assert "ts" in record


def test_log_event_only_includes_would_block_when_provided():
    record = log_event("rate_limiter", "allowed")
    assert "would_block" not in record

    record2 = log_event("rate_limiter", "allowed", would_block=True)
    assert record2["would_block"] is True


def test_attack_attempt_a_careless_caller_passing_a_raw_secret_through_extra():
    """
    This module CANNOT stop a careless caller from passing a raw secret
    through **extra -- it has no way to know what's sensitive. This test
    documents that limitation explicitly: the safety guarantee here is a
    DISCIPLINE the caller must follow (only pass categories/counts/booleans),
    not something this function enforces automatically.
    """
    record = log_event("secrets_guard", "blocked", leaked_value="AKIAABCDEFGHIJKLMNOP")
    # This assertion demonstrates the danger -- a real caller must NEVER do this.
    assert record["leaked_value"] == "AKIAABCDEFGHIJKLMNOP"


if __name__ == "__main__":
    test_hash_hint_is_short_and_deterministic()
    test_hash_hint_never_contains_the_original_value()
    test_different_values_produce_different_hints()
    test_shadow_mode_defaults_to_off()
    test_shadow_mode_can_be_turned_on_via_env_var()
    test_log_event_includes_the_core_fields()
    test_log_event_only_includes_would_block_when_provided()
    test_attack_attempt_a_careless_caller_passing_a_raw_secret_through_extra()
    print("All tests passed.")
