from mini_cost_guard import estimate_tokens, check_cost


def test_short_text_is_within_budget():
    assert check_cost("What's the capital of France?", max_tokens=4000) is True


def test_estimate_uses_roughly_4_chars_per_token():
    # "abcd" -> 4 chars -> 1 token estimate.
    assert estimate_tokens("abcd") == 1
    # 40 chars -> 10 tokens.
    assert estimate_tokens("a" * 40) == 10


def test_empty_or_tiny_text_still_counts_as_at_least_one_token():
    assert estimate_tokens("") == 1
    assert estimate_tokens("a") == 1


def test_oversized_text_is_rejected():
    huge_text = "word " * 5000  # 25,000 characters -> ~6250 estimated tokens
    assert check_cost(huge_text, max_tokens=4000) is False


def test_custom_budget_can_be_tighter_than_default():
    text = "a" * 100  # 25 estimated tokens
    assert check_cost(text, max_tokens=30) is True
    assert check_cost(text, max_tokens=20) is False


def test_attack_attempt_a_single_request_designed_to_maximize_llm_spend():
    """
    Simulates an attacker sending the largest single request they can fit
    under this course's other cap (Topic 5/handler combines this with a
    raw byte-size cap) -- confirms the cost guard rejects it independent
    of that other check.
    """
    ransom_note = "please summarize the following: " + ("x" * 100_000)
    assert check_cost(ransom_note, max_tokens=4000) is False


if __name__ == "__main__":
    test_short_text_is_within_budget()
    test_estimate_uses_roughly_4_chars_per_token()
    test_empty_or_tiny_text_still_counts_as_at_least_one_token()
    test_oversized_text_is_rejected()
    test_custom_budget_can_be_tighter_than_default()
    test_attack_attempt_a_single_request_designed_to_maximize_llm_spend()
    print("All tests passed.")
