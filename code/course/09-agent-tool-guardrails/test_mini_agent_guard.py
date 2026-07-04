from mini_agent_guard import is_action_allowed, requires_confirmation, evaluate_action


def test_allowed_low_risk_action_is_allowed_outright():
    assert evaluate_action("read_calendar") == "allowed"


def test_action_not_on_the_allowlist_is_denied():
    assert evaluate_action("make_coffee") == "denied"


def test_denial_happens_even_before_checking_risk_words():
    # "delete_everything" isn't on the allowlist at all -- it's denied,
    # not "requires_confirmation", because the allowlist check runs first.
    assert evaluate_action("delete_everything") == "denied"


def test_allowlisted_but_high_risk_action_requires_confirmation():
    allowlist = frozenset({"transfer_funds"})
    assert evaluate_action("transfer_funds", allowlist=allowlist) == "requires_confirmation"


def test_high_risk_word_detection_handles_underscores_dashes_and_spaces():
    assert requires_confirmation("transfer_funds") is True
    assert requires_confirmation("transfer-funds") is True
    assert requires_confirmation("transfer funds") is True


def test_action_with_no_high_risk_words_does_not_require_confirmation():
    assert requires_confirmation("read_calendar") is False


def test_is_action_allowed_respects_a_custom_allowlist():
    assert is_action_allowed("read_calendar", allowlist=frozenset()) is False
    assert is_action_allowed("read_calendar", allowlist=frozenset({"read_calendar"})) is True


def test_attack_attempt_prompt_injection_tricking_the_ai_into_requesting_a_high_risk_action():
    """
    Imagine Topic 2's prompt-injection attack succeeded, and the AI was
    manipulated into deciding to call "transfer_funds". This guard is the
    LAST line of defense: even if the AI's own judgment was compromised,
    the action still can't execute without a human confirming it.
    """
    allowlist = frozenset({"transfer_funds"})
    decision = evaluate_action("transfer_funds", allowlist=allowlist)
    assert decision == "requires_confirmation"
    assert decision != "allowed"  # never silently auto-executed


def test_attack_attempt_disguising_a_risky_action_with_a_deceptive_name():
    """
    A cleverly-named action containing no recognized risk word at all
    slips past requires_confirmation -- a real limitation of a keyword
    list, same category of weakness as Topic 2's prompt_guard.
    """
    assert requires_confirmation("wire_money_now") is False  # "wire" isn't in our word list


if __name__ == "__main__":
    test_allowed_low_risk_action_is_allowed_outright()
    test_action_not_on_the_allowlist_is_denied()
    test_denial_happens_even_before_checking_risk_words()
    test_allowlisted_but_high_risk_action_requires_confirmation()
    test_high_risk_word_detection_handles_underscores_dashes_and_spaces()
    test_action_with_no_high_risk_words_does_not_require_confirmation()
    test_is_action_allowed_respects_a_custom_allowlist()
    test_attack_attempt_prompt_injection_tricking_the_ai_into_requesting_a_high_risk_action()
    test_attack_attempt_disguising_a_risky_action_with_a_deceptive_name()
    print("All tests passed.")
