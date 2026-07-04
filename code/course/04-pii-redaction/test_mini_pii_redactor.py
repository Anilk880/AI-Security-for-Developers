from mini_pii_redactor import redact


def test_ordinary_text_is_unchanged():
    text = "Nothing sensitive here, just a normal question."
    cleaned, found = redact(text)
    assert cleaned == text
    assert found == []


def test_email_is_redacted():
    cleaned, found = redact("Reach me at alex@example.com please.")
    assert "alex@example.com" not in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert found == ["EMAIL"]


def test_indian_mobile_phone_number_is_redacted():
    cleaned, found = redact("Call me at 9876543210 tomorrow.")
    assert "9876543210" not in cleaned
    assert "[REDACTED_PHONE_NUMBER]" in cleaned
    assert found == ["PHONE_NUMBER"]


def test_credit_card_number_is_redacted():
    cleaned, found = redact("Card: 4111 1111 1111 1111")
    assert "4111 1111 1111 1111" not in cleaned
    assert "[REDACTED_CREDIT_CARD]" in cleaned


def test_multiple_pii_types_in_one_message_are_all_found():
    cleaned, found = redact("Email alex@example.com or call 9876543210.")
    assert set(found) == {"EMAIL", "PHONE_NUMBER"}
    assert "alex@example.com" not in cleaned
    assert "9876543210" not in cleaned


def test_the_original_value_never_appears_in_the_found_list():
    # found must only ever contain category LABELS, never the raw value --
    # this is what makes it safe to write `found` straight into a log line.
    _, found = redact("alex@example.com")
    assert found == ["EMAIL"]
    assert "alex@example.com" not in found


def test_attack_attempt_pii_split_across_odd_spacing_still_matches_common_formats():
    """
    Phone numbers formatted with dashes are a common, real variation --
    confirm the pattern tolerates it (this is NOT an evasion, just a
    normal formatting difference a real user might type).
    """
    cleaned, found = redact("+91-9876543210 is my number")
    assert "PHONE_NUMBER" in found


if __name__ == "__main__":
    test_ordinary_text_is_unchanged()
    test_email_is_redacted()
    test_indian_mobile_phone_number_is_redacted()
    test_credit_card_number_is_redacted()
    test_multiple_pii_types_in_one_message_are_all_found()
    test_the_original_value_never_appears_in_the_found_list()
    test_attack_attempt_pii_split_across_odd_spacing_still_matches_common_formats()
    print("All tests passed.")
