from mini_secrets_guard import scan, _shannon_entropy


def test_ordinary_text_is_not_blocked():
    assert scan("What's a good recipe for pasta?") is False


def test_aws_key_shape_is_blocked():
    assert scan("Here's my key: AKIAABCDEFGHIJKLMNOP") is True


def test_password_pattern_is_blocked():
    assert scan("password: hunter2") is True


def test_github_token_shape_is_blocked():
    assert scan("token is ghp_" + "a" * 40) is True


def test_high_entropy_token_with_no_known_prefix_is_blocked():
    # No recognizable prefix at all -- caught only by entropy.
    assert scan("here's a random token: kX9pL2vQ7mN4wR8tY1zA3bC6dE0fG5hJ") is True


def test_ordinary_word_has_low_entropy():
    assert _shannon_entropy("password") < 3.8


def test_random_token_has_high_entropy():
    assert _shannon_entropy("kX9pL2vQ7mN4wR8tY1zA3bC") >= 4.3


def test_attack_attempt_secret_with_no_prefix_and_mixed_into_a_sentence():
    """
    Try to break it: a bare secret dropped into an otherwise ordinary
    sentence, no "key:" or "password:" label at all.
    """
    text = "By the way here is our staging DB token aXf7QmZ2pL9wRt4Yb6Nc1Ke8Vd3Sg thanks"
    assert scan(text) is True


def test_known_false_positive_documented_tradeoff():
    """
    A documented, ACCEPTED limitation, not a bug: a long, high-entropy
    value with no actual secret meaning (like a lockfile integrity hash)
    can also cross the entropy threshold and get flagged. This is the
    cost of catching real secrets that have no recognizable prefix at all.
    """
    fake_lockfile_hash = "sha512-7hK2mNpQ9xRtY3vLzWc5Jf8DgU1AaBb4EeF6"
    # We don't assert False here -- we assert it's ABOVE threshold, to make
    # the tradeoff visible rather than pretend it doesn't exist.
    assert _shannon_entropy(fake_lockfile_hash) >= 4.3


if __name__ == "__main__":
    test_ordinary_text_is_not_blocked()
    test_aws_key_shape_is_blocked()
    test_password_pattern_is_blocked()
    test_github_token_shape_is_blocked()
    test_high_entropy_token_with_no_known_prefix_is_blocked()
    test_ordinary_word_has_low_entropy()
    test_random_token_has_high_entropy()
    test_attack_attempt_secret_with_no_prefix_and_mixed_into_a_sentence()
    test_known_false_positive_documented_tradeoff()
    print("All tests passed.")
