from mini_rate_limiter import allow_request


def test_allows_up_to_the_limit():
    history = {}
    for i in range(5):
        assert allow_request("alice", limit=5, window_seconds=60, now=1000, history=history) is True


def test_blocks_the_request_that_exceeds_the_limit():
    history = {}
    for i in range(5):
        allow_request("alice", limit=5, window_seconds=60, now=1000, history=history)
    # The 6th request in the same instant must be blocked.
    assert allow_request("alice", limit=5, window_seconds=60, now=1000, history=history) is False


def test_different_clients_have_independent_limits():
    history = {}
    for i in range(5):
        allow_request("alice", limit=5, window_seconds=60, now=1000, history=history)
    # Bob has never made a request -- his own window is empty.
    assert allow_request("bob", limit=5, window_seconds=60, now=1000, history=history) is True


def test_old_requests_fall_out_of_the_window():
    history = {}
    for i in range(5):
        allow_request("alice", limit=5, window_seconds=60, now=1000, history=history)
    # At t=1000 she's maxed out...
    assert allow_request("alice", limit=5, window_seconds=60, now=1000, history=history) is False
    # ...but 61 seconds later, every one of those 5 requests has aged out of
    # the 60-second window, so she's allowed again.
    assert allow_request("alice", limit=5, window_seconds=60, now=1061, history=history) is True


def test_attack_attempt_rapid_fire_from_one_client():
    """
    Try to break it: simulate a script firing 100 requests instantly.
    Expect: exactly `limit` get through, the rest are blocked.
    """
    history = {}
    results = [
        allow_request("attacker", limit=5, window_seconds=60, now=2000, history=history)
        for _ in range(100)
    ]
    assert results.count(True) == 5
    assert results.count(False) == 95


if __name__ == "__main__":
    test_allows_up_to_the_limit()
    test_blocks_the_request_that_exceeds_the_limit()
    test_different_clients_have_independent_limits()
    test_old_requests_fall_out_of_the_window()
    test_attack_attempt_rapid_fire_from_one_client()
    print("All tests passed.")
