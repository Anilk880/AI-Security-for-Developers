"""
Mini rate limiter — a simplified, in-memory version of src/rate_limiter.py.

The real one stores visit timestamps in AWS DynamoDB (so many separate
Lambda "guard booths" can share one notebook). This one stores them in a
plain Python dictionary in memory, so you can run and test it with zero
setup. The *logic* — a sliding time window — is identical.
"""
import time

# {client_id: [timestamp1, timestamp2, ...]} -- our "notebook"
_history = {}


def allow_request(client_id, limit=5, window_seconds=60, now=None, history=None):
    """
    Returns True if `client_id` is allowed to make a request right now,
    False if they've hit the limit.

    - limit: max requests allowed inside the window
    - window_seconds: how many seconds the window covers
    - now: lets tests pretend time has passed, without actually waiting.
      Defaults to the real current time.
    - history: lets tests use a fresh notebook instead of the shared
      module-level one, so tests don't interfere with each other.
    """
    if now is None:
        now = time.time()
    if history is None:
        history = _history

    timestamps = history.setdefault(client_id, [])

    # Step 1: forget any visit older than the window -- this is what makes
    # it a *sliding* window, rather than a fixed "reset every 60 seconds"
    # counter that a clever attacker could time around.
    cutoff = now - window_seconds
    timestamps[:] = [t for t in timestamps if t >= cutoff]

    # Step 2: are we already at the limit?
    if len(timestamps) >= limit:
        return False

    # Step 3: record this visit and allow it.
    timestamps.append(now)
    return True


if __name__ == "__main__":
    history = {}
    for i in range(7):
        allowed = allow_request("demo-user", limit=5, window_seconds=60, now=1000 + i, history=history)
        print(f"Request {i + 1} at t=1000+{i}: {'ALLOWED' if allowed else 'BLOCKED (429)'}")
