# 01 — Rate Limiting

## The concept, from zero

"Rate limiting" means: **count how many times someone has done something
recently, and refuse them once they've done it too many times too fast.**

That's it. It's the same idea as a nightclub bouncer who doesn't care *who*
you are, just how many people already went through the door in the last
minute.

## Why it matters (the attack story)

Every time your gateway forwards a message to the AI model, it usually costs
real money (AI providers charge per request/token) and takes real server
time. Without a limiter, one person — or one script — could:
- Send thousands of requests per second, running up a huge bill.
- Or simply overwhelm the server so *real* users can't get a response.

This is called a **Denial of Service (DoS)** attack. Rate limiting is the
most basic defense against it.

## How it works: the "sliding window"

We keep a small notebook: for each visitor (`client_id`), a list of
timestamps of when they made a request. When a new request comes in:

1. Throw out any timestamp older than our window (e.g. older than 60 seconds
   ago) — they don't count anymore.
2. Count what's left. If it's already at the limit (e.g. 5), **block** this
   new request.
3. Otherwise, record this new timestamp and **allow** it.

This is called a "sliding" window because the window of "the last 60
seconds" constantly moves forward with real time, instead of resetting at
fixed clock boundaries (like "the count resets every minute on the dot" —
which a clever attacker could time around by sending a burst right before
the reset).

## Walk through the code

Open `mini_rate_limiter.py`. There's one function, `allow_request`:

- `history` is our notebook: a dictionary mapping `client_id` → list of
  timestamps. (The real `production/src/rate_limiter.py` stores this same list of
  timestamps in a DynamoDB table instead of a Python dict — the *idea* is
  identical, only the storage differs, since a real deployment needs many
  separate Lambda instances to share one notebook.)
- `timestamps[:] = [t for t in timestamps if t >= cutoff]` — this is step 1:
  rewrite the list, keeping only timestamps inside the window.
- `if len(timestamps) >= limit: return False` — step 2: are we full?
- `timestamps.append(now); return True` — step 3: record and allow.

The `now` and `history` parameters exist purely so tests can control time
and use a private notebook instead of the real clock and a shared global —
this is what lets us test "61 seconds later" without ever actually waiting
61 seconds.

## Run it yourself

```bash
cd code/course/01-rate-limiting
python3 mini_rate_limiter.py
```

Expected output — the first 5 requests get through, the rest are blocked:
```
Request 1 at t=1000+0: ALLOWED
Request 2 at t=1000+1: ALLOWED
Request 3 at t=1000+2: ALLOWED
Request 4 at t=1000+3: ALLOWED
Request 5 at t=1000+4: ALLOWED
Request 6 at t=1000+5: BLOCKED (429)
Request 7 at t=1000+6: BLOCKED (429)
```

## Test cases (what `test_mini_rate_limiter.py` checks)

| Test | Input scenario | Expected result |
|---|---|---|
| `test_allows_up_to_the_limit` | 5 requests from `alice`, limit=5 | all 5 allowed |
| `test_blocks_the_request_that_exceeds_the_limit` | a 6th request right after | blocked |
| `test_different_clients_have_independent_limits` | `bob`'s first request, after `alice` maxed out | allowed (separate notebook entry) |
| `test_old_requests_fall_out_of_the_window` | `alice` maxed out, then 61s pass | allowed again |
| `test_attack_attempt_rapid_fire_from_one_client` | 100 instant requests from one attacker | exactly 5 allowed, 95 blocked |

## Test steps

```bash
cd code/course/01-rate-limiting
python3 -m pytest -v test_mini_rate_limiter.py
```

You should see 5 tests, all `PASSED`.

**Now try to break it yourself:** add a new test where two different
attackers alternate requests (`attacker1`, `attacker2`, `attacker1`,
`attacker2`, ...) — confirm each one still gets their own independent limit,
and that alternating doesn't let them collectively send more than `2 ×
limit` requests. This mirrors a real trick: rotating between multiple fake
identities to try to dodge a per-identity limit — which is exactly why the
real `production/src/rate_limiter.py` *also* tracks a second, independent limit keyed
by source IP address (see `architecture.md` §6.5) — so rotating your
"identity" (like an API key) alone doesn't let you escape the limit
entirely.

## Where this lives in the real project

`production/src/rate_limiter.py` — same sliding-window idea, but:
- Stores timestamps in **DynamoDB** instead of a Python dict, so multiple
  running Lambda instances share one notebook.
- Tracks **two independent windows** per request: one keyed by API key, one
  keyed by source IP (`architecture.md` §6.5) — this course's mini-project
  only builds the single-key version; extending it to two keys is a good
  exercise once you've finished this topic.
- Adds a **duplicate-prompt** limiter (`check_repetitive`) — a stricter,
  separate limit that only counts *identical* prompt text, to catch
  scripted scraping rather than normal varied use.
</content>
