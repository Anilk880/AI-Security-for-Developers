"""
rate_limiter.py -- Sliding-window request counting backed by DynamoDB: caps
how many requests a client (by API key and/or source IP) may make per
window, plus a separate, stricter cap on exact-duplicate prompts.

Set LOCAL_MODE=true to run this against an in-memory dict instead of a real
DynamoDB table -- the same sliding-window logic as course/01-rate-limiting,
just wired into the production check()/check_repetitive() interface, so the
whole gateway can run on a laptop with no AWS account at all.
"""
import hashlib
import os
import time

_LOCAL_MODE = os.environ.get("LOCAL_MODE", "false").strip().lower() in ("1", "true", "yes")

_TABLE_NAME = os.environ.get("RATE_LIMIT_TABLE", "GatewayRateLimits")
_LIMIT = int(os.environ.get("RATE_LIMIT_MAX_REQUESTS", "5"))
# Phase 6.5: a separate, higher ceiling for the IP dimension than the
# per-client_id limit above -- several distinct, legitimately-registered
# client_ids can share one source IP (an office NAT, a mobile carrier CGNAT
# pool), so the IP-level check needs enough headroom not to false-positive
# on that, while still bounding an attacker's ability to defeat _LIMIT by
# simply rotating a fake client_id on every request from one machine.
_LIMIT_PER_IP = int(os.environ.get("RATE_LIMIT_MAX_REQUESTS_PER_IP", "20"))
_WINDOW_SECONDS = int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60"))
# Phase 7.5 (OWASP LLM10 -- Model Theft/abuse): a much stricter threshold
# than ordinary volumetric limiting, applied only to EXACT-duplicate prompts
# from the same client within the window -- a pattern more indicative of
# scraping/model-extraction scripting than of normal, varied human usage.
_DUPLICATE_PROMPT_LIMIT = int(os.environ.get("RATE_LIMIT_MAX_DUPLICATE_PROMPTS", "3"))

if _LOCAL_MODE:
    # {client_id: [request_ts_ms, ...]} -- same in-memory notebook shape as
    # course/01-rate-limiting's mini_rate_limiter.py, just per-process here.
    _local_history = {}
else:
    import boto3
    from botocore.exceptions import ClientError

    _dynamodb = boto3.resource("dynamodb")
    _table = _dynamodb.Table(_TABLE_NAME)


def _source_ip_client_id(event):
    """Builds a one-way-hashed tracking key from the request's source IP."""
    source_ip = (
        event.get("requestContext", {}).get("http", {}).get("sourceIp", "unknown")
    )
    return "ip:" + hashlib.sha256(source_ip.encode()).hexdigest()


def _check_window_local(client_id, limit):
    """LOCAL_MODE version of _check_window: the identical sliding-window
    algorithm, against the in-memory `_local_history` dict instead of
    DynamoDB. No network call, no AWS account, no failure mode to fail
    open on -- same idea as course/01-rate-limiting's allow_request().
    """
    now_ms = int(time.time() * 1000)
    window_start_ms = now_ms - _WINDOW_SECONDS * 1000

    timestamps = _local_history.setdefault(client_id, [])
    timestamps[:] = [t for t in timestamps if t >= window_start_ms]

    if len(timestamps) >= limit:
        return False, _WINDOW_SECONDS

    timestamps.append(now_ms)
    return True, 0


def _check_window(client_id, limit):
    """One exact-sliding-window check for a single (client_id, limit) pair.
    Returns (allowed: bool, retry_after_seconds: int). Fails open on
    DynamoDB errors per architecture.md §6.1 -- a DynamoDB outage should not
    become an availability outage for the gateway.
    """
    if _LOCAL_MODE:
        return _check_window_local(client_id, limit)

    now_ms = int(time.time() * 1000)
    window_start_ms = now_ms - _WINDOW_SECONDS * 1000

    try:
        resp = _table.query(
            KeyConditionExpression="client_id = :cid AND request_ts BETWEEN :start AND :now",
            ExpressionAttributeValues={
                ":cid": client_id,
                ":start": window_start_ms,
                ":now": now_ms,
            },
            Select="COUNT",
        )
        if resp["Count"] >= limit:
            return False, _WINDOW_SECONDS

        _table.put_item(
            Item={
                "client_id": client_id,
                "request_ts": now_ms,
                "ttl": int(time.time()) + _WINDOW_SECONDS,
            }
        )
        return True, 0
    except ClientError:
        return True, 0


def check(event):
    """Returns (allowed: bool, retry_after_seconds: int).

    Phase 6.5 (dual-key limiting): when a client-identifying api_key is
    present, the request is checked against BOTH its own per-client_id
    window (the original, stricter _LIMIT) AND an independent, higher-
    ceiling per-source-IP window (_LIMIT_PER_IP) -- so an attacker rotating
    a fake api_key on every request from one machine still gets caught once
    the IP dimension's own threshold is crossed; rotating the client_id
    alone no longer resets that count. With no api_key at all, IP is the
    only identity available and is checked once, at the original _LIMIT --
    unchanged from pre-Phase-6.5 behavior.
    """
    headers = event.get("headers") or {}
    api_key = headers.get("x-api-key") or headers.get("X-Api-Key")
    ip_client_id = _source_ip_client_id(event)

    if not api_key:
        return _check_window(ip_client_id, _LIMIT)

    allowed, retry_after = _check_window(f"key:{api_key}", _LIMIT)
    if not allowed:
        return False, retry_after
    return _check_window(ip_client_id, _LIMIT_PER_IP)


def _identity(event):
    """The same client-identity string check() uses, minus the "key:"/"ip:"
    prefix distinction mattering here -- just something stable to key the
    duplicate-prompt window on.
    """
    headers = event.get("headers") or {}
    api_key = headers.get("x-api-key") or headers.get("X-Api-Key")
    return f"key:{api_key}" if api_key else _source_ip_client_id(event)


def check_repetitive(event, prompt):
    """Returns (allowed: bool, retry_after_seconds: int).

    Phase 7.5 (OWASP LLM10 -- Model Theft/abuse): flags a client sending
    many EXACT-duplicate prompts in a short window -- a pattern distinct
    from ordinary volumetric rate limiting (check(), above) and more
    indicative of a scraping/model-extraction script replaying the same
    query than of normal, varied human usage. Reuses the same sliding-window
    table and mechanism as check(), keyed by client identity PLUS a hash of
    the prompt's own content, so it only trips on genuinely repeated
    requests, not on ordinary varied usage from the same client.
    """
    prompt_digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
    dup_client_id = f"dup:{_identity(event)}:{prompt_digest}"
    return _check_window(dup_client_id, _DUPLICATE_PROMPT_LIMIT)
