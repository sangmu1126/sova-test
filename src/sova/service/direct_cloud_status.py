"""Bounded periodic probe history and incident state for a registered app."""

from datetime import datetime, timedelta
import math

from sova.domain.contracts import ContractError, digest, utc

PROVIDERS = ("aws", "gcp")
OUTCOMES = ("ok", "http_error", "unreachable", "identity_mismatch")
FAILURES_TO_OPEN = 3
SUCCESSES_TO_RECOVER = 2
MAX_EVENTS = 32


def _time(value):
    return utc(datetime.fromisoformat(value))


def _fields(document, *fields):
    if type(document) is not dict or set(document) != set(fields):
        raise ContractError("Invalid periodic monitoring fields")


def _check_number(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ContractError("Invalid probe counter")


def _expiry(observed_at, interval):
    return observed_at + timedelta(seconds=3 * interval)


def validate_status(document, scope, run_id):
    _fields(document, "version", "tenant_id", "application_id", "run_id", "profile_sha256",
            "interval_seconds", "observed_at", "providers", "events")
    if type(document["version"]) is not int or document["version"] != 1 or (
        document["tenant_id"], document["application_id"], document["run_id"]
    ) != (*scope, run_id):
        raise ContractError("Periodic monitoring scope differs")
    digest(document["profile_sha256"])
    interval = document["interval_seconds"]
    if type(interval) is not int or not 5 <= interval <= 300:
        raise ContractError("Periodic monitoring interval exceeds the bound")
    observed = _time(document["observed_at"])
    _fields(document["providers"], *PROVIDERS)
    for row in document["providers"].values():
        _fields(row, "outcome", "latency_ms", "failed", "healthy", "incident_since")
        if row["outcome"] not in OUTCOMES:
            raise ContractError("Unknown probe result")
        elapsed = row["latency_ms"]
        if type(elapsed) not in (int, float) or not math.isfinite(elapsed) or not 0 <= elapsed <= 20_000:
            raise ContractError("Invalid latency")
        _check_number(row["failed"], FAILURES_TO_OPEN)
        _check_number(row["healthy"], SUCCESSES_TO_RECOVER)
        failure = row["outcome"] != "ok"
        opened = row["incident_since"]
        if ((failure and (not row["failed"] or row["healthy"])) or
                (not failure and (not row["healthy"] or row["failed"])) or
                (opened is None and row["failed"] == FAILURES_TO_OPEN) or
                (opened is not None and (_time(opened) > observed or
                                         row["healthy"] == SUCCESSES_TO_RECOVER))):
            raise ContractError("Probe counters and incident state disagree")
    events = document["events"]
    if type(events) is not list or len(events) > MAX_EVENTS:
        raise ContractError("Too many probe events")
    prior = None
    last = {}
    for event in events:
        _fields(event, "provider", "kind", "at", "outcome")
        provider = event["provider"]
        kind = event["kind"]
        outcome = event["outcome"]
        at = _time(event["at"])
        if (provider not in PROVIDERS or kind not in ("opened", "recovered")
                or outcome not in OUTCOMES or (outcome == "ok") != (kind == "recovered")
                or at > observed or (prior is not None and at < prior)
                or (provider in last and last[provider]["kind"] == kind)):
            raise ContractError("Invalid incident event")
        prior, last[provider] = at, event
    for provider, row in document["providers"].items():
        if provider in last:
            event = last[provider]
            if row["incident_since"] != (event["at"] if event["kind"] == "opened" else None):
                raise ContractError("Incident history differs from current status")
    return observed, _expiry(observed, interval)


def next_status(previous, *, scope, run_id, profile_sha256, interval, now, checks):
    now = utc(now)
    before = {}
    events = []
    gap = False
    if previous is not None:
        observed, until = validate_status(previous, scope, run_id)
        if (previous["profile_sha256"] != profile_sha256 or previous["interval_seconds"] != interval
                or observed >= now):
            raise ContractError("Periodic observer configuration or clock changed")
        before = previous["providers"]
        events = previous["events"].copy()
        gap = now >= until
    _fields(checks, *PROVIDERS)
    rows = {}
    for provider in PROVIDERS:
        outcome, elapsed = checks[provider]
        old = before.get(provider, {})
        opened = old.get("incident_since")
        failed = healthy = 0
        kind = None
        if outcome == "ok":
            healthy = min(SUCCESSES_TO_RECOVER, (0 if gap else old.get("healthy", 0)) + 1)
            if opened is not None and healthy == SUCCESSES_TO_RECOVER:
                kind, opened = "recovered", None
        else:
            failed = min(FAILURES_TO_OPEN, (0 if gap else old.get("failed", 0)) + 1)
            if opened is None and failed == FAILURES_TO_OPEN:
                kind, opened = "opened", now.isoformat()
        if kind:
            events.append({"provider": provider, "kind": kind, "at": now.isoformat(), "outcome": outcome})
        rows[provider] = {"outcome": outcome, "latency_ms": elapsed, "failed": failed,
                          "healthy": healthy, "incident_since": opened}
    result = {"version": 1, "tenant_id": scope[0], "application_id": scope[1], "run_id": run_id,
              "profile_sha256": profile_sha256, "interval_seconds": interval, "observed_at": now.isoformat(),
              "providers": rows, "events": events[-MAX_EVENTS:]}
    validate_status(result, scope, run_id)
    return result


def project_status(document, scope, run_id, profile_sha256, now):
    observed, until = validate_status(document, scope, run_id)
    if observed > now or document["profile_sha256"] != profile_sha256:
        raise ContractError("Unexpected periodic observation time or profile")
    stale = now >= until
    rows = {p: {**row, "status": "unknown" if stale else (
        "incident" if row["incident_since"] is not None else "normal" if row["outcome"] == "ok" else "watch"
    )} for p, row in document["providers"].items()}
    return {"state": "historical" if stale else "fresh", "observed_at": observed.isoformat(),
            "valid_until": until.isoformat(), "providers": rows, "events": document["events"]}
