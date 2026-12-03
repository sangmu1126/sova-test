"""Compare scoped HTTP span samples without collecting, deploying or qualifying."""

from collections import defaultdict
from datetime import datetime
from hashlib import sha256
import re

from sova.application.platform_forecast import MAX_FORECAST_BYTES, _fields, forecast_platform
from sova.domain.contracts import ContractError, ResourceScope, canonical_json, digest, identifier
from sova.domain.telemetry import normalize_http_span, observation_window


def _time(value):
    if not isinstance(value, str):
        raise ContractError("A timestamp string is required")
    return datetime.fromisoformat(value)


def _bounded(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ContractError("Observation thresholds must be bounded integers")
    return value


def _sample(sample, *, scope, workload, allowed_routes, now):
    _fields(
        sample,
        "environment deployment_digest workload_digest start end observed_at valid_until dropped_count spans",
    )
    if sample["environment"] != scope.environment_id or sample["workload_digest"] != workload:
        raise ContractError("Span sample is outside the declared environment or workload")
    deployment = digest(sample["deployment_digest"])
    intervals = {name: _time(sample[name]) for name in ("start", "end", "observed_at", "valid_until")}
    if not isinstance(sample["spans"], list) or len(sample["spans"]) > 2048:
        raise ContractError("A bounded list of HTTP spans is required")
    spans = []
    for value in sample["spans"]:
        _fields(value, "trace_id span_id start_ns end_ns attributes")
        row = dict(value)
        for name in ("start_ns", "end_ns"):
            if not isinstance(row[name], str) or not re.fullmatch("[1-9][0-9]{0,18}", row[name]):
                raise ContractError("Span timestamps must be exact epoch-nanosecond strings")
            row[name] = int(row[name])
        spans.append(normalize_http_span(
            row, scope=scope, deployment_digest=deployment, allowed_routes=allowed_routes,
        ))
    options = {
        **intervals, "scope": scope, "deployment_digest": deployment,
        "now": now, "dropped_count": sample["dropped_count"],
    }
    total = observation_window(tuple(spans), **options)
    grouped = defaultdict(list)
    for span in spans:
        grouped[span.route_template].append(span)
    routes = {
        path: observation_window(tuple(grouped[path]), **options)
        for path in allowed_routes
    }
    return total, routes, intervals["end"] - intervals["start"]


def _compare(source, target, minimum, added_p95, increased_errors):
    short = [
        end for end, window in (("source", source), ("target", target))
        if window["observed_requests"] < minimum or not window["sample_usable"]
    ]
    if short:
        return {"status": "OBSERVATION_INCOMPLETE", "incomplete_sides": short}
    source_count = source["observed_requests"]
    target_count = target["observed_requests"]
    latency_delta = target["observed_p95_ns"] - source["observed_p95_ns"]
    denominator = target_count * source_count
    numerator = 10_000 * (
        target["observed_failures"] * source_count - source["observed_failures"] * target_count
    )
    return {
        "status": "OBSERVED_REGRESSION" if (
            latency_delta > added_p95 * 1_000_000
            or numerator > increased_errors * denominator
        ) else "NO_OBSERVED_REGRESSION",
        "added_p95_ms": latency_delta / 1_000_000,
        "error_increase_bps": numerator / denominator,
    }


def compare_placement_observations(scenario, observation, *, expect_digest, now):
    forecast = forecast_platform(scenario)
    raw = canonical_json(observation, limit=MAX_FORECAST_BYTES)
    _fields(
        observation,
        "version scenario_digest candidate_id resource tenant workload_digest route_templates policy source target",
    )
    if (
        type(observation["version"]) is not int
        or observation["version"] != 1
        or forecast["scenario_digest"] != digest(expect_digest)
        or observation["scenario_digest"] != expect_digest
    ):
        raise ContractError("Observation pair must bind the exact forecast scenario")
    candidate = next(
        (row for row in forecast["candidates"] if row["id"] == observation["candidate_id"]), None
    )
    resource = None if candidate is None else next(
        (row for row in candidate["resources"] if row["id"] == observation["resource"]), None
    )
    if resource is None or resource["source_environment"] == resource["environment"]:
        raise ContractError("Observation requires a resource moving between environments")
    workload = digest(observation["workload_digest"])
    routes = observation["route_templates"]
    if not isinstance(routes, list) or not 1 <= len(routes) <= 64 or any(
        not identifier(path, "route template", limit=128).startswith("/")
        or "?" in path or "#" in path for path in routes
    ) or len(set(routes)) != len(routes):
        raise ContractError("Distinct route templates without queries or fragments are required")
    policy = observation["policy"]
    _fields(policy, "minimum_per_route max_added_p95_ms max_error_increase_bps")
    limits = (
        _bounded(policy["minimum_per_route"], 1, 2048),
        _bounded(policy["max_added_p95_ms"], 0, 3_600_000),
        _bounded(policy["max_error_increase_bps"], 0, 10_000),
    )
    results = {}
    for side, environment in (("source", resource["source_environment"]),
                              ("target", resource["environment"])):
        scope = ResourceScope(observation["tenant"], forecast["application"], environment, resource["id"])
        results[side] = _sample(
            observation[side], scope=scope, workload=workload, allowed_routes=tuple(routes), now=now,
        )
    left, right = results["source"], results["target"]
    if left[2] != right[2]:
        raise ContractError("Observation durations must be equal")
    comparisons = [
        {"route": route, "source": left[1][route], "target": right[1][route],
         **_compare(left[1][route], right[1][route], *limits)}
        for route in routes
    ]
    statuses = {entry["status"] for entry in comparisons}
    status = (
        "OBSERVED_REGRESSION" if "OBSERVED_REGRESSION" in statuses
        else "OBSERVATION_INCOMPLETE" if "OBSERVATION_INCOMPLETE" in statuses
        else "NO_OBSERVED_REGRESSION"
    )
    return {
        "schema_version": 1,
        "mode": "unverified_observation_comparison",
        "scenario_digest": expect_digest,
        "observation_digest": sha256(raw.encode()).hexdigest(),
        "candidate_id": candidate["id"],
        "placement_status": candidate["status"],
        "resource": resource["id"],
        "workload_digest": workload,
        "policy": policy,
        "status": status,
        "source": left[0],
        "target": right[0],
        "routes": comparisons,
        "live_verified": False,
        "authorizes_execution": False,
    }
