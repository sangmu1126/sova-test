"""Estimate source and target capacity while both deployments must be retained."""

from hashlib import sha256

from sova.application.platform_forecast import (
    CAPACITY_DIMENSIONS,
    MAX_FORECAST_BYTES,
    _capacity_values,
    _evaluate_capacity,
    _fields,
    forecast_platform,
)
from sova.domain.contracts import ContractError, canonical_json, identifier


def _source_and_target(document, candidate):
    offers = {row["id"]: row["environment"] for row in document["offers"]}
    source = [
        {"id": name, "environment": offers[offer]}
        for name, offer in sorted(document["source"].items())
    ]
    target = [
        {"id": row["id"], "environment": row["environment"]}
        for row in candidate["resources"]
    ]
    # Same logical member on a different offering is a separate copy even
    # when it consumes capacity in the same environment.
    copies = [
        {"id": "target:" + row["id"], "environment": row["environment"]}
        for row in candidate["resources"]
        if row["offer_id"] != document["source"][row["id"]]
    ]
    return source, target, copies


def _overlap(resources, placements, environments, overhead, budgets):
    if type(overhead) is not dict or not overhead.keys() <= environments:
        raise ContractError("Transition overhead is limited to the selected environments")
    for amounts in overhead.values():
        _capacity_values(amounts)
    extra = {
        "overhead:" + environment: {"demand": overhead.get(environment, {})}
        for environment in environments
    }
    extra_placements = [
        {"id": "overhead:" + environment, "environment": environment}
        for environment in sorted(environments)
    ]
    return _evaluate_capacity(resources | extra, placements + extra_placements, budgets)


def _state(rows):
    states = {row["assumption"] for row in rows}
    if "unsupported" in states:
        return "CAPACITY_SHORTFALL"
    if "unknown" in states:
        return "NEEDS_ESTIMATE"
    return "WITHIN_ESTIMATED_BUDGET"


def compare_transition_capacity(document, assumptions, *, expect_digest):
    forecast = forecast_platform(document)
    _fields(assumptions, "version scenario_digest candidate_id basis forward_overhead recovery_overhead")
    if type(assumptions["version"]) is not int or assumptions["version"] != 1:
        raise ContractError("Unsupported transition capacity version")
    if assumptions["scenario_digest"] != forecast["scenario_digest"] or expect_digest != forecast["scenario_digest"]:
        raise ContractError("Transition capacity belongs to a different placement scenario")
    candidate_id = identifier(assumptions["candidate_id"], "candidate ID")
    basis = identifier(assumptions["basis"], "capacity basis", limit=512)
    candidate = next((row for row in forecast["candidates"] if row["id"] == candidate_id), None)
    if candidate is None:
        raise ContractError("Transition capacity requires an existing placement candidate")

    source, target, copies = _source_and_target(document, candidate)
    environments = {row["environment"] for row in source + target}
    budgets = {
        environment: dict.fromkeys(CAPACITY_DIMENSIONS) | document.get("capacities", {}).get(environment, {})
        for environment in environments
    }
    resources = {row["id"]: row for row in document["resources"]}
    overlap_resources = {
        "source:" + name: row for name, row in resources.items()
    } | {
        row["id"]: resources[row["id"].removeprefix("target:")] for row in copies
    }
    overlap_placements = [
        dict(row, id="source:" + row["id"]) for row in source
    ] + copies
    stages = [
        ("SOURCE_BASELINE", _evaluate_capacity(resources, source, budgets)),
        ("FORWARD_OVERLAP", _overlap(
            overlap_resources, overlap_placements, environments, assumptions["forward_overhead"], budgets,
        )),
        ("RECOVERY_OVERLAP", _overlap(
            overlap_resources, overlap_placements, environments, assumptions["recovery_overhead"], budgets,
        )),
        ("TARGET_STEADY", _evaluate_capacity(resources, target, budgets)),
    ]
    return {
        "schema_version": 1,
        "mode": "estimated_transition_capacity",
        "scenario_digest": forecast["scenario_digest"],
        "candidate_id": candidate_id,
        "placement_status": candidate["status"],
        "assumptions_digest": sha256(canonical_json(assumptions, limit=MAX_FORECAST_BYTES).encode()).hexdigest(),
        "basis": basis,
        "status": _state([row for _, rows in stages for row in rows]),
        "moved_members": [row["id"].removeprefix("target:") for row in copies],
        "stages": [{"stage": stage, "status": _state(rows), "pools": rows} for stage, rows in stages],
        "live_verified": False,
        "authorizes_execution": False,
    }
