"""Assemble separately collected local evidence for a multi-environment placement."""

from datetime import datetime
from hashlib import sha256

from sova.application.platform_forecast import (
    MAX_FORECAST_BYTES,
    _fields,
    forecast_platform,
)
from sova.application.platform_forecast_review import _readback_rows, review_forecast
from sova.domain.contracts import ContractError, canonical_json, digest, utc


def assemble_capture(
    scenario, fragments, *, candidate_id, expect_digest, reviewed_at, max_age_seconds
):
    """Evaluate the collection window and exact scope before merging observations."""
    forecast = forecast_platform(scenario)
    if forecast["scenario_digest"] != digest(expect_digest):
        raise ContractError("Capture must bind the exact forecast scenario")
    candidate = next((row for row in forecast["candidates"] if row["id"] == candidate_id), None)
    if candidate is None:
        raise ContractError("Unknown capture candidate")
    if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 3600:
        raise ContractError("Capture age must be between 1 and 3600 seconds")
    reviewed_at = utc(reviewed_at)
    if not isinstance(fragments, list) or not 1 <= len(fragments) <= 16:
        raise ContractError("Capture needs 1 to 16 environment fragments")

    resource_environment = {
        row["id"]: row["environment"] for row in candidate["resources"]
    }
    path_environment = {
        relation["id"]: resource_environment[relation["from"]]
        for relation in scenario["relations"]
    }
    environments = set(resource_environment.values())
    captures, merged_resources, merged_paths = {}, {}, {}
    for fragment in fragments:
        canonical = canonical_json(fragment, limit=MAX_FORECAST_BYTES)
        _fields(
            fragment,
            "version environment candidate_id scenario_digest observed_at resources paths",
        )
        if (
            type(fragment["version"]) is not int
            or fragment["version"] != 1
            or fragment["candidate_id"] != candidate_id
            or fragment["scenario_digest"] != expect_digest
        ):
            raise ContractError("Capture fragment differs from the selected plan")
        environment = fragment["environment"]
        if not isinstance(environment, str) or environment not in environments:
            raise ContractError("Capture fragment uses an unexpected environment")
        if environment in captures:
            raise ContractError("Duplicate environment fragment")
        observed_at = fragment["observed_at"]
        if not isinstance(observed_at, str):
            raise ContractError("Capture needs an aware observation time")
        instant = utc(datetime.fromisoformat(observed_at))
        if not 0 <= (reviewed_at - instant).total_seconds() <= max_age_seconds:
            raise ContractError("Capture fragment is outside the observation window")
        resources, paths = _readback_rows(fragment)
        if not resources and not paths:
            raise ContractError("Empty capture fragments are not accepted")
        if any(
            resource_environment.get(node) != environment or row["environment"] != environment
            for node, row in resources.items()
        ):
            raise ContractError("Captured resource is outside the environment's placement")
        if any(path_environment.get(path) != environment for path in paths):
            raise ContractError("Captured path must come from its planned origin environment")
        captures[environment] = {
            "environment": environment,
            "observed_at": instant.isoformat(),
            "digest": sha256(canonical.encode()).hexdigest(),
            "resource_count": len(resources),
            "path_count": len(paths),
        }
        merged_resources.update(resources)
        merged_paths.update(paths)

    readback = {
        "version": 1,
        "candidate_id": candidate_id,
        "scenario_digest": expect_digest,
        "observed_at": min(row["observed_at"] for row in captures.values()),
        "resources": [merged_resources[name] for name in sorted(merged_resources)],
        "paths": [merged_paths[name] for name in sorted(merged_paths)],
    }
    review = review_forecast(
        scenario, readback, candidate_id=candidate_id, expect_digest=expect_digest
    )
    return {
        "schema_version": 1,
        "mode": "unverified_capture_assembly",
        "reviewed_at": reviewed_at.isoformat(),
        "max_age_seconds": max_age_seconds,
        "missing_environments": sorted(environments - captures.keys()),
        "captures": [captures[name] for name in sorted(captures)],
        "readback": readback,
        "review": review,
        "live_verified": False,
        "authorizes_execution": False,
    }
