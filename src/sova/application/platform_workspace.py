"""Build local placement reviews and exercise handoff transitions without I/O."""

from hashlib import sha256

from sova.application.plan_rehearsal import SCENARIOS, rehearse_plan
from sova.application.platform_forecast import forecast_platform
from sova.application.platform_forecast_review import review_forecast
from sova.domain.contracts import ContractError, canonical_json
from sova.domain.plan_compiler import POST, TEMPLATES, PlanRevision


def _rehearsal(placement, forecast, source, comparison):
    candidate = placement["id"]
    members = placement["resources"]
    target = {member["environment"] for member in members}
    blockers = []
    if placement["status"] != "ASSUMPTIONS_MET":
        blockers.append("PLACEMENT_REQUIREMENTS_UNRESOLVED")
    if comparison and comparison["status"] != "MATCH_WITHIN_INPUT":
        blockers.append("READBACK_REVIEW_UNRESOLVED")
    if all(row["offer_id"] == row["source_offer_id"] for row in members):
        blockers.append("BASELINE_HAS_NO_HANDOFF")
    if len(source) != 1 or len(target) != 1 or source == target:
        blockers.append("SINGLE_DIRECTION_PROFILE_REQUIRED")
    databases = [row for row in members if row["kind"] == "database"]
    if len(databases) != 1 or (
        databases[0]["offer_id"] == databases[0]["source_offer_id"]
    ):
        blockers.append("ONE_MOVING_DATABASE_REQUIRED")
    if blockers:
        return {"candidate_id": candidate, "status": "BLOCKED", "reasons": blockers}

    # This definition omits deployable adapters and signed evidence. The runtime
    # can replay state transitions, but its canonical bytes are never exported.
    scope = {
        "kind": "OfflinePlacementRehearsal",
        "scenario_digest": forecast["scenario_digest"],
        "candidate_id": candidate,
        "application": forecast["application"],
        "strategy": "offline-copy",
        "readback_digest": comparison["readback_digest"] if comparison else None,
        "environments": {"source": next(iter(source)), "target": next(iter(target))},
        "placement": {row["id"]: row["offer_id"] for row in members},
    }
    scope_digest = sha256(canonical_json(scope).encode()).hexdigest()
    template = TEMPLATES["offline-copy"]
    operations = [
        {
            "operation_id": f"{scope_digest[:16]}.{number:02d}.{step.step_id}",
            "kind": step.step_id,
            "phase": step.phase,
            "required_evidence": sorted(step.requires),
        }
        for number, step in enumerate(template)
    ]
    revision = PlanRevision(
        canonical_json(
            {
                **scope,
                "tenant_id": "offline-workspace",
                "service_id": scope["application"],
                "unit": {"unit_digest": scope_digest},
                "operations": operations,
            }
        )
    )
    runs = {}
    for scenario in SCENARIOS:
        result = rehearse_plan(revision, scenario=scenario)
        # This digest is not the digest of a compiled operational plan.
        result["draft_digest"] = result.pop("compiled_digest")
        runs[scenario] = result
    return {
        "candidate_id": candidate,
        "status": "AVAILABLE",
        "scope": scope,
        "scope_digest": scope_digest,
        "draft_digest": revision.digest,
        "steps": [
            {
                "id": op["operation_id"],
                "kind": step.step_id,
                "requires": op["required_evidence"],
                "after_activation_boundary": step.boundary == POST,
            }
            for step, op in zip(template, operations, strict=True)
        ],
        "scenarios": runs,
    }


def build_workspace(scenario, *, readback=None):
    forecast = forecast_platform(scenario)
    source = {
        row["source_environment"]
        for row in forecast["candidates"][0]["resources"]
    }
    comparison = None
    if readback is not None:
        if type(readback) is not dict:
            raise ContractError("A readback object is required")
        # This report carries an untrusted file comparison. It does not replace
        # forecast inputs or make an unresolved path eligible for rehearsal.
        comparison = review_forecast(
            scenario,
            readback,
            candidate_id=readback.get("candidate_id"),
            expect_digest=forecast["scenario_digest"],
        )
    return {
        "schema_version": 1,
        "mode": "offline_placement_workspace",
        "forecast": forecast,
        "review": comparison,
        "rehearsals": [
            _rehearsal(
                placement, forecast, source,
                comparison if comparison and comparison["candidate_id"] == placement["id"] else None,
            )
            for placement in forecast["candidates"]
        ],
        "live_verified": False,
        "authorizes_execution": False,
    }
