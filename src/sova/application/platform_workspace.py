"""Build local placement reviews and exercise handoff transitions without I/O."""

from hashlib import sha256

from sova.application.plan_rehearsal import SCENARIOS, rehearse_outcome, rehearse_plan
from sova.application.platform_artifact_fit import assess_image_fit
from sova.application.platform_capacity import compare_transition_capacity
from sova.application.platform_forecast import forecast_platform
from sova.application.platform_forecast_review import review_forecast
from sova.application.platform_intake import build_placement_intake
from sova.application.platform_observability import compare_placement_observations
from sova.application.platform_pricing import compare_placement_prices, price_after_review
from sova.application.platform_replication_budget import compare_replication_budget
from sova.domain.contracts import ContractError, canonical_json
from sova.domain.handoff_authority import EffectOutcome
from sova.domain.plan_compiler import FAILBACK_STRATEGY, POST, TEMPLATES, PlanRevision
from sova.qualification.requests import reconcile


def _draft(scope, *, predecessor=None):
    scope_digest = sha256(canonical_json(scope).encode()).hexdigest()
    template = TEMPLATES[scope["strategy"]]
    operations = [
        {
            "operation_id": f"{scope_digest[:16]}.{number:02d}.{step.step_id}",
            "kind": step.step_id,
            "phase": step.phase,
            "required_evidence": sorted(step.requires),
        }
        for number, step in enumerate(template)
    ]
    document = {
        **scope,
        "tenant_id": "offline-workspace",
        "service_id": scope["application"],
        "unit": {"unit_digest": scope_digest},
        "operations": operations,
    }
    if predecessor is not None:
        document["failback_of"] = predecessor
    revision = PlanRevision(canonical_json(document))
    return revision, scope_digest, [
        {
            "id": op["operation_id"],
            "kind": step.step_id,
            "requires": op["required_evidence"],
            "after_activation_boundary": step.boundary == POST,
        }
        for step, op in zip(template, operations, strict=True)
    ]


def _local_result(result):
    # This is the digest of a non-executable draft, not a compiled plan.
    result["draft_digest"] = result.pop("compiled_digest")
    return result


def _order_return_check(draft_digest, *, include_new_order):
    """Compare one acknowledged order from after cutover with return data."""
    scope = {
        "version": 1, "run_id": "offline-failback", "tenant_id": "offline-workspace",
        "profile_digest": draft_digest,
    }
    order = {
        "request_id": "order-after-cutover", "customer": "demo", "idempotency_key": "new-order",
        "amount": "12.50",
    }
    receipt = {
        "order_id": 1, "customer": order["customer"], "idempotency_key": order["idempotency_key"],
        "amount": order["amount"], "result": "confirmed",
    }
    journal = {
        "scope": scope,
        "requests": [dict(order, clock_id="fixture", created_ns=0)],
        "attempts": [{
            "attempt_id": "submit-1", "request_id": order["request_id"], "kind": "submit",
            "clock_id": "fixture", "started_ns": 1,
        }],
        "outcomes": [{
            "attempt_id": "submit-1", "ended_ns": 2, "status": 201, "error": None,
            "receipt": receipt,
        }],
    }
    observation = {
        "scope": scope,
        "complete": True,
        "orders": [dict(receipt, work_items=1, done_items=1)] if include_new_order else [],
    }
    result = reconcile(journal, observation)
    return {key: result[key] for key in ("data_integrity", "requests", "counts")}


def _rehearse_return(forward_scope, forward, members):
    if (
        forward["simulated_state"] != "FAILBACK_REQUIRED"
        or "COMPILE_FAILBACK_PLAN" not in forward["recovery_candidates"]
        or forward["recorded_owner_environment"] != forward_scope["environments"]["target"]
    ):
        raise ContractError("A witnessed forward authority is required for offline return")
    predecessor = {
        "forward_compiled_digest": forward["draft_digest"],
        "forward_epoch": forward["trace"][-1]["epoch"],
    }
    scope = {
        **forward_scope,
        "kind": "OfflineFailbackRehearsal",
        "strategy": FAILBACK_STRATEGY,
        "environments": {
            "source": forward_scope["environments"]["target"],
            "target": forward_scope["environments"]["source"],
        },
        "placement": {row["id"]: row["source_offer_id"] for row in members},
        "predecessor": predecessor,
    }
    revision, _, steps = _draft(scope, predecessor=predecessor)
    runs = {}
    for case, include_new_order in (("orders-preserved", True), ("new-order-missing", False)):
        comparison = _order_return_check(revision.digest, include_new_order=include_new_order)
        comparison_passed = (
            comparison["data_integrity"] == "SATISFIED"
            and comparison["counts"]["confirmed_requests"] == 1
        )
        injection = (
            None if comparison_passed else ("verify_final_state", EffectOutcome.CONTRACT_BREACH)
        )
        result = _local_result(rehearse_outcome(revision, scenario=case, injection=injection))
        runs[case] = {**result, "order_comparison": comparison}
    return {"scope": scope, "draft_digest": revision.digest, "steps": steps, "scenarios": runs}


def _rehearsal(placement, forecast, source, comparison, observability, capacity):
    candidate = placement["id"]
    members = placement["resources"]
    target = {member["environment"] for member in members}
    blockers = []
    if placement["status"] != "ASSUMPTIONS_MET":
        blockers.append("PLACEMENT_REQUIREMENTS_UNRESOLVED")
    if comparison and comparison["status"] != "MATCH_WITHIN_INPUT":
        blockers.append("READBACK_REVIEW_UNRESOLVED")
    if observability and observability["status"] != "NO_OBSERVED_REGRESSION":
        blockers.append(observability["status"])
    if capacity and capacity["status"] != "WITHIN_ESTIMATED_BUDGET":
        blockers.append("TRANSITION_CAPACITY_" + capacity["status"])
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

    # This definition omits deployable adapters and signed evidence. Its
    # replay can exercise state transitions without exporting canonical bytes.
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
    if observability:
        scope["observation_digest"] = observability["observation_digest"]
    if capacity:
        scope["capacity_assumptions_digest"] = capacity["assumptions_digest"]
    revision, scope_digest, steps = _draft(scope)
    runs = {
        scenario: _local_result(rehearse_plan(revision, scenario=scenario))
        for scenario in SCENARIOS
    }
    # The included order-result fixture applies only to the example workload.
    return_rehearsal = (
        _rehearse_return(scope, runs["post-activation-breach"], members)
        if scope["application"] == "order-and-summary"
        else None
    )
    return {
        "candidate_id": candidate,
        "status": "AVAILABLE",
        "scope": scope,
        "scope_digest": scope_digest,
        "draft_digest": revision.digest,
        "steps": steps,
        "scenarios": runs,
        "return_rehearsal": return_rehearsal,
    }


def build_workspace(
    scenario, *, readback=None, observation=None, quotation=None, intake=None, capacity=None,
    replication=None, replication_contract=None, replication_tenant=None,
    image_binding=None, image_index=None, observed_now=None,
):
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
    observability = None
    if any(item is not None for item in (observation, quotation, intake)) and observed_now is None:
        raise ContractError("An evidence evaluation time is required")
    if observation is not None:
        observability = compare_placement_observations(
            scenario, observation, expect_digest=forecast["scenario_digest"], now=observed_now,
        )
    pricing = None
    if quotation is not None:
        pricing = compare_placement_prices(
            scenario, quotation, expect_digest=forecast["scenario_digest"], now=observed_now,
        )
    if pricing and observability and pricing["workload_digest"] != observability["workload_digest"]:
        raise ContractError("Quoted and observed workloads differ")
    transition_capacity = None if capacity is None else compare_transition_capacity(
        scenario, capacity, expect_digest=forecast["scenario_digest"],
    )
    if pricing:
        blocked = {
            evidence["candidate_id"]
            for evidence, accepted in (
                (comparison, "MATCH_WITHIN_INPUT"), (observability, "NO_OBSERVED_REGRESSION"),
                (transition_capacity, "WITHIN_ESTIMATED_BUDGET"),
            )
            if evidence and evidence["status"] != accepted
        }
        pricing = price_after_review(pricing, blocked=blocked)
    handoff_intake = None if intake is None else build_placement_intake(
        scenario, intake, expect_digest=forecast["scenario_digest"], now=observed_now,
    )
    if replication is None and (replication_contract is not None or replication_tenant is not None):
        raise ContractError("A replication estimate is required with its service contract")
    replication_budget = None if replication is None else compare_replication_budget(
        scenario, replication, expect_digest=forecast["scenario_digest"],
        contract_document=replication_contract, expected_tenant=replication_tenant,
    )
    if (image_binding is None) != (image_index is None):
        raise ContractError("An image binding and raw image index must be provided together")
    artifact = None if image_binding is None else assess_image_fit(
        scenario, image_binding, image_index, expect_digest=forecast["scenario_digest"],
    )
    return {
        "schema_version": 1,
        "mode": "offline_placement_workspace",
        "forecast": forecast,
        "review": comparison,
        "observability": observability,
        "pricing": pricing,
        "intake": handoff_intake,
        "capacity": transition_capacity,
        "replication": replication_budget,
        "image": artifact,
        "rehearsals": [
            _rehearsal(
                placement, forecast, source,
                comparison if comparison and comparison["candidate_id"] == placement["id"] else None,
                observability if observability and observability["candidate_id"] == placement["id"] else None,
                transition_capacity if transition_capacity and transition_capacity["candidate_id"] == placement["id"] else None,
            )
            for placement in forecast["candidates"]
        ],
        "live_verified": False,
        "authorizes_execution": False,
    }
