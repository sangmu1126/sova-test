"""Replay hypothetical observations through the handoff state machine in memory."""

import json

from sova.domain.contracts import ContractError
from sova.domain.handoff_authority import (
    EffectOutcome,
    available_recoveries,
    complete_operation,
    start,
)


SCENARIOS = {
    "success": None,
    "activation-unknown": ("activate_target", EffectOutcome.EFFECT_UNKNOWN),
    "post-activation-breach": ("stabilize", EffectOutcome.CONTRACT_BREACH),
}


def rehearse_plan(revision, *, scenario):
    return rehearse_outcome(revision, scenario=scenario, injection=SCENARIOS[scenario])


def rehearse_outcome(revision, *, scenario, injection):
    """Evaluate a named local case, optionally stopping at one observed outcome."""
    operations = json.loads(revision.canonical)["operations"]
    if not operations:
        raise ContractError("Compiled plan has no operations")
    if injection and sum(op["kind"] == injection[0] for op in operations) != 1:
        raise ContractError("Scenario requires one matching operation")

    record = start(revision, plan_digest=revision.digest)
    initial_state = record.state.value
    trace = []
    for op in operations:
        injected = injection is not None and op["kind"] == injection[0]
        outcome = injection[1] if injected else EffectOutcome.EFFECT_CONFIRMED
        # These IDs are only transition inputs. No evidence envelopes are issued.
        assumed = frozenset() if injected else frozenset(op["required_evidence"])
        previous = record.state
        record = complete_operation(
            record,
            revision,
            operation_id=op["operation_id"],
            outcome=outcome,
            satisfied_evidence=assumed,
        )
        trace.append(
            {
                "operation_id": op["operation_id"],
                "kind": op["kind"],
                "simulated_outcome": outcome.value,
                "before": previous.value,
                "after": record.state.value,
                "epoch": record.epoch,
                "assumed_evidence_ids": sorted(assumed),
            }
        )
        if injected:
            break

    return {
        "schema_version": 1,
        "mode": "offline_rehearsal",
        "scenario": scenario,
        "compiled_digest": revision.digest,
        "initial_state": initial_state,
        "simulated_state": record.state.value,
        "recorded_owner_environment": record.owner_environment,
        "activation_possible": record.activation_possible,
        "remaining_operations": len(operations) - record.next_operation,
        "recovery_candidates": list(available_recoveries(record, revision)),
        "trace": trace,
        "live_verified": False,
        "authorizes_execution": False,
    }
