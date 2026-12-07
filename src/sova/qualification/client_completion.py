"""Produce verifier input from observed application results and the effect ledger."""

from datetime import timedelta
from hashlib import sha256
import json
from math import ceil

from sova.domain.contracts import ContractError, EffectRecord, EffectStatus, digest
from sova.domain.evidence import VerificationResult
from sova.domain.migration_program import MigrationProgramReference, _within_client_completion_budget
from sova.domain.plans import LifecyclePlan
from sova.qualification.requests import receipt_matches, reconcile


def build_completion_report(*, reference, plan, workload_profile_digest, scheduled,
                            journal, database_readback, authority_effects, availability):
    """Join a closed offered workload and independent DB snapshot to real cutover.

    The caller collects the three current readbacks from the scoped effect
    ledger. A registered verifier authenticates those inputs and signs the
    artifact separately. The private report is kept outside the public API.
    """
    if (not isinstance(reference, MigrationProgramReference) or not isinstance(plan, LifecyclePlan)
            or type(scheduled) is not int
            or not 1 <= scheduled <= 10000):
        raise ContractError("A registered bounded migration workload is required")
    digest(workload_profile_digest)
    scope = journal["scope"]
    if (scope["tenant_id"], scope["run_id"], scope["profile_digest"]) != (
            plan.tenant_id, reference.run_id, workload_profile_digest):
        raise ContractError("The client journal belongs to another run or workload profile")

    if (type(authority_effects) is not tuple or len(authority_effects) != 3
            or any(not isinstance(effect, EffectRecord) or effect.status != EffectStatus.APPLIED
                   for effect in authority_effects)):
        raise ContractError("Three confirmed handoff observations are required")
    pause, activate, cutover = authority_effects
    expected = [(step.action, step.step_id, step.scope) for step in plan.steps
                if step.action in ("pause_admission", "activate_target", "commit_route")]
    if (len(expected) != 3 or cutover.command.step_id != reference.cutover_operation_id
            or [(effect.command.action, effect.command.step_id, effect.command.scope)
                for effect in authority_effects] != expected
            or any((effect.command.operation_id, effect.command.plan_digest) != (plan.plan_id, plan.fingerprint)
                   for effect in authority_effects)):
        raise ContractError("The handoff observations do not match the referenced cutover")
    stopped_at, opened_at, routed_at = (effect.observation.observed_at for effect in authority_effects)
    if not stopped_at <= opened_at <= routed_at:
        raise ContractError("Handoff observations are out of order")
    pause_ms = ceil((opened_at - stopped_at) / timedelta(milliseconds=1))

    if (len(journal["requests"]) > scheduled or len(journal["attempts"]) > scheduled * 20
            or len(journal["outcomes"]) > scheduled * 20 or len(database_readback["orders"]) > scheduled * 2):
        raise ContractError("Client and database observations exceed the registered workload")
    measured = reconcile(journal, database_readback)
    outcomes = {entry["attempt_id"]: entry for entry in journal["outcomes"]}
    first = {}
    for attempt in journal["attempts"]:
        if attempt["kind"] == "submit":
            first.setdefault(attempt["request_id"], attempt)
    first_accepted = 0
    for request in journal["requests"]:
        attempt = first.get(request["request_id"])
        outcome = outcomes.get(attempt["attempt_id"]) if attempt else None
        if (outcome is not None and outcome["status"] in (200, 201) and outcome["error"] is None
                and receipt_matches(outcome["receipt"], request)):
            first_accepted += 1
    confirmed = measured["counts"]["confirmed_requests"]
    total_times = [row["total_completion_ms"] for row in measured["requests"]]
    entirely_measured = len(total_times) == scheduled and all(value is not None for value in total_times)
    # Raw journal and SELECT stay with the independent verifier. The artifact
    # carries a digest of these exact records and aggregate counters only.
    report = {
        "version": 1, "reference": reference.document, "plan_sha256": plan.fingerprint,
        "scheduler_expected_requests": scheduled, "journal": journal, "database_readback": database_readback,
        "handoff": [{"command_sha256": effect.command.fingerprint, "observed_at": effect.observation.observed_at.isoformat()}
                    for effect in authority_effects],
    }
    private_report = json.dumps(report, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False).encode()
    evidence = {
        "method": "reconciled_client_receipts_v1",
        "report_sha256": sha256(private_report).hexdigest(),
        "latency_budget_ref": availability["latency_budget_ref"],
        "scheduled": scheduled, "first_attempt_accepted": first_accepted,
        "client_confirmed": confirmed, "database_reconciled": confirmed,
        "maximum_completion_ms": ceil(max(total_times)) if entirely_measured else None,
        "write_admission_pause_ms": pause_ms,
    }
    if not database_readback["complete"] or not entirely_measured:
        return {"report_sha256": evidence["report_sha256"]}, VerificationResult.UNKNOWN, private_report
    passed = measured["data_integrity"] == "SATISFIED" and _within_client_completion_budget(evidence, availability)
    if not passed:
        return {"report_sha256": evidence["report_sha256"]}, VerificationResult.FAIL, private_report
    return evidence, VerificationResult.PASS, private_report
