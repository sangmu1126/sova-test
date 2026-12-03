"""A placement becomes scoped requirements without passing an operational gate."""

from dataclasses import replace
from datetime import datetime, timedelta
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner, Ed25519EvidenceVerifier
from sova.application.migration_phases import MigrationPhase, PhaseAction, compile_migration_phase
from sova.application.plans import ApprovedPlanExecutor
from sova.application.platform_intake import PlacementIntakeApprovalCheck, build_placement_intake
from sova.application.stored_migration_phases import StoredMigrationPhaseExecutor
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.evidence import EvidenceRecord, Gate, RevisionSet, VerificationResult
from sova.domain.migration_program import six_area_program
from sova.domain.plans import PlanApproval, PlanStep
from sova.domain.signed_evidence import VerifierTrust
from sova.interfaces.cli import main
from sova.ports.plans import StoredApproval


EXAMPLES = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = EXAMPLES / "order-summary-forecast.json"
BINDING = EXAMPLES / "order-summary-intake.json"
AS_OF = "2026-12-04T01:03:00+09:00"


@pytest.fixture
def inputs():
    return json.loads(SCENARIO.read_text()), json.loads(BINDING.read_text())


def intake(inputs, *, as_of=AS_OF):
    scenario, binding = inputs
    return build_placement_intake(
        scenario, binding, expect_digest=binding["scenario_digest"], now=datetime.fromisoformat(as_of),
    )


def test_cli_builds_six_area_obligations_and_accepts_no_unsigned_placeholder_evidence(capsys):
    digest = json.loads(BINDING.read_text())["scenario_digest"]
    assert main([
        "platform-intake", str(SCENARIO), str(BINDING),
        "--expect-digest", digest, "--as-of", AS_OF,
    ]) == 0
    report = json.loads(capsys.readouterr().out)
    unit = report["units"][0]
    assert unit["source_scope"]["environment_id"] == "aws-kr-scenario"
    assert unit["target_scope"]["environment_id"] == "rke2-kr-scenario"
    assert report["gate_accepted"] is report["live_verified"] is report["authorizes_execution"] is False
    assert len(unit["requirements"]) == 6
    requirements = [row for area in unit["requirements"] for row in area["requirements"]]
    assert len(requirements) == 24
    assert all(row["result"] == "unknown" and row["evidence_id"] is None and row["verifier"] for row in requirements)


def test_hybrid_retains_write_boundaries_instead_of_assuming_per_unit_independence(inputs):
    _, binding = inputs
    binding["candidate_id"] = "hybrid-azure-onprem"
    base = binding["units"][0]
    storage_members = ["database", "objects", "ai"]
    binding["units"] = [
        dict(base, id="data", members=storage_members, source_resource="db-origin", target_resource="db-rke2"),
        dict(base, id="app", members=[name for name in base["members"] if name not in storage_members],
             source_resource="app-origin", target_resource="app-azure"),
    ]
    report = intake(inputs)
    assert report["placement_status"] == "NEEDS_EVIDENCE"
    assert report["units"][0]["target_scope"]["environment_id"] == "azure-kr-scenario"
    assert report["units"][1]["target_scope"]["environment_id"] == "rke2-kr-scenario"
    assert report["unsettled_write_boundaries"] == [
        {"dependency": edge, "writer_unit": "app", "storage_unit": "data"}
        for edge in ("api-db", "api-objects", "worker-db")
    ]


def test_scope_and_configuration_changes_change_the_intake_program_digest(inputs):
    original = intake(inputs)["units"][0]["program_digest"]
    inputs[1]["units"][0]["revisions"]["environment"] = "9" * 64
    assert intake(inputs)["units"][0]["program_digest"] != original
    inputs[1]["units"][0]["members"].pop()
    with pytest.raises(ContractError, match="partition"):
        intake(inputs)


def test_cannot_submit_results_in_a_binding_or_reuse_it_after_expiry(inputs):
    with pytest.raises(ContractError, match="expired"):
        intake(inputs, as_of="2026-12-04T02:00:00+09:00")
    inputs[1]["evidence"] = ["PASS"]
    with pytest.raises(ContractError, match="fields do not match"):
        intake(inputs)


def _approval_check(inputs, case):
    report = intake(inputs)
    unit = report["units"][0]
    source, target = (ResourceScope(**unit[key]) for key in ("source_scope", "target_scope"))
    clock = datetime.fromisoformat(AS_OF)
    program = six_area_program(
        source, target, RevisionSet(**unit["revisions"]),
        issued_at=datetime.fromisoformat(report["issued_at"]),
        valid_until=datetime.fromisoformat(report["valid_until"]),
    )
    if case == "wrong_program":
        program = replace(program, revisions=replace(program.revisions, policy="a" * 64))
    registry = (PhaseAction("route", "set_ingress", MigrationPhase.CUTOVER),)
    phase = compile_migration_phase(
        program, MigrationPhase.CUTOVER, plan_id="cutover", created_by="planner",
        steps=(PlanStep("entry", target, "route", "set_ingress", "{}", "revision"),),
        action_registry=registry, valid_until=program.valid_until,
    )
    approval = PlanApproval(phase.plan.fingerprint, "approver", phase.plan.purpose, phase.plan.valid_until)
    saved = StoredApproval("approval", "cutover", approval, 1, case == "revoked_approval")
    repository = SimpleNamespace(
        tenant_id=target.tenant_id,
        lifecycle=SimpleNamespace(get_plan=lambda *_: phase.plan, get_approval=lambda *_: saved),
        get_binding=lambda *_, **__: phase,
    )
    due = phase.required_obligations(phase.plan)
    signed_by = Ed25519EvidenceSigner(
        Ed25519PrivateKey.generate(), issuer_id="independent-checker", key_id="intake-test",
    )
    trust = VerifierTrust(
        signed_by.issuer_id, signed_by.key_id, signed_by.public_key_hex,
        (target,), tuple(sorted({row.verifier_version for row in due})),
        clock - timedelta(minutes=1), clock + timedelta(minutes=5),
    )
    verifier = Ed25519EvidenceVerifier(lambda *_: trust)
    records = tuple(
        EvidenceRecord(
            f"trial-{i}", row.obligation_id, row.scope, program.revisions, row.verifier_version,
            clock - timedelta(seconds=1), clock + timedelta(minutes=1), VerificationResult.PASS,
            f"artifact-{i}", "e" * 64,
        )
        for i, row in enumerate(due)
    )
    envelopes = {r.evidence_id: signed_by.sign(r, issued_at=clock) for r in records}
    if case == "tampered_signature":
        first = records[0]
        envelopes[first.evidence_id] = replace(envelopes[first.evidence_id], signature_hex="0" * 128)
    if case == "missing_evidence":
        records = records[1:]
    effects = Mock()
    phases = StoredMigrationPhaseExecutor(
        repository,
        ApprovedPlanExecutor(
            effects, required_obligations=lambda _: tuple(row for row in due if row.due_gate == Gate.REGISTRATION),
            authenticate_approval=lambda plan, item: item == saved.approval and plan == phase.plan,
            authenticate_evidence=lambda row: verifier.verify(
                envelopes[row.evidence_id], expected_record=row, now=clock,
            ),
            clock=lambda: clock,
        ),
        action_registry_provider=lambda *_: registry,
        authenticate_registry=lambda entries: entries == registry,
        authenticate_program=lambda item: item == program,
    )
    provider = Mock(return_value=records)
    checker = PlacementIntakeApprovalCheck(
        phases=phases, authorize=lambda _, scope, __: not (case == "denied_target" and scope == target),
        authenticate_intake=lambda scope, plan_id, unit_id, digest: (
            case != "unregistered_intake" and (scope, plan_id, unit_id, digest)
            == (target, phase.plan.plan_id, unit["id"], report["binding_digest"])
        ),
        evidence_provider=provider, clock=lambda: clock,
    )
    return checker, provider, effects, unit


def test_intake_gate_reads_registered_plan_and_verifies_real_ed25519_evidence(inputs):
    checker, provider, effects, unit = _approval_check(inputs, "valid")
    report = checker.check(
        "operator", *inputs, scenario_digest=inputs[1]["scenario_digest"], unit_id=unit["id"],
        plan_id="cutover", approval_id="approval",
    )
    assert report["checked_gate"] == "PREFLIGHT"
    assert report["program_digest"] == unit["program_digest"]
    assert report["gate_accepted"] and not report["authorizes_execution"]
    provider.assert_called_once_with(ResourceScope(**unit["target_scope"]), unit["program_digest"])
    assert not effects.mock_calls


@pytest.mark.parametrize(("case", "reason"), [
    ("wrong_program", "different intake program"),
    ("tampered_signature", "signature"),
    ("missing_evidence", "verification has not passed"),
    ("revoked_approval", "revoked"),
    ("denied_target", "boundary did not accept"),
    ("unregistered_intake", "boundary did not accept"),
])
def test_intake_gate_rejects_untrusted_or_mismatched_inputs(inputs, case, reason):
    checker, provider, effects, unit = _approval_check(inputs, case)
    with pytest.raises(ContractError, match=reason):
        checker.check(
            "operator", *inputs, scenario_digest=inputs[1]["scenario_digest"], unit_id=unit["id"],
            plan_id="cutover", approval_id="approval",
        )
    if case in {"denied_target", "unregistered_intake"}:
        provider.assert_not_called()
    assert not effects.mock_calls
