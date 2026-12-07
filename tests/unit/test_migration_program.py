from dataclasses import replace
from datetime import timedelta
from unittest.mock import Mock

import pytest

from sova.application.migration_readiness import MigrationReadinessService
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.evidence import EvidenceRecord, Gate, RevisionSet, VerificationResult
from sova.domain.migration_program import MigrationArea, six_area_program


@pytest.fixture
def program(scope, now):
    return six_area_program(
        scope,
        ResourceScope(scope.tenant_id, scope.application_id, "target", "target-unit"),
        RevisionSet(*("a" * 64, "b" * 64, "c" * 64, "d" * 64)),
        issued_at=now - timedelta(minutes=1),
        valid_until=now + timedelta(minutes=10),
    )


def records(program, now):
    return tuple(
        EvidenceRecord(
            f"e-{i}",
            r.obligation.obligation_id,
            r.obligation.scope,
            program.revisions,
            r.obligation.verifier_version,
            now - timedelta(seconds=1),
            now + timedelta(minutes=3),
            VerificationResult.PASS,
            f"artifact-{i}",
            "e" * 64,
        )
        for i, r in enumerate(program.requirements)
    )


def test_empty_evidence_blocks_all_six_areas(program, now):
    report = program.assess((), Gate.PREFLIGHT, now=now)
    assert len(report["areas"]) == 6
    assert sum(len(a["requirements"]) for a in report["areas"]) == 24
    assert not report["gate_accepted"] and not report["all_areas_verified"]
    assert not report["execution_authorized"]
    assert len(report["carry_forward"]) == 2


def test_early_gate_does_not_claim_full_migration(program, now):
    evidence = tuple(
        e for e in records(program, now) if e.obligation_id == "governance:ownership"
    )
    report = program.assess(evidence, Gate.REGISTRATION, now=now)
    assert report["gate_accepted"] and not report["all_areas_verified"]
    assert len(report["carry_forward"]) == 23


def test_complete_evidence_still_never_authorizes_execution(program, now):
    result = program.assess(records(program, now), Gate.POSTFLIGHT, now=now)
    assert result["gate_accepted"] and result["all_areas_verified"]
    assert result["execution_authorized"] is False


def test_new_unverified_exemption_does_not_fall_back_to_previous_pass(program, now):
    evidence = records(program, now)
    previous = evidence[0]
    excluded = replace(previous, evidence_id="exemption", observed_at=now,
                       result=VerificationResult.NOT_APPLICABLE, justification="not currently tested",
                       approved_by="claimed-approver")
    report = program.assess((*evidence, excluded), Gate.POSTFLIGHT, now=now)
    assert not report["gate_accepted"] and not report["all_areas_verified"]
    row = report["areas"][0]["requirements"][0]
    assert row["result"] == "unknown" and row["reason"] == "independent_exemption_unverified"
    assert row["evidence_id"] == "exemption"


@pytest.mark.parametrize(
    "field,value",
    [
        ("verifier_version", "configuration-only"),
        ("revisions", RevisionSet(*("f" * 64,) * 4)),
        ("valid_until", None),
        ("result", VerificationResult.FAIL),
    ],
)
def test_wrong_stale_or_failing_evidence_cannot_satisfy_program(
    program, now, field, value
):
    evidence = list(records(program, now))
    if field == "valid_until":
        value = now
    evidence[0] = replace(evidence[0], **{field: value})
    assert not program.assess(tuple(evidence), Gate.POSTFLIGHT, now=now)[
        "all_areas_verified"
    ]


def test_minimum_catalog_cannot_be_omitted_or_moved_to_later_gate(program):
    with pytest.raises(ContractError, match="minimum"):
        replace(program, requirements=program.requirements[1:])
    altered = replace(
        program.requirements[0],
        obligation=replace(
            program.requirements[0].obligation, due_gate=Gate.POSTFLIGHT
        ),
    )
    with pytest.raises(ContractError, match="minimum"):
        replace(program, requirements=(altered, *program.requirements[1:]))
    assert set(r.area for r in program.requirements) == set(MigrationArea)


def test_expired_program_and_cross_tenant_target_rejected(program, now):
    with pytest.raises(ContractError, match="expired"):
        program.assess((), Gate.REGISTRATION, now=now + timedelta(hours=1))
    with pytest.raises(ContractError, match="same application"):
        replace(program, target_scope=replace(program.target_scope, tenant_id="other"))


def test_authority_rejection_happens_before_readiness_success(program, now):
    authenticate = Mock(side_effect=ContractError("revoked issuer"))
    service = MigrationReadinessService(
        program_provider=lambda _: program,
        evidence_provider=lambda _: records(program, now),
        authorize=Mock(return_value=None),
        authenticate_program=Mock(return_value=None),
        authenticate_evidence=authenticate,
        clock=lambda: now,
    )
    with pytest.raises(ContractError, match="revoked"):
        service.assess("operator", program.source_scope, Gate.POSTFLIGHT)
    assert authenticate.call_count == 1


def test_source_access_does_not_authorize_reading_target_evidence(program, now):
    provider = Mock(return_value=())

    def authorize(actor, scope, action):
        if scope == program.target_scope:
            raise PermissionError("target denied")

    service = MigrationReadinessService(
        program_provider=lambda _: program,
        evidence_provider=provider,
        authorize=authorize,
        authenticate_program=Mock(return_value=None),
        authenticate_evidence=Mock(return_value=None),
        clock=lambda: now,
    )
    with pytest.raises(PermissionError):
        service.assess("operator", program.source_scope, Gate.PREFLIGHT)
    provider.assert_not_called()


@pytest.mark.parametrize("boundary", ["authorize", "authenticate_program", "authenticate_evidence"])
def test_explicit_denial_cannot_produce_a_positive_readiness_result(program, now, boundary):
    args = {name: Mock(return_value=name != boundary) for name in (
        "authorize", "authenticate_program", "authenticate_evidence",
    )}
    provider = Mock(return_value=records(program, now))
    service = MigrationReadinessService(program_provider=lambda _: program, evidence_provider=provider,
                                        clock=lambda: now, **args)
    with pytest.raises(ContractError, match="did not accept"):
        service.assess("operator", program.source_scope, Gate.POSTFLIGHT)
    assert provider.called == (boundary == "authenticate_evidence")


def test_readiness_rechecks_endpoint_permissions_and_discards_pre_program_evidence(program, now):
    older = tuple(replace(record, observed_at=program.issued_at - timedelta(seconds=1))
                  for record in records(program, now))
    authorize = Mock(return_value=True)
    service = MigrationReadinessService(program_provider=lambda _: program, evidence_provider=lambda _: older,
        authorize=authorize, authenticate_program=lambda value: value, authenticate_evidence=lambda value: value,
        clock=lambda: now)
    assert not service.assess("operator", program.source_scope, Gate.POSTFLIGHT)["gate_accepted"]
    assert authorize.call_count == 5
    authorize.side_effect = (True, True, True, True, False)
    with pytest.raises(ContractError, match="did not accept"):
        service.assess("operator", program.source_scope, Gate.POSTFLIGHT)
