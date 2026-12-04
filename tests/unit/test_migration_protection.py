"""The migration worker consumes independent, signed protection observations."""

from dataclasses import replace
from datetime import timedelta

from contract_world import build_world, profiles
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
from sova_security.domain.protection_parity import (
    Availability, ProtectionEndpoint, ProtectionPolicy, ProtectionRequirement,
)
from sova_security.domain.protection_profiles import production_protection_profile

from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
from sova.application.migration_protection import MigrationProtection
from sova.application.service_contracts import example_service_contract
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.evidence import EvidenceRecord, VerificationResult
from sova.domain.plan_compiler import compile_revision
from sova.domain.service_contracts import ServiceContract
from sova.domain.signed_evidence import VerifierTrust
from sova.service.control_plane import Settings


@pytest.fixture
def guard_case(now):
    contract = example_service_contract()
    source, target = profiles()
    baseline = production_protection_profile()
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="independent", key_id="k1")

    def endpoint(environment, objective):
        return ProtectionEndpoint(
            ResourceScope(contract.tenant_id, contract.service_id, environment.profile_id,
                          f"{environment.profile_id}.{objective.objective_id}"),
            str(environment.provider), "conditional-access", Availability.AVAILABLE,
            Availability.AVAILABLE, "a" * 64, "b" * 64, environment.fingerprint,
            objective.accepted_verifiers[0],
        )

    policy = ProtectionPolicy(
        contract.tenant_id, contract.service_id, 1,
        tuple(ProtectionRequirement(o.objective_id, o.family, o.objective_id,
                                    endpoint(source, o), endpoint(target, o))
              for o in baseline.objectives),
        now - timedelta(minutes=2), now + timedelta(minutes=5), baseline.fingerprint,
    )
    active = [policy]
    policy_reads = []
    document = {
        "tenant_id": contract.tenant_id, "service_id": contract.service_id,
        "environments": {"source": source.profile_id, "target": target.profile_id},
        "inputs": {"protection_policy_digest": policy.fingerprint,
                   "source_profile_digest": source.fingerprint, "target_profile_digest": target.fingerprint},
    }
    records = {}
    for row in policy.requirements:
        for side in ("source", "target"):
            obligation = row.obligation(side)
            evidence = EvidenceRecord(
                obligation.obligation_id, obligation.obligation_id, obligation.scope,
                getattr(row, side).revisions(policy.fingerprint), obligation.verifier_version,
                now - timedelta(seconds=10), now + timedelta(minutes=2), VerificationResult.PASS,
                "current-observation", "c" * 64,
            )
            records[(obligation.scope, obligation.obligation_id)] = signer.sign(evidence, issued_at=now)
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex,
                          tuple(scope for scope, _ in records),
                          tuple(sorted({value.evidence.verifier_version for value in records.values()})),
                          now - timedelta(minutes=5), now + timedelta(minutes=5))
    trusts = {(trust.issuer_id, trust.key_id): trust}

    def latest(application_id):
        assert application_id == contract.service_id
        policy_reads.append(application_id)
        return active[0]

    def current(scope, *, obligation_id, issuer_id):
        assert issuer_id == signer.issuer_id
        return records[(scope, obligation_id)]

    guard = MigrationProtection(latest_policy=latest, current_envelope=current,
                                resolve_trust=lambda issuer, key: trusts[(issuer, key)],
                                issuer=signer.issuer_id, clock=lambda: now)
    return guard, document, active, records, trusts, policy_reads


def test_approved_policy_accepts_every_signed_objective_on_both_sides(guard_case):
    guard, document, _, records, _, reads = guard_case
    assert len(records) == 14
    guard(document)
    assert len(reads) == 2


@pytest.mark.parametrize("problem", ("missing", "forged", "revoked", "policy", "environment", "unpinned"))
def test_unverified_protection_prevents_dispatch(guard_case, problem):
    guard, document, active, records, trusts, _ = guard_case
    key = next(iter(records))
    if problem == "missing":
        del records[key]
    elif problem == "forged":
        records[key] = replace(records[key], signature_hex="0" * 128)
    elif problem == "revoked":
        trusts.clear()
    elif problem == "policy":
        active[0] = replace(active[0], revision=2)
    elif problem == "environment":
        document["environments"]["target"] = "different-environment"
    else:
        del document["inputs"]["protection_policy_digest"]
    with pytest.raises(ContractError, match="protection|Protection"):
        guard(document)


@pytest.mark.parametrize("reverse", (False, True))
def test_compiler_pins_only_the_policy_for_the_exact_direction(now, reverse):
    source, target = profiles()
    document = example_service_contract().document
    document["spec"]["security"]["protection_policies"] = [{
        "source_environment": source.profile_id,
        "target_environment": target.profile_id,
        "policy_sha256": "a" * 64,
    }]
    contract = ServiceContract.from_document(document)
    world = build_world(now, contract=contract, reverse=reverse)
    for name in ("contract", "snapshot", "qualification"):
        world["sign"](world[name])
    revision, report = compile_revision(
        contract, world["snapshot"], requested_nodes=("api-a", "api-b", "database"),
        expected_tenant=contract.tenant_id, source=world["source"], target=world["target"],
        manifest=world["manifest"], qualification=world["qualification"], rows=2000,
        authenticate=world["auth"], clock=lambda: now,
    )
    if reverse:
        assert revision is None
        assert "DIRECTIONAL_PROTECTION_POLICY_REQUIRED" in [b["code"] for b in report["blockers"]]
    else:
        assert revision is not None
        assert report["plan"]["inputs"]["protection_policy_digest"] == "a" * 64


def test_worker_and_protection_signer_must_differ():
    with pytest.raises(ContractError, match="independent"):
        Settings("verifier", "test", "worker", None, protection_evidence_issuer="worker")
