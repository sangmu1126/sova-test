from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from qualification_fixture_clock import observed_database_time
from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
from sova.adapters.postgres_effects import PostgresEffectJournal
from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations
from sova.adapters.postgres_execution import PostgresExecutionOwnership
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.application.execution_recovery import ExecutionRecovery
from sova.domain.contracts import ContractError, EffectStatus
from sova.domain.evidence import EvidenceRecord, VerificationResult
from sova.domain.execution import ExecutionMode, pending_digest
from sova.domain.operations import OperationRequest
from sova.domain.plans import PlanPurpose
from sova.domain.signed_evidence import VerifierTrust
from sova.domain.verifier_registry import VerifierTrustChange
from sova.service.physical_recovery_settlement import VERIFIER, SignedPhysicalRecoverySettlement


pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls]


def test_only_current_independent_proof_reconciles_a_pending_physical_recovery(postgres_bundle):
    repo, original, approval, _, obligation = postgres_bundle

    def clock():
        return observed_database_time(repo.connect)

    plan = replace(original, plan_id="recovery", purpose=PlanPurpose.RECOVERY,
                   origin_plan_digest=original.fingerprint, reason="Test the signed settlement boundary")
    repo.save_plan(plan)
    repo.save_approval(plan.application_id, plan.plan_id, "independent-approval",
                       replace(approval, plan_digest=plan.fingerprint, purpose=plan.purpose))
    tenant, app, op = plan.tenant_id, plan.application_id, "physical-recovery"
    operations = PostgresOperationRepository(repo)
    operations.submit(OperationRequest(tenant, app, op, plan.plan_id, plan.fingerprint,
                                       "independent-approval", 1, "oncall", "recovery-scope"))
    ownership = PostgresExecutionOwnership(repo)
    prior = ownership.acquire(app, op, "prior-process", lease_seconds=90)
    command = plan.command(plan.steps[0].step_id, operation_id=op, epoch=prior.epoch)
    journal = PostgresEffectJournal(ownership, prior)
    prepared = journal.reserve(command)
    flying = journal.transition(command, prepared.revision, prepared.status, EffectStatus.IN_FLIGHT)
    journal.transition(command, flying.revision, flying.status, EffectStatus.UNKNOWN)
    pending = (command.fingerprint,)

    scope = obligation.scope
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="settlement-observer", key_id="pinned")
    forged = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id=signer.issuer_id, key_id="other-key")
    rotation = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id=signer.issuer_id, key_id="new-pinned")
    registry = PostgresVerifierRegistry(repo.connect, tenant_id=tenant, application_id=app)
    envelopes = PostgresSignedEvidence(repo.connect, tenant_id=tenant)
    artifacts = PostgresEvidenceObservations(repo.connect, tenant_id=tenant)

    def verifier(pinned_key=signer):
        return SignedPhysicalRecoverySettlement(repo, plan=plan, scope=scope, operation_id=op,
            issuer_id=pinned_key.issuer_id, public_key=pinned_key.public_key_hex)

    def publish_key(key, revision=1, *, revoked=False):
        at = clock()
        trust = VerifierTrust(key.issuer_id, key.key_id, key.public_key_hex, (scope,), (VERIFIER,),
                              at - timedelta(minutes=1), plan.valid_until, revoked=revoked)
        registry.publish(VerifierTrustChange(tenant, app, revision, trust, "key-requester", "key-approver",
                                              "Recovery-only independent verifier", at, plan.valid_until))

    def evidence(*, key=signer, changes=None):
        at = clock()
        facts = {"operation_id": op, "owner_id": prior.owner_id, "epoch": prior.epoch,
                 "plan_digest": plan.fingerprint, "pending_effects_digest": pending_digest(pending),
                 "previous_worker_stopped": True, "remote_requests_settled": True} | (changes or {})
        oid = verifier().obligation
        artifact = artifacts.record(app, oid, facts)
        record = EvidenceRecord(uuid4().hex, oid, scope, plan.revisions, VERIFIER, at,
                                plan.valid_until, VerificationResult.PASS, "operator-settlement", artifact)
        envelopes.save_envelope(key.sign(record, issued_at=at))

    publish_key(signer)
    publish_key(forged)
    check = verifier()
    evidence()
    assert check.prove(repo, tenant, app, op, pending) is None  # even signed evidence cannot replace a live owner
    with repo.transaction() as conn:
        conn.execute("UPDATE sova_control.app_execution SET valid_until=clock_timestamp() WHERE application_id=%s", (app,))
    assert check.prove(repo, tenant, app, op, pending) is None  # evidence predates the recorded expiry
    for wrong in ({"owner_id": "someone-else"}, {"epoch": prior.epoch + 1}, {"operation_id": "other-operation"},
                  {"previous_worker_stopped": 1}, {"remote_requests_settled": False}, {"plan_digest": "b" * 64}):
        evidence(changes=wrong)
        assert check.prove(repo, tenant, app, op, pending) is None
    evidence(key=forged)
    with pytest.raises(ContractError, match="verifier key"):
        check.prove(repo, tenant, app, op, pending)
    evidence()
    assert check.prove(repo, tenant, app, op, ("1" * 64,)) is None
    assert check.prove(repo, tenant, app, "another-plan", pending) is None
    proof = check.prove(repo, tenant, app, op, pending)
    assert proof and proof.source_epoch == prior.epoch
    publish_key(signer, 2, revoked=True)
    with pytest.raises(ContractError, match="revoked|trust"):
        verifier().authenticate(proof)
    publish_key(rotation)
    evidence(key=rotation)
    proof = verifier(rotation).prove(repo, tenant, app, op, pending)
    replacement = verifier(rotation)  # no process-local proof cache is necessary
    restored = ExecutionRecovery(ownership, authenticate_proof=replacement.authenticate).acquire(proof, "replacement")
    assert restored.mode == ExecutionMode.RECONCILE and restored.epoch > prior.epoch
    with pytest.raises(ContractError, match="stale"):
        replacement.authenticate(proof)
