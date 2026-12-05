"""Authenticate an independent observation before reading an issued recovery effect."""

from datetime import timedelta
from hashlib import sha256

from sova.adapters.ed25519_evidence import Ed25519EvidenceVerifier
from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.domain.contracts import ContractError, canonical_json, digest, identifier
from sova.domain.evidence import VerificationResult
from sova.domain.execution import QuiescenceProof, pending_digest
from sova.domain.plans import PlanPurpose
from sova.ports.plans import RecordNotFound


VERIFIER = "physical-recovery-settlement-v1"
MAX_AGE = timedelta(minutes=2)


def settlement_obligation(operation_id):
    return "recovery-settlement-" + sha256(identifier(operation_id).encode()).hexdigest()[:32]


class SignedPhysicalRecoverySettlement:
    """Use the DB clock and immutable scope to authenticate a short-lived proof."""

    def __init__(self, lifecycle, *, plan, scope, operation_id, issuer_id, public_key):
        self.lifecycle, self.plan, self.scope = lifecycle, plan, scope
        self.operation_id = identifier(operation_id)
        self.issuer_id, self.public_key = identifier(issuer_id), digest(public_key)
        if (plan.purpose != PlanPurpose.RECOVERY or scope.tenant_id != lifecycle.tenant_id
                or (scope.tenant_id, scope.application_id) != (plan.tenant_id, plan.application_id)):
            raise ContractError("Recovery settlement must be registered for the deployment scope")
        self.obligation = settlement_obligation(operation_id)
        self.envelopes = PostgresSignedEvidence(lifecycle.connect, tenant_id=scope.tenant_id)
        self.artifacts = PostgresEvidenceObservations(lifecycle.connect, tenant_id=scope.tenant_id)
        self.registry = PostgresVerifierRegistry(lifecycle.connect, tenant_id=scope.tenant_id,
                                                application_id=scope.application_id)

    def _resolve(self, issuer_id, key_id):
        current = self.registry.resolve(issuer_id, key_id)
        if current is None or issuer_id != self.issuer_id or current.public_key_hex != self.public_key:
            raise ContractError("Independent recovery verifier key does not match the deployment")
        return current

    def _read(self, tenant, app, operation, pending_hash):
        if (tenant, app, operation) != (self.scope.tenant_id, self.scope.application_id, self.operation_id):
            return None
        with self.lifecycle.transaction() as conn:
            row = conn.execute("""SELECT owner_id,epoch,valid_until,clock_timestamp()
                FROM sova_control.app_execution WHERE tenant_id=%s AND application_id=%s AND operation_id=%s""",
                (tenant, app, operation)).fetchone()
        if row is None or row[0] is None or row[2] is None or row[2] > row[3]:
            return None
        owner, epoch, expired_at, now = row
        try:
            envelope = self.envelopes.current_envelope(self.scope, obligation_id=self.obligation,
                                                       issuer_id=self.issuer_id)
        except RecordNotFound:
            return None
        record = envelope.evidence
        if (record.verifier_version != VERIFIER or record.revisions != self.plan.revisions
                or record.result != VerificationResult.PASS or not expired_at <= record.observed_at <= now):
            return None
        until = min(record.valid_until, record.observed_at + MAX_AGE)
        if now >= until:
            return None
        Ed25519EvidenceVerifier(self._resolve).verify(envelope, expected_record=record, now=now)
        artifact = self.artifacts.get(app, record.artifact_digest)
        expected = {"operation_id": operation, "owner_id": owner, "epoch": epoch,
                    "plan_digest": self.plan.fingerprint, "pending_effects_digest": pending_hash,
                    "previous_worker_stopped": True, "remote_requests_settled": True}
        if (artifact is None or artifact["obligation_id"] != self.obligation
                or canonical_json(artifact["observation"]) != canonical_json(expected)):
            return None
        return QuiescenceProof(tenant, app, operation, epoch, pending_hash,
                               record.artifact_digest, record.observed_at, until)

    def prove(self, lifecycle, tenant, app, operation, pending):
        if lifecycle is not self.lifecycle or not pending:
            return None
        return self._read(tenant, app, operation, pending_digest(pending))

    def authenticate(self, proof):
        if (not isinstance(proof, QuiescenceProof)
                or self._read(proof.tenant_id, proof.application_id, proof.operation_id,
                              proof.pending_effects_digest) != proof):
            raise ContractError("Independent recovery settlement proof is missing or stale")
