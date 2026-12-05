"""Register a distinct test verifier for a held restore, and sign observations."""

from datetime import timedelta
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.application.handoff_coordinator import AUTHORITY_RECOVERY_VERIFIER, rollback_recovery_obligation
from sova.domain.evidence import EvidenceRecord, VerificationResult
from sova.domain.handoff_authority import EffectOutcome
from sova.domain.signed_evidence import VerifierTrust
from sova.domain.verifier_registry import VerifierTrustChange


def register_restore_observer(coordinator, connect, held, plan):
    tenant, app = held.tenant_id, held.application_id
    started = coordinator.store.rollback_hold_started(held)
    registrar = PostgresVerifierRegistry(connect, tenant_id=tenant, application_id=app)
    evidence = PostgresSignedEvidence(connect, tenant_id=tenant)
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="restore-observer", key_id="k1")
    scope = rollback_recovery_obligation(held, EffectOutcome.EFFECT_CONFIRMED).scope
    valid_from, valid_until = started - timedelta(minutes=1), started + timedelta(minutes=5)
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (scope,),
                          (AUTHORITY_RECOVERY_VERIFIER,), valid_from, valid_until)
    registrar.publish(VerifierTrustChange(tenant, app, 1, trust, "restore-requester", "restore-approver",
                                          "Scope the independent restore observer", valid_from, valid_until))
    assert coordinator.evidence.issuers.setdefault(AUTHORITY_RECOVERY_VERIFIER, signer.issuer_id) == signer.issuer_id

    def attest(outcome, *, observed_at=None):
        obligation = rollback_recovery_obligation(held, outcome)
        if observed_at is None:
            with connect() as conn:
                observed_at, = conn.execute("SELECT clock_timestamp()").fetchone()
        reading = EvidenceRecord("restore-settlement-" + uuid4().hex, obligation.obligation_id, obligation.scope,
                                 plan.revisions, obligation.verifier_version, observed_at, valid_until,
                                 VerificationResult.PASS, "read-only-settlement", "a" * 64)
        evidence.save_envelope(signer.sign(reading, issued_at=observed_at))

    return attest
