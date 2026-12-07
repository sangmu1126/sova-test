"""Recover current Harbor evidence from the independent signed evidence store."""

from sova.adapters.ed25519_evidence import Ed25519EvidenceVerifier
from sova.adapters.postgres_registrations import PostgresRegistrations
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.application.harbor_patch_admission import HarborPatchProof
from sova.domain.contracts import ContractError, ResourceScope, digest, identifier
from sova.domain.sandbox_artifacts import HarborPatchRegistration, artifact_obligations, harbor_registration_subject
from sova.domain.signed_evidence import EvidenceEnvelope
from sova.ports.plans import RecordNotFound


def registered_harbor_candidate(registrations, rehearsal_digest, scope):
    subject = harbor_registration_subject(rehearsal_digest, scope)
    if registrations.tenant_id != scope.tenant_id:
        raise ContractError("Requested Harbor registration belongs to another tenant")
    revision = registrations.current("harbor_patch", subject)
    return revision.value if revision is not None else None


class HarborEvidenceRegistry:
    def __init__(self, *, registration_for, current_envelope, resolve_trust, clock):
        if not all(callable(port) for port in (registration_for, current_envelope, resolve_trust, clock)):
            raise ContractError("Registered Harbor artifact and signed evidence ports required")
        self.registration_for = registration_for
        self.current_envelope = current_envelope
        self.verifier = Ed25519EvidenceVerifier(resolve_trust)
        self.clock = clock

    @classmethod
    def from_postgres(cls, connect, *, tenant_id, application_id, clock):
        application = identifier(application_id)
        registrations = PostgresRegistrations(connect, tenant_id=tenant_id)
        evidence = PostgresSignedEvidence(connect, tenant_id=tenant_id)
        trust = PostgresVerifierRegistry(connect, tenant_id=tenant_id, application_id=application)

        def read(rehearsal_digest, scope):
            if scope.application_id != application:
                raise ContractError("Harbor verification belongs to another application")
            return registered_harbor_candidate(registrations, rehearsal_digest, scope)

        return cls(registration_for=read, current_envelope=evidence.current_envelope,
                   resolve_trust=trust.resolve, clock=clock)

    def lookup(self, rehearsal_digest, scope):
        """Wrong, absent or withdrawn registrations cannot select earlier evidence."""
        digest(rehearsal_digest)
        if not isinstance(scope, ResourceScope):
            raise ContractError("Exact Harbor evidence scope required")
        registration = self.registration_for(rehearsal_digest, scope)
        if registration is None:
            return None
        if (not isinstance(registration, HarborPatchRegistration)
                or (registration.rehearsal_digest, registration.sandbox.scope) != (rehearsal_digest, scope)):
            raise ContractError("Harbor registration differs from the requested patch and target")
        if not registration.active:
            return None
        issuers = dict(registration.issuers)
        evidence = []
        for test in artifact_obligations(registration.sandbox):
            issuer = issuers[test.verifier_version]
            try:
                envelope = self.current_envelope(scope, obligation_id=test.obligation_id, issuer_id=issuer)
            except RecordNotFound:
                return None
            if not isinstance(envelope, EvidenceEnvelope):
                raise ContractError("Typed signed Harbor evidence required")
            record = envelope.evidence
            if (record.scope, record.obligation_id, record.verifier_version, envelope.issuer_id) != (
                scope, test.obligation_id, test.verifier_version, issuer,
            ):
                raise ContractError("Current Harbor evidence differs from its registered producer channel")
            evidence.append(self.verifier.verify(envelope, expected_record=record, now=self.clock()))
        if self.registration_for(rehearsal_digest, scope) != registration:
            return None
        return HarborPatchProof(registration.sandbox, registration.artifact, tuple(evidence), registration.environment_digest)
