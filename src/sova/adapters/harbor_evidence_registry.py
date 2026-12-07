"""Recover current Harbor evidence from the independent signed evidence store."""

from dataclasses import dataclass

from sova.adapters.ed25519_evidence import Ed25519EvidenceVerifier
from sova.application.harbor_patch_admission import HarborPatchProof
from sova.domain.contracts import ContractError, ResourceScope, digest, identifier
from sova.domain.sandbox import SandboxRequest
from sova.domain.sandbox_artifacts import SandboxArtifact, artifact_obligations
from sova.domain.signed_evidence import EvidenceEnvelope
from sova.ports.plans import RecordNotFound


@dataclass(frozen=True, slots=True)
class HarborPatchRegistration:
    rehearsal_digest: str
    sandbox: SandboxRequest
    artifact: SandboxArtifact
    environment_digest: str
    issuers: tuple[tuple[str, str], ...]

    def __post_init__(self):
        digest(self.rehearsal_digest)
        digest(self.environment_digest)
        if not isinstance(self.sandbox, SandboxRequest) or not isinstance(self.artifact, SandboxArtifact):
            raise ContractError("Registered sandbox request and artifact required")
        if self.artifact.request_digest != self.sandbox.fingerprint:
            raise ContractError("Registered Harbor artifact does not bind its request")
        expected = {test.verifier_version for test in artifact_obligations(self.sandbox)}
        if (type(self.issuers) is not tuple or len(self.issuers) != len(expected)
                or any(type(item) is not tuple or len(item) != 2 for item in self.issuers)):
            raise ContractError("Each Harbor verification method needs a registered issuer")
        if {identifier(method) for method, _ in self.issuers} != expected:
            raise ContractError("Harbor verification methods differ")
        for _, issuer in self.issuers:
            identifier(issuer)


class HarborEvidenceRegistry:
    def __init__(self, *, registration_for, current_envelope, resolve_trust, clock):
        if not all(callable(port) for port in (registration_for, current_envelope, resolve_trust, clock)):
            raise ContractError("Registered Harbor artifact and signed evidence ports required")
        self.registration_for = registration_for
        self.current_envelope = current_envelope
        self.verifier = Ed25519EvidenceVerifier(resolve_trust)
        self.clock = clock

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
