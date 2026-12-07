"""Use a Harbor-qualified image in the existing approved patch workflow."""

from dataclasses import dataclass, replace

from sova.application.sandbox_admission import SandboxArtifactAdmission
from sova.domain.contracts import ContractError, digest, utc
from sova.domain.evidence import EvidenceRecord
from sova.domain.sandbox import SandboxRequest
from sova.domain.sandbox_artifacts import SandboxArtifact
from sova_security.application.remediation import RehearsalAdmissionService
from sova_security.domain.remediation import RehearsalReceipt, RehearsalRequest


@dataclass(frozen=True, slots=True)
class HarborPatchProof:
    sandbox: SandboxRequest
    artifact: SandboxArtifact
    evidence: tuple[EvidenceRecord, ...]
    environment_digest: str

    def __post_init__(self):
        if (not isinstance(self.sandbox, SandboxRequest) or not isinstance(self.artifact, SandboxArtifact)
                or type(self.evidence) is not tuple or not 1 <= len(self.evidence) <= 16
                or any(not isinstance(item, EvidenceRecord) for item in self.evidence)
                or len({item.evidence_id for item in self.evidence}) != len(self.evidence)):
            raise ContractError("Bounded and uniquely identified Harbor proof required")
        digest(self.environment_digest)


class HarborPatchAdmission:
    def __init__(self, *, sandbox, rehearsal, registered_proof, clock):
        if (not isinstance(sandbox, SandboxArtifactAdmission) or not isinstance(rehearsal, RehearsalAdmissionService)
                or not callable(registered_proof) or not callable(clock)):
            raise ContractError("Existing authenticated admission services and proof registry required")
        self.sandbox, self.rehearsal = sandbox, rehearsal
        self.registered_proof, self.clock = registered_proof, clock

    def verify(self, actor, *, request, receipt):
        """The patch guard still checks approvals, holds and current execution authority."""
        if not isinstance(request, RehearsalRequest) or not isinstance(receipt, RehearsalReceipt):
            raise ContractError("Typed remediation request and rehearsal receipt required")
        opened = utc(self.clock())
        decision = self.rehearsal.verify(actor, request=request, receipt=receipt)
        if not decision.allowed:
            return decision
        expiry = decision.valid_until
        bindings = {}
        for tested in receipt.artifacts:
            proof = self.registered_proof(request.fingerprint, tested.scope)
            if not isinstance(proof, HarborPatchProof):
                raise ContractError("Current Harbor proof is required for every tested target")
            sandbox, artifact = proof.sandbox, proof.artifact
            if ((sandbox.scope, sandbox.source_digest, sandbox.tests_digest,
                 sandbox.agent_image.rsplit("@sha256:", 1)[1], sandbox.verifier_image.rsplit("@sha256:", 1)[1],
                 artifact.patch_digest, artifact.image_digest, artifact.fingerprint) !=
                (tested.scope, request.proposal.base_source_digest, request.profile.test_bundle_digest,
                 request.profile.runner_image_digest, request.profile.verifier_image_digest,
                 request.proposal.patch_artifact_digest, tested.image_digest, tested.provenance_digest)
                    or sandbox.timeout_seconds > request.profile.max_seconds
                    or artifact.created_at > receipt.issued_at):
                raise ContractError("Harbor result does not bind the exact tested patch, image and rehearsal profile")
            check = self.sandbox.assess(actor, sandbox, artifact, proof.evidence,
                                        policy_digest=request.proposal.policy_digest,
                                        environment_digest=proof.environment_digest)
            if check["eligible_for_approval"] is not True:
                raise ContractError("Harbor eligibility must be independently verified before patch admission")
            accepted_ids = {row["evidence_id"] for row in check["results"]}
            expiry = min(expiry, artifact.valid_until, *(item.valid_until for item in proof.evidence
                                                         if item.evidence_id in accepted_ids))
            bindings[tested.scope] = proof
        if any(self.registered_proof(request.fingerprint, scope) != proof for scope, proof in bindings.items()):
            raise ContractError("Harbor proof was revoked or replaced during admission")
        if not opened <= utc(self.clock()) < expiry:
            raise ContractError("Harbor patch evidence expired during admission")
        return replace(decision, valid_until=expiry)
