"""Harbor result admission boundary; runner integration remains separately owned."""

from sova_security.contracts.authority import require_accept, require_authentication

from sova.domain.sandbox import SandboxRequest
from sova.domain.sandbox_artifacts import SandboxArtifact, assess_sandbox_artifact
from sova.domain.contracts import ContractError
from sova.domain.evidence import EvidenceRecord


class SandboxArtifactAdmission:
    def __init__(
        self,
        *,
        authorize,
        authenticate_request,
        authenticate_artifact,
        authenticate_evidence,
        clock,
    ):
        self.authorize = authorize
        self.authenticate_request = authenticate_request
        self.authenticate_artifact = authenticate_artifact
        self.authenticate_evidence = authenticate_evidence
        self.clock = clock

    def assess(
        self, actor, request, artifact, evidence, *, policy_digest, environment_digest
    ):
        if not isinstance(request, SandboxRequest) or not isinstance(artifact, SandboxArtifact):
            raise ContractError("Typed sandbox request and output required")
        require_accept(self.authorize, actor, request.scope, "sandbox:review-artifact")
        require_authentication(self.authenticate_request, request)
        require_authentication(self.authenticate_artifact, artifact)
        if (
            type(evidence) is not tuple
            or len(evidence) > 4096
            or any(not isinstance(e, EvidenceRecord) for e in evidence)
        ):
            raise ContractError("Bounded immutable sandbox evidence required")
        for record in evidence:
            require_authentication(self.authenticate_evidence, record)
        require_accept(self.authorize, actor, request.scope, "sandbox:review-artifact")
        return assess_sandbox_artifact(
            request,
            artifact,
            evidence,
            policy_digest=policy_digest,
            environment_digest=environment_digest,
            now=self.clock(),
        )
