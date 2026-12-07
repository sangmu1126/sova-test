"""Bind sandbox outputs to independent tests and existing revision evidence.

No Harbor runner is started here. An eligible artifact still requires an
authenticated lifecycle plan approval, provider permission and readback.
"""

from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib

from sova.domain.contracts import ContractError, ResourceScope, canonical_json, digest, identifier, utc
from sova.domain.evidence import (
    Gate,
    EvidenceRecord,
    RevisionSet,
    VerificationObligation,
    VerificationResult,
    evaluate_gate,
)
from sova.domain.sandbox import SandboxRequest


@dataclass(frozen=True, slots=True)
class SandboxArtifact:
    request_id: str
    request_digest: str
    source_digest: str
    patch_digest: str
    image_digest: str
    tests_digest: str
    created_at: datetime
    valid_until: datetime

    def __post_init__(self):
        identifier(self.request_id)
        for value in (
            self.request_digest,
            self.source_digest,
            self.patch_digest,
            self.image_digest,
            self.tests_digest,
        ):
            digest(value)
        object.__setattr__(self, "created_at", utc(self.created_at))
        object.__setattr__(self, "valid_until", utc(self.valid_until))
        if self.valid_until <= self.created_at:
            raise ContractError("Positive artifact interval required")

    @property
    def document(self):
        return {
            "request_id": self.request_id,
            "request_digest": self.request_digest,
            "source_digest": self.source_digest,
            "patch_digest": self.patch_digest,
            "image_digest": self.image_digest,
            "tests_digest": self.tests_digest,
            "created_at": self.created_at.isoformat(),
            "valid_until": self.valid_until.isoformat(),
        }

    @property
    def fingerprint(self):
        return hashlib.sha256(canonical_json(self.document).encode()).hexdigest()


def artifact_obligations(request):
    if not isinstance(request, SandboxRequest):
        raise ContractError("Typed sandbox request required")
    return tuple(
        VerificationObligation(
            f"sandbox-artifact:{request.request_id}:{name}",
            request.scope,
            Gate.CHANGE,
            verifier,
        )
        for name, verifier in (
            ("input-binding", "sandbox-source-tests-binding-v1"),
            ("egress-denial", "sandbox-egress-denial-v1"),
            ("independent-verifier", "sandbox-independent-verifier-v1"),
        )
    )


def harbor_registration_subject(rehearsal_digest, scope):
    digest(rehearsal_digest)
    if not isinstance(scope, ResourceScope):
        raise ContractError("Exact Harbor registration scope required")
    return hashlib.sha256(canonical_json({"rehearsal": rehearsal_digest,
        "tenant": scope.tenant_id, "app": scope.application_id,
        "environment": scope.environment_id, "resource": scope.resource_id}).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class HarborPatchRegistration:
    rehearsal_digest: str
    sandbox: SandboxRequest
    artifact: SandboxArtifact
    environment_digest: str
    issuers: tuple[tuple[str, str], ...]
    active: bool = True
    proposal_scope: ResourceScope | None = None

    def __post_init__(self):
        digest(self.rehearsal_digest)
        digest(self.environment_digest)
        if not isinstance(self.sandbox, SandboxRequest) or not isinstance(self.artifact, SandboxArtifact):
            raise ContractError("Registered sandbox request and artifact required")
        target = self.sandbox.scope
        proposal = target if self.proposal_scope is None else self.proposal_scope
        if not isinstance(proposal, ResourceScope) or (proposal.tenant_id, proposal.application_id) != (
            target.tenant_id, target.application_id,
        ):
            raise ContractError("Harbor proposal and candidate must belong to the same application")
        object.__setattr__(self, "proposal_scope", proposal)
        if (self.artifact.request_id, self.artifact.request_digest,
                self.artifact.source_digest, self.artifact.tests_digest) != (
            self.sandbox.request_id, self.sandbox.fingerprint, self.sandbox.source_digest, self.sandbox.tests_digest,
        ) or self.artifact.valid_until > self.sandbox.valid_until:
            raise ContractError("Registered Harbor artifact does not bind its request")
        expected = {test.verifier_version for test in artifact_obligations(self.sandbox)}
        if (type(self.active) is not bool or type(self.issuers) is not tuple or len(self.issuers) != len(expected)
                or any(type(item) is not tuple or len(item) != 2 for item in self.issuers)):
            raise ContractError("Each Harbor verification method needs a registered issuer")
        if {identifier(method) for method, _ in self.issuers} != expected:
            raise ContractError("Harbor verification methods differ")
        for _, issuer in self.issuers:
            identifier(issuer)
        object.__setattr__(self, "issuers", tuple(sorted(self.issuers)))

    @property
    def subject_id(self):
        return harbor_registration_subject(self.rehearsal_digest, self.sandbox.scope)

    @property
    def document(self):
        return {"schema_version": 1, "rehearsal_digest": self.rehearsal_digest, "proposal_scope": asdict(self.proposal_scope),
                "sandbox": self.sandbox.document, "artifact": self.artifact.document,
                "environment_digest": self.environment_digest, "issuers": dict(self.issuers), "active": self.active}

    @property
    def fingerprint(self):
        return hashlib.sha256(canonical_json(self.document).encode()).hexdigest()


def assess_sandbox_artifact(
    request, artifact, evidence, *, policy_digest, environment_digest, now
):
    if not isinstance(request, SandboxRequest) or not isinstance(
        artifact, SandboxArtifact
    ):
        raise ContractError("Typed sandbox request and output required")
    now = utc(now)
    request.require_current(now)
    if (request.request_id, request.source_digest, request.tests_digest) != (
        artifact.request_id,
        artifact.source_digest,
        artifact.tests_digest,
    ):
        raise ContractError("Sandbox output does not match original request/tests")
    if artifact.request_digest != request.fingerprint:
        raise ContractError(
            "Sandbox artifact differs from the complete original request"
        )
    if request.agent_image == request.verifier_image:
        raise ContractError("Agent and independent verifier images must differ")
    if not artifact.created_at <= now < artifact.valid_until <= request.valid_until:
        raise ContractError("Artifact expired, future, or outlives request")
    if type(evidence) is not tuple or len(evidence) > 4096 or any(not isinstance(item, EvidenceRecord) for item in evidence):
        raise ContractError("Immutable independent evidence required")
    revisions = RevisionSet(
        artifact.source_digest, artifact.fingerprint, policy_digest, environment_digest
    )
    decision = evaluate_gate(
        Gate.CHANGE, artifact_obligations(request),
        tuple(item for item in evidence if item.observed_at >= artifact.created_at), revisions, now=now,
    )
    return {
        "eligible_for_approval": decision.accepted and all(
            item.result == VerificationResult.PASS for item in decision.decisions
        ),
        "artifact_digest": artifact.fingerprint,
        "image_digest": artifact.image_digest,
        "execution_authorized": False,
        "results": [
            {
                "id": d.obligation.obligation_id,
                "result": str(d.result),
                "evidence_id": d.evidence_id,
                "reason": d.reason,
            }
            for d in decision.decisions
        ],
        "remaining": [
            "authenticate-issuer-and-current-revocation",
            "lifecycle-plan-approval",
            "governance-holds-recheck",
            "deployed-image-digest-readback",
        ],
    }
