"""Rebind synthetic patch contracts to an isolated test tenant and clock."""

from dataclasses import fields, is_dataclass, replace
from datetime import datetime
import hashlib
import json
from pathlib import Path

from sova_security.adapters.modernization_codec import decode
from sova_security.contracts.commands import ResourceScope
from sova_security.domain.assessment import assess_risk
from sova_security.domain.patch_reassessment import reassess_patch


def patch_bundle(scope, now, *, deployed=None, scan_source=None, request_id=None):
    data = json.loads(
        (
            Path(__file__).parent / "fixtures/security/synthetic-patch-v1.json"
        ).read_text()
    )

    def restore(value):
        return decode(json.dumps(value).encode())

    originals = tuple(restore(v) for v in data["inputs"])
    delta = now - originals[0].observed_at

    def shift(value):
        if isinstance(value, datetime):
            return value + delta
        if isinstance(value, ResourceScope):
            return scope
        if type(value) is tuple:
            return tuple(shift(v) for v in value)
        if is_dataclass(value):
            return replace(
                value, **{f.name: shift(getattr(value, f.name)) for f in fields(value)}
            )
        return value

    inventory, scan, exposure, policy = tuple(shift(v) for v in originals)
    if deployed is not None:
        inventory = replace(inventory, image_digest=deployed.old_digest, configuration_digest=deployed.config_digest,
                            resource_revision=deployed.resource_version, source_digest=deployed.source_digest)
    scan = replace(scan, inventory_digest=inventory.fingerprint, image_digest=inventory.image_digest)
    exposure = replace(exposure, inventory_digest=inventory.fingerprint, resource_revision=inventory.resource_revision)
    inputs = (inventory, scan, exposure, policy)
    if scan_source is not None:
        inventory, scan, exposure, policy = inputs = scan_source.baseline(inputs, now)
    assessment = assess_risk(*inputs, now=now)
    decisions = assessment.decisions[:1]
    if scan_source is not None:
        from sova_security.domain.assessment import Severity

        selected = {finding.advisory_id for finding in scan.findings if finding.severity == Severity.HIGH}
        decisions = tuple(decision for decision in assessment.decisions if decision.advisory_id in selected)
    request = shift(restore(data["request"]))
    proposal = replace(
        request.proposal,
        assessment_digest=assessment.fingerprint,
        inventory_digest=inventory.fingerprint,
        policy_digest=policy.fingerprint,
        base_source_digest=inventory.source_digest,
        base_image_digest=inventory.image_digest,
        base_configuration_digest=inventory.configuration_digest,
        findings=tuple(decision.fingerprint for decision in decisions),
    )
    profile = request.profile
    requirements = request.requirements
    if deployed is not None:
        from sova_security.domain.remediation import FileChange, fix_test_id

        changed = FileChange(deployed.changed_path, hashlib.sha256(deployed.before_patch_bytes).hexdigest(),
                             hashlib.sha256(deployed.patch_bytes).hexdigest())
        proposal = replace(proposal, patch_artifact_digest=changed.after_digest, changes=(changed,))
        profile = replace(profile, allowed_files=(changed.path,), test_bundle_digest=deployed.tests_digest,
                          runner_image_digest=deployed.runner_digest, verifier_image_digest=deployed.verifier_digest,
                          egress_policy_digest=deployed.egress_digest)
        fix_tests = tuple(map(fix_test_id, proposal.findings))
        fix_template, = (test for test in requirements if test.test_id.startswith("security-fix:"))
        requirements = (*(test for test in requirements if test != fix_template),
                        *(replace(fix_template, test_id=test) for test in fix_tests))
    request = replace(
        request,
        request_id=request.request_id if request_id is None else request_id,
        proposal=proposal,
        profile=profile,
        requirements=requirements,
        targets=(replace(request.targets[0], snapshot_digest=inventory.fingerprint,
                         base_image_digest=inventory.image_digest),),
    )
    receipt = shift(restore(data["receipt"]))
    receipt = replace(
        receipt,
        request_digest=request.fingerprint,
        proposal_digest=proposal.fingerprint,
    )
    if deployed is not None:
        proofs = []
        for proof in receipt.proofs:
            manifest = deployed.old_digest if proof.phase == "before" else deployed.new_digest
            if not proof.test_id.startswith("security-fix:"):
                proofs.append(replace(proof, image_digest=manifest))
                continue
            evidence = proof.evidence_digest if scan_source is None else scan_source.proof_digests[proof.phase]
            proofs.extend(replace(proof, image_digest=manifest, test_id=test, evidence_digest=evidence) for test in fix_tests)
        receipt = replace(receipt, changed_files=proposal.changes, test_bundle_digest=profile.test_bundle_digest,
                          runner_image_digest=profile.runner_image_digest, verifier_image_digest=profile.verifier_image_digest,
                          egress_policy_digest=profile.egress_policy_digest,
                          artifacts=(replace(receipt.artifacts[0], source_digest=deployed.candidate_source_digest,
                                             configuration_digest=deployed.config_digest, image_digest=deployed.new_digest),),
                          proofs=tuple(proofs))
    return inputs, assessment, request, receipt


def patch_rescan(inputs, baseline, proposal, artifact, at, *, resource_revision="resource-v2"):
    """Synthetic fixed-package observations, not a real scanner invocation."""
    inventory = replace(
        inputs[0],
        source_digest=artifact.source_digest,
        image_digest=artifact.image_digest,
        configuration_digest=artifact.configuration_digest,
        resource_revision=resource_revision,
        observed_at=at,
        components=(replace(inputs[0].components[0], version="1.1"),),
    )
    scan = replace(
        inputs[1],
        inventory_digest=inventory.fingerprint,
        image_digest=inventory.image_digest,
        findings=(),
        observed_at=at,
    )
    exposure = replace(
        inputs[2],
        inventory_digest=inventory.fingerprint,
        resource_revision=inventory.resource_revision,
        observed_at=at,
    )
    after = (inventory, scan, exposure, inputs[3])
    result, assessment = reassess_patch(
        proposal,
        artifact,
        baseline,
        before_inputs=inputs,
        after_inputs=after,
        expected_policy_digest=inputs[3].fingerprint,
        not_before=at,
        now=at,
    )
    return result, assessment, after


def signed_input_authority(connect, scope, values, *, revisions, clock):
    """Real scoped PG keys/envelopes for tests; synthetic source observations."""
    from datetime import timedelta
    from uuid import uuid4
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sova_security.adapters.assessment_evidence import (
        AssessmentInputAuthority,
        assessment_input_record,
    )
    from sova_security.adapters.ed25519_evidence import Ed25519EvidenceSigner
    from sova_security.adapters.modernization_codec import kind_of
    from sova_security.adapters.postgres_signed_evidence import PostgresSignedEvidence
    from sova_security.adapters.postgres_verifier_registry import (
        PostgresVerifierRegistry,
    )
    from sova_security.domain.signed_evidence import VerifierTrust
    from sova_security.domain.verifier_registry import VerifierTrustChange

    signed = PostgresSignedEvidence(connect, tenant_id=scope.tenant_id)
    registry = PostgresVerifierRegistry(
        connect, tenant_id=scope.tenant_id, application_id=scope.application_id
    )
    identifiers, issuers, changes = {}, {}, {}
    for value in values:
        kind = kind_of(value)
        signer = Ed25519EvidenceSigner(
            Ed25519PrivateKey.generate(),
            issuer_id="input-" + uuid4().hex,
            key_id="test-only-key",
        )
        record = assessment_input_record(
            value, revisions=revisions, evidence_id="input-" + uuid4().hex
        )
        # Approvals are written to a database whose clock can trail this host's
        # by milliseconds; stamped a second early they are never "in the future".
        now = clock() - timedelta(seconds=1)
        trust = VerifierTrust(
            signer.issuer_id,
            signer.key_id,
            signer.public_key_hex,
            (scope,),
            (record.verifier_version,),
            record.observed_at - timedelta(seconds=1),
            record.valid_until + timedelta(minutes=1),
        )
        change = VerifierTrustChange(
            scope.tenant_id,
            scope.application_id,
            1,
            trust,
            "input-key-requester",
            "input-key-approver",
            "isolated-test-registration",
            now,
            now + timedelta(minutes=1),
        )
        registry.publish(change)
        signed.save_envelope(signer.sign(record, issued_at=clock()))
        identifiers[value.fingerprint] = record.evidence_id
        issuers[kind] = (signer.issuer_id,)
        changes[kind] = change
    authority = AssessmentInputAuthority(
        envelope_provider=lambda actor, subject, value: signed.get_envelope(
            subject.application_id, identifiers[value.fingerprint]
        ),
        current_revisions=lambda _: revisions,
        issuers_for=lambda subject, kind: issuers[kind],
        resolve_trust=registry.resolve,
        authorize=lambda *_: None,
        clock=clock,
    )

    def revoke(kind):
        change = changes[kind]
        now = clock() - timedelta(seconds=1)
        registry.publish(
            replace(
                change,
                revision=2,
                trust=replace(change.trust, revoked=True),
                reason="controlled-test-revocation",
                approved_at=now,
                approval_until=now + timedelta(minutes=1),
            )
        )

    return authority, revoke
