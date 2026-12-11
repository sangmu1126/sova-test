"""Real PG repositories, approval, lease, effects and signatures; fake provider."""

from datetime import UTC, datetime, timedelta
from contextlib import ExitStack
from dataclasses import replace
import json
import hashlib
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from security_patch_support import patch_bundle, patch_rescan, signed_input_authority
from sova.adapters.harbor_evidence_registry import HarborEvidenceRegistry
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_execution import PostgresExecutionOwnership
from sova.adapters.postgres_effects import PostgresEffectJournal
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.application.effects import EffectExecutor
from sova.application.harbor_patch_admission import HarborPatchAdmission
from sova.application.plans import ApprovedPlanExecutor
from sova.application.sandbox_admission import SandboxArtifactAdmission
from sova.application.stored_plans import StoredPlanExecutor
from sova.domain.contracts import EffectObservation, EffectStatus, ContractError, canonical_json
from sova.domain.evidence import EvidenceRecord
from sova.domain.operations import OperationRequest
from sova.domain.plans import PlanApproval
from sova.domain.sandbox import SandboxRequest
from sova.domain.sandbox_artifacts import HarborPatchRegistration, SandboxArtifact, artifact_obligations
from sova.domain.verifier_registry import VerifierTrustChange
from sova.ports.plans import RecordNotFound
from sova.security.application.patch_execution import (
    PatchPlanExecutionService,
    PatchPostflightRequired,
)
from sova.service.api import create_app
from sova.service.control_plane import ControlPlane, Principal, Role
from sova_security.adapters.postgres_modernization import PostgresSecurityArtifacts
from sova_security.adapters.postgres_governance import PostgresSecurityHolds
from sova_security.adapters.ed25519_evidence import (
    Ed25519EvidenceSigner,
    Ed25519EvidenceVerifier,
)
from sova_security.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova_security.adapters.rehearsal_evidence import (
    RehearsalReceiptAuthority,
    rehearsal_evidence,
    VERIFIER_VERSION,
)
from sova_security.adapters.patch_evidence import (
    patch_rehearsal_records,
    patch_runtime_record,
    PatchRuntimeAuthority,
    RUNTIME_VERIFIER_VERSION,
    VERIFIER_VERSION as PATCH_VERSION,
)
from sova_security.application.remediation import RehearsalAdmissionService
from sova_security.application.patch_execution import PatchExecutionGuard
from sova_security.domain.patch_execution import compile_patch, PatchRuntimeObservation
from sova_security.domain.signed_evidence import VerifierTrust
from sova_security.contracts.evidence import VerificationResult as R, RevisionSet

pytestmark = pytest.mark.postgres


@pytest.fixture
def setup(postgres_bundle):
    return prepare_patch(postgres_bundle)


def prepare_patch(postgres_bundle, *, harbor=False, deployed=None, scan_source=None, operation_prefix=None):
    lifecycle, base_plan, _, _, _ = postgres_bundle
    scope = deployed.scope if deployed is not None else base_plan.steps[0].scope
    origin = datetime.now(UTC) - timedelta(seconds=5)
    plan_id = "patch-plan" if operation_prefix is None else operation_prefix + "-plan"
    operation_id = "patch-operation" if operation_prefix is None else operation_prefix + "-operation"
    approval_id = "approval" if operation_prefix is None else operation_prefix + "-approval"
    idempotency_key = "patch-idempotency" if operation_prefix is None else operation_prefix + "-idempotency"
    inputs, assessment, request, receipt = patch_bundle(
        scope, origin, deployed=deployed, scan_source=scan_source,
        request_id=None if operation_prefix is None else operation_prefix + "-rehearsal",
    )
    sandbox = candidate = None
    if harbor:
        profile = request.profile
        sandbox = SandboxRequest(scope, "harbor-patch-qualification", request.proposal.base_source_digest,
            profile.test_bundle_digest, "sandbox/agent@sha256:" + profile.runner_image_digest,
            "sandbox/verifier@sha256:" + profile.verifier_image_digest, profile.max_seconds, request.valid_until)
        if deployed is None:
            candidate = SandboxArtifact(sandbox.request_id, sandbox.fingerprint, sandbox.source_digest,
                request.proposal.patch_artifact_digest, receipt.artifacts[0].image_digest, sandbox.tests_digest,
                receipt.issued_at - timedelta(seconds=1), receipt.valid_until)
        else:
            candidate = deployed.candidate(sandbox, request.proposal, now=datetime.now(UTC))
        receipt = replace(receipt, artifacts=(replace(receipt.artifacts[0], provenance_digest=candidate.fingerprint),))

    def clock():
        # The container database can trail the host by milliseconds; a time
        # taken here and stored at once must not be "in the future" there.
        return datetime.now(UTC) - timedelta(seconds=1)

    artifacts = PostgresSecurityArtifacts(lifecycle.connect, tenant_id=scope.tenant_id)
    holds = PostgresSecurityHolds(lifecycle.connect, tenant_id=scope.tenant_id)
    for value in (*inputs, assessment, request, receipt):
        artifacts.register(scope, value, actor_id="qualified-test-collector")
    signer = Ed25519EvidenceSigner(
        Ed25519PrivateKey.generate(),
        issuer_id=request.verifier_issuer,
        key_id="isolated-test-key",
    )
    sandbox_obligations = artifact_obligations(sandbox) if harbor else ()
    trust = VerifierTrust(
        signer.issuer_id,
        signer.key_id,
        signer.public_key_hex,
        (scope,),
        (VERIFIER_VERSION, PATCH_VERSION, RUNTIME_VERIFIER_VERSION, *(ob.verifier_version for ob in sandbox_obligations)),
        origin - timedelta(seconds=1),
        origin + timedelta(minutes=10),
    )
    state = {
        "trust": trust,
        "runtime": R.PASS,
        "calls": 0,
        "timeout": False,
        "runtime_envelope": None,
    }

    def resolve(*_):
        return state["trust"]

    envelope = signer.sign(
        rehearsal_evidence(request, receipt, evidence_id="independent-rehearsal"),
        issued_at=receipt.issued_at,
    )
    receipt_authority = RehearsalReceiptAuthority(
        envelope_provider=lambda *_: envelope, resolve_trust=resolve, clock=clock
    )
    input_authority, revoke_input = signed_input_authority(
        lifecycle.connect,
        scope,
        (*inputs, assessment, request),
        revisions=RevisionSet(
            inputs[0].source_digest,
            inputs[0].configuration_digest,
            inputs[3].fingerprint,
            "e" * 64,
        ),
        clock=clock,
    )
    state["revoke_input"] = revoke_input
    admission = RehearsalAdmissionService(
        authorize=lambda *_: None,
        authenticate_input=input_authority,
        authenticate_receipt=receipt_authority,
        current_inputs=lambda _: inputs,
        current_request=lambda _, id: artifacts.request(scope, id),
        current_assessment=lambda _, hash: artifacts.get(scope, hash).value,
        target_inventory=lambda _: inputs[0],
        clock=clock,
    )
    if harbor:
        revisions = RevisionSet(candidate.source_digest, candidate.fingerprint, request.proposal.policy_digest, "9" * 64)
        artifact_digest = deployed.trial_digest if deployed is not None else "8" * 64
        # The host checks the just-read export now. The archived sandbox's
        # finish time remains the distinct artifact creation timestamp.
        observed = clock() if deployed is not None else candidate.created_at
        proofs = tuple(EvidenceRecord("harbor-evidence-" + str(i), obligation.obligation_id, scope, revisions,
            obligation.verifier_version, observed, candidate.valid_until, R.PASS,
            "harbor-test-observation-" + str(i), artifact_digest)
            for i, obligation in enumerate(sandbox_obligations))
        if deployed is not None:
            combined = {"harbor_run_sha256": deployed.trial_digest, "trivy": deployed.scans}
            manifest = canonical_json(combined, limit=32768)
            deadline = min(candidate.valid_until, *(datetime.fromisoformat(review["valid_until"])
                                                     for review in deployed.scans.values()))
            proofs = tuple(replace(proof, artifact_digest=hashlib.sha256(manifest.encode()).hexdigest(), valid_until=deadline)
                           if proof.verifier_version == "sandbox-independent-verifier-v1" else proof for proof in proofs)
            evidence = Path(os.environ["SOVA_TEST_QUALIFICATION_ARTIFACTS"]) / "harbor-scan-binding.json"
            evidence.write_text(manifest)
        state["harbor_registration"] = HarborPatchRegistration(request.fingerprint, sandbox, candidate, "9" * 64,
            tuple((test.verifier_version, signer.issuer_id) for test in sandbox_obligations), proposal_scope=request.proposal.scope)
        registrar = Principal("test-candidate-registrar", scope.tenant_id, frozenset({Role.REGISTRAR}))
        operator = Principal("test-candidate-operator", scope.tenant_id, frozenset({Role.OPERATOR}))
        foreign = Principal("test-foreign-registrar", "foreign-tenant", frozenset({Role.REGISTRAR}))
        authors = {"registrar": registrar, "operator": operator, "foreign": foreign}
        api = create_app(ControlPlane(lifecycle.connect, settings=None, clock=clock),
                         lambda header: authors[header.removeprefix("Bearer ")])

        def publish_candidate(registration, expected_revision, *, actor="registrar", tenant=scope.tenant_id):
            url = f"/v1/tenants/{tenant}/registrations/harbor_patch/{registration.subject_id}"
            with TestClient(api) as client:
                return client.put(url, headers={"Authorization": f"Bearer {actor}"},
                                  json={"document": registration.document, "expected_revision": expected_revision})

        state["publish_candidate"] = publish_candidate
        assert publish_candidate(state["harbor_registration"], 0, actor="operator").status_code == 403
        assert publish_candidate(state["harbor_registration"], 0, actor="foreign", tenant="foreign-tenant").status_code == 403
        first = publish_candidate(state["harbor_registration"], 0)
        assert first.status_code == 200 and first.json()["revision"] == 1
        persisted = PostgresSignedEvidence(lifecycle.connect, tenant_id=scope.tenant_id)
        for record in proofs:
            persisted.save_envelope(signer.sign(record, issued_at=max(receipt.issued_at, record.observed_at)))
        current_trust = PostgresVerifierRegistry(lifecycle.connect, tenant_id=scope.tenant_id,
                                                 application_id=scope.application_id)

        def publish_harbor_trust(revision, registered_trust):
            approved = clock()
            current_trust.publish(VerifierTrustChange(scope.tenant_id, scope.application_id,
                revision, registered_trust, "test-security-requester", "test-security-approver",
                "Scoped Harbor verification evidence", approved, approved + timedelta(minutes=1)))

        publish_harbor_trust(1, trust)
        state["revoke_harbor_trust"] = lambda: publish_harbor_trust(2, replace(trust, revoked=True))
        registry = HarborEvidenceRegistry.from_postgres(lifecycle.connect, tenant_id=scope.tenant_id,
                                                         application_id=scope.application_id, clock=clock)
        verify_harbor = Ed25519EvidenceVerifier(current_trust.resolve)
        sandbox_admission = SandboxArtifactAdmission(
            authorize=lambda *_: None,
            authenticate_request=lambda seen: seen == sandbox,
            authenticate_artifact=lambda seen: seen == candidate,
            authenticate_evidence=lambda seen: verify_harbor.verify(persisted.get_envelope(scope.application_id, seen.evidence_id),
                                                                   expected_record=seen, now=clock()),
            clock=clock,
        )
        admission = HarborPatchAdmission(sandbox=sandbox_admission, rehearsal=admission,
                                        registered_proof=registry.lookup, clock=clock)
    decision = admission.verify("operator", request=request, receipt=receipt)
    assert decision.allowed, decision.reasons
    adapters = {scope: deployed.adapter_id if deployed is not None else "test-qualified-artifact-adapter"}
    plan, binding = compile_patch(
        request,
        receipt,
        decision,
        inventories=(inputs[0],),
        adapters=adapters,
        plan_id=plan_id,
        created_by="operator",
        now=clock(),
    )
    lifecycle.save_plan(plan)
    artifacts.register(scope, binding, actor_id="operator")
    approval = PlanApproval(
        plan.fingerprint, "independent-approver", plan.purpose, plan.valid_until
    )
    lifecycle.save_approval(scope.application_id, plan.plan_id, approval_id, approval)
    operations = PostgresOperationRepository(lifecycle)
    operations.submit(
        OperationRequest(
            scope.tenant_id,
            scope.application_id,
            operation_id,
            plan.plan_id,
            plan.fingerprint,
            approval_id,
            1,
            "operator",
            idempotency_key,
        )
    )
    ownership = PostgresExecutionOwnership(lifecycle)
    # This fixture calls the executor directly and has no worker heartbeat. The
    # signed request and approval still have their original independent expiry.
    lease = ownership.acquire(scope.application_id, operation_id, "patch-worker", lease_seconds=180)
    journal = PostgresEffectJournal(ownership, lease)

    def binding_for(_):
        return artifacts.get(scope, binding.fingerprint).value

    guard = PatchExecutionGuard(
        admission=admission,
        binding_for=binding_for,
        inputs_for=lambda _: (request, receipt, (inputs[0],), adapters),
        authenticate_binding=lambda *_: None,
        authorize=lambda *_: None,
        require_no_holds=lambda _: not holds.active_holds(scope.application_id),
        clock=clock,
    )
    records = patch_rehearsal_records(
        plan, binding, request, receipt, evidence_prefix="independent-plan"
    )
    envelopes = {r.evidence_id: signer.sign(r, issued_at=clock()) for r in records}
    verifier = Ed25519EvidenceVerifier(resolve)

    def authenticate(record):
        verifier.verify(
            envelopes[record.evidence_id], expected_record=record, now=clock()
        )

    base = ApprovedPlanExecutor(
        EffectExecutor(journal, authorize=journal.authorize, clock=clock),
        required_obligations=lambda _: plan.obligations,
        authenticate_approval=lambda *_: None,
        authenticate_evidence=authenticate,
        clock=clock,
    )

    class Adapter:
        adapter_id = "test-qualified-artifact-adapter"

        def validate(self, command):
            if command.parameters.get("artifact") != binding.artifacts[0].document:
                raise ContractError("Artifact mismatch")

        def apply(self, command):
            state["calls"] += 1
            if state.get("revoke-after-apply"):
                state["trust"] = replace(state["trust"], revoked=True)
            if state["timeout"]:
                raise TimeoutError("Synthetic provider response lost")

        def readback(self, command, at):
            return EffectObservation(
                scope,
                command.fingerprint,
                EffectStatus.APPLIED,
                at,
                '{"synthetic_provider_readback":true}',
            )

    def observe(command, current):
        measured = deployed.observe(command) if deployed is not None else None
        resource_revision = measured.resource_version if measured is not None else "resource-v2"
        state["runtime_snapshot"] = measured
        if scan_source is None:
            reassessment, after_assessment, after_inputs = patch_rescan(
                inputs, assessment, request.proposal, current.artifacts[0], clock(), resource_revision=resource_revision,
            )
        else:
            reassessment, after_assessment, after_inputs = scan_source.reassess(
                inputs, assessment, request.proposal, current.artifacts[0], at=clock(), resource_revision=resource_revision,
            )
            state["actual_scan"] = after_inputs[1]
        for value in (*after_inputs, after_assessment, reassessment):
            artifacts.register(scope, value, actor_id=signer.issuer_id)
        state["reassessment"] = reassessment
        proof = PatchRuntimeObservation(
            scope,
            plan.fingerprint,
            command.fingerprint,
            current.artifacts[0],
            resource_revision,
            signer.issuer_id,
            "e" * 64,
            R.PASS,
            R.PASS,
            state["runtime"],
            clock(),
            binding.valid_until,
            reassessment.fingerprint,
        )
        record = patch_runtime_record(
            plan, binding, command, proof, evidence_id="independent-runtime"
        )
        state["runtime_envelope"] = signer.sign(record, issued_at=clock())
        return proof

    def record_hold(command, reason):
        holds.open_incident(command.scope, reason, "qualified-patch-verifier")

    service = PatchPlanExecutionService(
        stored_executor=StoredPlanExecutor(lifecycle, base),
        patch_guard=guard,
        binding_for=binding_for,
        observe_runtime=observe,
        reassessment_for=lambda proof: (
            artifacts.get(scope, proof.reassessment_digest).value
        ),
        authenticate_runtime=PatchRuntimeAuthority(
            plan_for=lambda _: lifecycle.get_plan(scope.application_id, plan.plan_id),
            envelope_provider=lambda *_: state["runtime_envelope"],
            resolve_trust=resolve,
            clock=clock,
        ),
        authenticate_binding=lambda *_: None,
        authorize=lambda actor, scope, action: actor == "operator" and scope == plan.steps[0].scope
        and action == "security:verify-patch",
        record_hold=record_hold,
        clock=clock,
    )

    adapter = Adapter() if deployed is None else deployed.register(binding.artifacts[0], request, receipt)

    def run(approval_override=None):
        return service.execute_step(
            "operator",
            scope.application_id,
            plan.plan_id,
            approval_id if approval_override is None else approval_override,
            "patch-1",
            operation_id=lease.operation_id,
            epoch=lease.epoch,
            evidence=records,
            adapter=adapter,
        )

    state["service"] = service
    return state, run, holds, journal, plan, lease, lifecycle


def test_pg_approval_lease_signature_and_effect_are_shared_after_restart(setup):
    state, run, _, journal, _, _, _ = setup
    result = run()
    assert result.effect.status == EffectStatus.APPLIED
    assert journal.get(result.effect.command) == result.effect
    assert run().effect == result.effect and state["calls"] == 1


@pytest.mark.parametrize(
    "case", ["lost-response", "failed-protection", "verifier-revoked-after-apply"]
)
def test_pg_uncertainty_and_failed_postflight_persist_incident_hold(setup, case):
    state, run, holds, _, plan, _, _ = setup
    if case == "lost-response":
        state["timeout"] = True
    elif case == "failed-protection":
        state["runtime"] = R.FAIL
    else:
        state["revoke-after-apply"] = True
    with pytest.raises(PatchPostflightRequired):
        run()
    assert holds.active_holds(plan.application_id)
    with pytest.raises(ContractError):
        run()
    assert state["calls"] == 1


def test_pg_revoked_approval_is_checked_before_provider_apply(setup):
    state, run, _, _, plan, _, lifecycle = setup
    lifecycle.revoke_approval(
        plan.application_id, "approval", expected_revision=1, actor_id="reviewer"
    )
    with pytest.raises(ContractError):
        run()
    assert state["calls"] == 0


def test_applied_patch_postflight_can_be_rechecked_without_redelivery_or_lifting_the_hold(setup):
    state, run, holds, journal, plan, lease, lifecycle = setup
    command = plan.command("patch-1", operation_id=lease.operation_id, epoch=lease.epoch)
    with pytest.raises(ContractError):
        state["service"].recheck_applied("operator", command)
    state["runtime"] = R.FAIL
    with pytest.raises(PatchPostflightRequired):
        run()
    stored = journal.get(command)
    active = holds.active_holds(plan.application_id)
    assert stored.status == EffectStatus.APPLIED and active
    lifecycle.revoke_approval(plan.application_id, "approval", expected_revision=1, actor_id="reviewer")
    state["runtime"] = R.PASS
    with pytest.raises(ContractError):
        state["service"].recheck_applied("somebody-else", command)
    report = state["service"].recheck_applied("operator", command)
    assert report.effect == stored == journal.get(command)
    assert holds.active_holds(plan.application_id) == active
    with pytest.raises(ContractError):
        run()
    assert state["calls"] == 1


def test_pg_revoked_scan_issuer_blocks_approved_patch_before_provider_call(setup):
    state, run, _, _, _, _, _ = setup
    state["revoke_input"]("vulnerability-scan.v1")
    with pytest.raises(ContractError, match="revoked"):
        run()
    assert state["calls"] == 0


@pytest.mark.parametrize("change", [None, "withdrawn", "digest-changed", "revoked"])
def test_harbor_patch_requires_verified_candidate_through_the_existing_executor(postgres_bundle, change):
    state, run, _, _, _, _, _ = prepare_patch(postgres_bundle, harbor=True)
    current, publish = state["harbor_registration"], state["publish_candidate"]
    if change == "withdrawn":
        assert publish(replace(current, active=False), 1).status_code == 200
        assert publish(current, 2).status_code == 422
    if change == "digest-changed":
        altered = replace(current, artifact=replace(current.artifact, image_digest="0" * 64))
        assert publish(altered, 1).status_code == 200
        assert publish(current, 1).status_code == 409
    if change == "revoked":
        state["revoke_harbor_trust"]()
    if change:
        with pytest.raises(ContractError, match="Harbor|revoked"):
            run()
        assert state["calls"] == 0
    else:
        assert run().effect.status == EffectStatus.APPLIED
        assert state["calls"] == 1


def test_live_harbor_kubernetes_manifest_survives_the_stored_patch_approval(
        postgres_bundle, postgres_database, request):
    root = os.environ.get("SOVA_TEST_LOCAL_HARBOR_RUNTIME")
    if not root:
        pytest.skip("The explicit run-owned Harbor and kind qualification is required")
    assert os.environ.get("SOVA_TEST_CONTROL_POOL_PINNED") == "1"
    from qualification_kind_harbor import LiveHarborDeployment
    from qualification_pool import ControlPool

    stack = ExitStack()
    request.addfinalizer(stack.close)
    pool = stack.enter_context(ControlPool(*postgres_database))
    assets = Path(root)
    originals = assets.parent / "sova-harbor-benign-20261207"
    repository, base_plan, _, _, _ = postgres_bundle
    lifecycle = PostgresLifecycleRepository(pool.connect, tenant_id=repository.tenant_id, clock=repository.clock)
    live = LiveHarborDeployment(assets=assets, state_dir=assets / "kind", harbor_assets=originals,
        tenant=repository.tenant_id, application=base_plan.application_id,
        clock=lambda: datetime.now(UTC) - timedelta(seconds=1))
    pg_bundle = (lifecycle, *postgres_bundle[1:])
    state, run, _, journal, plan, lease, _ = prepare_patch(pg_bundle, harbor=True, deployed=live)
    result = run()
    assert result.effect.status == EffectStatus.APPLIED
    assert journal.get(result.effect.command) == result.effect
    assert result.observation.artifact.image_digest == live.new_digest
    assert state["runtime_snapshot"].observed_image_digests == (live.new_digest,)
    assert state["runtime_snapshot"].rollout_ready
    assert live.health().encode() == live.patch_bytes
    summary = {"hosted_scope": "run-owned kind and TLS PostgreSQL", "harbor_trial_sha256": live.trial_digest,
               "before_manifest_sha256": live.old_digest, "verified_installed_manifest_sha256": live.new_digest,
               "exact_http_bytes_confirmed": True, "signed_guard_admitted": True, "execution_recorded": True,
               "bound_independent_dependency_scan": True,
               "risk_and_rescan_fixture": "synthetic", "production_qualification_issued": False}
    path = Path(os.environ["SOVA_TEST_QUALIFICATION_ARTIFACTS"]) / "harbor-kind-promotion.json"
    path.write_text(json.dumps(summary, indent=2) + "\n")
    from uuid import uuid4

    PostgresExecutionOwnership(lifecycle).release(lease)
    previous_command = result.effect.command
    restore = live.restore_previous(previous_command)
    state_restore, restore_run, _, restore_journal, restore_plan, restore_lease, _ = prepare_patch(
        pg_bundle, deployed=restore, operation_prefix="restore-" + uuid4().hex[:8],
    )
    assert restore_plan.fingerprint != plan.fingerprint and restore_lease.epoch > lease.epoch
    with pytest.raises(ContractError):
        restore_run("approval")
    assert restore.health().encode() == live.patch_bytes

    reverted = restore_run()
    assert reverted.effect.status == EffectStatus.APPLIED
    assert restore_journal.get(reverted.effect.command) == reverted.effect
    with lifecycle.transaction() as conn:
        rows = conn.execute(
            "SELECT fingerprint, status FROM sova_control.effects "
            "WHERE tenant_id=%s AND application_id=%s ORDER BY fingerprint",
            (lifecycle.tenant_id, restore_plan.application_id),
        ).fetchall()
    assert rows == sorted([
        (previous_command.fingerprint, str(EffectStatus.APPLIED)),
        (reverted.effect.command.fingerprint, str(EffectStatus.APPLIED)),
    ])
    assert state_restore["runtime_snapshot"].observed_image_digests == (live.old_digest,)
    assert state_restore["runtime_snapshot"].rollout_ready
    assert restore.health() == live.base_body
    summary = {
        "scope": "run-owned kind and TLS PostgreSQL",
        "forward_manifest": live.new_digest,
        "restored_manifest": live.old_digest,
        "independent_approval_required": True,
        "previous_effect_retained": True,
        "restored_http_bytes_confirmed": True,
        "verified_previous_image_scan": True,
        "forward_harbor": True,
        "forward_readback_transport_retries": live.readback_transport_retries,
        "restore_readback_transport_retries": restore.readback_transport_retries,
        "restore_assessment_source": "synthetic signed test qualification",
        "production_qualification_issued": False,
    }
    path.with_name("approved-kind-restoration.json").write_text(json.dumps(summary, indent=2) + "\n")
    PostgresExecutionOwnership(lifecycle).release(restore_lease)


def test_scanner_backed_kubernetes_remediation_and_vulnerable_rollback_refusal(
        postgres_bundle, postgres_database, request):
    root = os.environ.get("SOVA_TEST_LOCAL_SCANNED_RUNTIME")
    if not root:
        pytest.skip("Explicit offline scanner and run-owned kind qualification required")
    assert os.environ.get("SOVA_TEST_CONTROL_POOL_PINNED") == "1"
    from qualification_kind_scanner import LiveScannedDeployment
    from qualification_pool import ControlPool

    stack = ExitStack()
    request.addfinalizer(stack.close)
    pool = stack.enter_context(ControlPool(*postgres_database))
    location = Path(root)
    repository, base_plan, _, _, _ = postgres_bundle
    lifecycle = PostgresLifecycleRepository(pool.connect, tenant_id=repository.tenant_id, clock=repository.clock)
    deployment = LiveScannedDeployment(
        assets=location, state_dir=location / "kind", scanner=os.environ["SOVA_TEST_LOCAL_TRIVY"],
        tenant=repository.tenant_id, application=base_plan.application_id,
        clock=lambda: datetime.now(UTC) - timedelta(seconds=1),
    )
    path = Path(os.environ["SOVA_TEST_QUALIFICATION_ARTIFACTS"]) / "scanner-backed-kind-remediation.json"
    if deployment.scans["current"]["counts"]["UNKNOWN"]:
        # Keep every scanner finding. A clean candidate cannot turn an
        # incomplete baseline assessment into ordinary approval.
        with pytest.raises(ContractError, match="Ordinary patch cannot bypass incomplete assessment"):
            prepare_patch((lifecycle, *postgres_bundle[1:]), deployed=deployment, scan_source=deployment)
        with pytest.raises(RecordNotFound):
            lifecycle.get_plan(base_plan.application_id, "patch-plan")
        with pytest.raises(RecordNotFound):
            PostgresOperationRepository(lifecycle).get(base_plan.application_id, "patch-operation")
        running = deployment.kube("-n", deployment.namespace, "get", "pods", "-l", "app.kubernetes.io/name=api",
                                  "-o", "jsonpath={.items[*].status.containerStatuses[*].imageID}").split()
        assert len(running) == 1 and running[0].endswith(deployment.old_digest)
        assert deployment.health() == deployment.base_body
        path.write_text(json.dumps({
            "scope": "run-owned kind and TLS PostgreSQL",
            "before": deployment.scans["current"], "candidate": deployment.scans["candidate"],
            "runtime_manifest": deployment.old_digest,
            "disposition": "incomplete_assessment_blocked",
            "plan_created": False, "operation_queued": False, "candidate_executed": False,
            "actual_http_bytes_verified": True, "production_qualification_issued": False,
        }, indent=2) + "\n")
        return
    state, run, _, journal, _, lease, _ = prepare_patch(
        (lifecycle, *postgres_bundle[1:]), deployed=deployment, scan_source=deployment,
    )
    with pytest.raises(RecordNotFound, match="Approval not found"):
        run("denied-approval")
    assert deployment.kube("-n", deployment.namespace, "get", "deployment", "api",
                           "-o", "jsonpath={.spec.template.spec.containers[0].image}").endswith(deployment.old_digest)
    assert deployment.health() == deployment.base_body
    execution = run()
    assert execution.effect.status == EffectStatus.APPLIED
    assert journal.get(execution.effect.command) == execution.effect
    assert state["runtime_snapshot"].observed_image_digests == (deployment.new_digest,)
    assert state["runtime_snapshot"].rollout_ready
    assert state["reassessment"].allowed and not state["actual_scan"].findings
    with pytest.raises(ContractError, match="preceding image must still pass"):
        deployment.restore_previous(execution.effect.command)
    assert deployment.observe(execution.effect.command).observed_image_digests == (deployment.new_digest,)
    assert deployment.health() == deployment.base_body
    PostgresExecutionOwnership(lifecycle).release(lease)
    result = {
        "scope": "run-owned kind and TLS PostgreSQL",
        "before": deployment.scans["current"], "candidate": deployment.scans["candidate"],
        "runtime_manifest": deployment.new_digest,
        "disposition": "remediation_applied",
        "post_rollout_scan_sha256": state["actual_scan"].report_digest,
        "post_rollout_scan_observed_at": state["actual_scan"].observed_at.isoformat(),
        "post_rollout_findings": len(state["actual_scan"].findings),
        "effective_approval_required": True, "vulnerable_rollback_refused": True,
        "actual_http_bytes_verified": True,
        "ancillary_rehearsal_inputs": "controlled fixture",
        "production_qualification_issued": False,
    }
    path.write_text(json.dumps(result, indent=2) + "\n")


def test_authenticated_detection_hold_blocks_existing_patch_execution(setup):
    from sova_security.domain.detection import (
        DetectionRegistration,
        DetectionObservation,
    )
    from sova_security.application.detection import DetectionAdmission

    state, run, holds, _, plan, _, lifecycle = setup
    scope = plan.steps[0].scope
    # 100 ms before the fixture's clock, which itself runs a second behind the host.
    now = datetime.now(UTC) - timedelta(seconds=1, milliseconds=100)
    registration = DetectionRegistration(
        scope,
        "falco",
        "onprem",
        "registered-cluster",
        "local",
        scope.resource_id,
        "runtime-v1",
        300,
        now,
        now + timedelta(minutes=2),
    )
    finding = DetectionObservation(
        registration,
        "a" * 64,
        "b" * 64,
        "c" * 64,
        "source_status",
        "coverage-unavailable",
        False,
        now,
        now + timedelta(minutes=1),
    )

    def clock():
        # The container database can trail the host by milliseconds; a time
        # taken here and stored at once must not be "in the future" there.
        return datetime.now(UTC) - timedelta(seconds=1)

    authentication, _ = signed_input_authority(
        lifecycle.connect,
        scope,
        (registration, finding),
        revisions=plan.revisions,
        clock=clock,
    )
    admission = DetectionAdmission(
        current_registration=lambda *_: registration,
        authenticate_registration=lambda value: authentication(
            "detector", scope, value
        ),
        authenticate_observation=lambda value: authentication("detector", scope, value),
        artifacts=PostgresSecurityArtifacts(
            lifecycle.connect, tenant_id=scope.tenant_id
        ),
        holds=holds,
        authorize=lambda *_: None,
        clock=clock,
    )
    admission.admit("detector", finding)
    assert holds.active_holds(scope.application_id)
    with pytest.raises(ContractError):
        run()
    assert state["calls"] == 0
