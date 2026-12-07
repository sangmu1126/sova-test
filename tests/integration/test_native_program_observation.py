"""Native HTTP readiness from stored programs, current signatures and role grants."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import psycopg
from psycopg.types.json import Jsonb
import pytest

from oidc_fixture import AUDIENCE, ISSUER, Issuer
from test_service_control_plane import service as service

from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations, observation_text
from sova.adapters.postgres_execution import PostgresExecutionOwnership
from sova.adapters.postgres_governance import PostgresSecurityHolds
from sova.adapters.postgres_migration_programs import PostgresMigrationProgramRepository
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.adapters.registration import registry_codec
from sova.application.migration_phases import MigrationPhase, PhaseAction, compile_migration_phase
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.evidence import EvidenceRecord, Gate, RevisionSet, VerificationObligation, VerificationResult
from sova.domain.governance import SecurityHold
from sova.domain.migration_program import (
    CLIENT_COMPLETION_VERIFIER, MigrationArea, ProgramRequirement, bind_program_observation, program_run_digest,
    six_area_program,
)
from sova.domain.signed_evidence import VerifierTrust
from sova.domain.operations import OperationRequest
from sova.domain.plans import PlanApproval, PlanStep
from sova.domain.verifier_registry import VerifierTrustChange
from sova.service.api import create_app
from sova.service.auth import BearerAuthenticator
from sova.service.control_plane import Role
from sova.service.operational_reads import OperationalReadModels
from sova.service.program_observation import _CHANNEL_EVIDENCE_SQL, _channel_ref


pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls]


def test_native_readiness_authenticates_only_the_newest_observation(service, postgres_database):
    plane, tenant, app = service["plane"], service["tenant"], service["app"]
    contract = service["world"]["contract"]
    source = ResourceScope(tenant, app, "cloud-a", "orders")
    target = replace(source, environment_id="onprem")
    revisions = RevisionSet("a" * 64, "b" * 64, "c" * 64, "d" * 64)
    at = (plane.clock() - timedelta(seconds=2)).replace(microsecond=0)
    expiry = at + timedelta(minutes=2)
    program = six_area_program(source, target, revisions, issued_at=at, valid_until=expiry)
    lifecycle = PostgresLifecycleRepository(service["connect"], tenant_id=tenant)
    PostgresMigrationProgramRepository(lifecycle).save_program(program, actor_id="test-publisher")
    saved = plane.register(service["people"][Role.REGISTRAR], registry_codec.kind_of(contract),
                           registry_codec.subject_of(contract), registry_codec.encode(contract), expected_revision=0)
    migration = program.requirements[0].obligation
    governance, destination = (next(row.obligation for row in program.requirements if row.area == area)
                               for area in ("governance", "destination"))
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="qualified-observer", key_id="test-key")
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (target,),
                         (migration.verifier_version, governance.verifier_version, destination.verifier_version),
                         at - timedelta(seconds=1), expiry + timedelta(minutes=1))
    registry = PostgresVerifierRegistry(service["connect"], tenant_id=tenant, application_id=app)

    def publish_trust(revision, current):
        approved = plane.clock() - timedelta(seconds=1)
        registry.publish(VerifierTrustChange(tenant, app, revision, current,
                         "trust-requester", "trust-approver", "Native readiness signer",
                         approved, approved + timedelta(minutes=1)))

    publish_trust(1, trust)
    repository = PostgresSignedEvidence(service["connect"], tenant_id=tenant)
    observations = PostgresEvidenceObservations(service["connect"], tenant_id=tenant)

    def signed(item, evidence_id, *, observation=at, revision=revisions, edited=None, stored=True):
        artifact = bind_program_observation(program, saved.digest, item.obligation_id, {"fixture_id": evidence_id})
        artifact.update(edited or {})
        artifact_digest = (observations.record(app, item.obligation_id, artifact) if stored else "e" * 64)
        evidence = EvidenceRecord(evidence_id, item.obligation_id, item.scope,
            revision, item.verifier_version, observation, expiry,
            VerificationResult.PASS, "sanitized-observation", artifact_digest)
        return signer.sign(evidence, issued_at=observation)

    repository.save_envelope(signed(migration, "current-migration"))
    repository.save_envelope(signed(governance, "current-governance"))
    repository.save_envelope(signed(destination, "historical-destination", observation=at - timedelta(seconds=1)))
    historical = signed(migration, "load-fixture", observation=at - timedelta(seconds=1)).document
    with lifecycle.transaction() as conn:
        # These older envelopes are volume-only fixture rows. Their signatures
        # are invalid after changing the ID; no row may become current evidence.
        conn.execute("""INSERT INTO sova_control.signed_security_evidence
            (tenant_id,application_id,evidence_id,issuer_id,key_id,digest,document)
            SELECT %s,%s,'history-' || n,%s,%s,repeat('a',64),
                   jsonb_set(%s::jsonb,'{evidence,evidence_id}',to_jsonb('history-' || n))
            FROM generate_series(1,12000) AS n""", (tenant, app, signer.issuer_id, signer.key_id, Jsonb(historical)))
    with psycopg.connect(postgres_database[0], autocommit=True) as admin:
        admin.execute("ANALYZE sova_control.signed_security_evidence")
    with lifecycle.transaction() as conn:
        refs = [_channel_ref(migration.obligation_id, target, signer.issuer_id)]
        plan = conn.execute("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + _CHANNEL_EVIDENCE_SQL,
                            {"refs": Jsonb(refs), "tenant": tenant, "app": app}).fetchone()[0]
        if directory := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
            path = Path(directory) / "evidence-query-plan.json"
            with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as output:
                json.dump(plan, output, indent=2)
                output.write("\n")
        assert "program_evidence_channel_observed" in str(plan)
    spec = {"program_sha256": program.fingerprint, "contract_sha256": saved.digest,
            "issuers": {key: signer.issuer_id for key in trust.allowed_verifiers}}
    reader = OperationalReadModels([{"tenant_id": tenant, "application_id": app, "health": None,
                                    "cost": None, "migration_program": spec}])
    issuer = Issuer()
    auth = BearerAuthenticator(issuer=ISSUER, audience=AUDIENCE, fetch_jwks=issuer.jwks)
    url = f"/v1/tenants/{tenant}/applications/{app}/migration-readiness"
    headers = issuer.token(tenant, "auditor")
    with TestClient(create_app(plane, auth, operational_reads=reader)) as client:
        assert client.get(url).status_code == 401
        assert client.get(url, headers=issuer.token(tenant, "operator")).status_code == 403
        assert client.get(url, headers=issuer.token("other-tenant", "auditor")).status_code == 403
        other_url = url.replace(f"/{app}/", "/unregistered/")
        assert client.get(other_url, headers=headers).json()["report"] is None

        def read():
            response = client.get(url, headers=headers)
            assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
            payload = response.json()
            assert payload["status"] == "connected"
            assert payload["evidence_boundary"] == "registered_program_signed_observations"
            report = payload["report"]
            assert report["program_digest"] == program.fingerprint
            assert len(report["areas"]) == 6
            assert not report["gate_accepted"] and not report["execution_authorized"]
            return {row["id"]: row["result"] for area in report["areas"] for row in area["requirements"]}

        first = read()
        assert first[migration.obligation_id] == first[governance.obligation_id] == "pass"
        assert first[destination.obligation_id] == "unknown"
        assert set(first.values()) == {"pass", "unknown"}

        other_source = replace(program, source_scope=replace(source, environment_id="different-cloud"))
        rejected = (
            ({"program_sha256": other_source.fingerprint}, True),
            ({"contract_sha256": "0" * 64}, True),
            ({"obligation_id": governance.obligation_id}, True),
            ({}, False),
        )
        for offset, (edit, stored) in enumerate(rejected, start=1):
            repository.save_envelope(signed(migration, f"wrong-artifact-{offset}",
                observation=at + timedelta(microseconds=offset), edited=edit, stored=stored))
            mismatched = read()
            assert mismatched[migration.obligation_id] == "unknown"
            assert mismatched[governance.obligation_id] == "pass"
        repository.save_envelope(signed(migration, "replacement-observation", observation=at + timedelta(microseconds=5)))
        assert read()[migration.obligation_id] == "pass"
        repository.save_envelope(signed(migration, "changed-migration",
            observation=at + timedelta(microseconds=6), revision=replace(revisions, configuration="f" * 64)))
        changed = read()
        assert changed[migration.obligation_id] == "unknown"
        assert changed[governance.obligation_id] == "pass"
        repository.save_envelope(signed(governance, "duplicate-observation"))
        assert read()[governance.obligation_id] == "unknown"
        publish_trust(2, replace(trust, revoked=True))
        assert set(read().values()) == {"unknown"}
        spec["contract_sha256"] = "0" * 64
        assert client.get(url, headers=headers).json()["report"] is None



def test_native_readiness_checks_client_receipts_against_the_registered_budget(service):
    plane, tenant, app = service["plane"], service["tenant"], service["app"]
    contract = service["world"]["contract"]
    source = ResourceScope(tenant, app, "cloud-a", "orders")
    target = replace(source, environment_id="onprem")
    revision = RevisionSet(*("a" * 64,) * 4)
    at = (plane.clock() - timedelta(seconds=2)).replace(microsecond=0)
    expiry = at + timedelta(minutes=2)
    base = six_area_program(source, target, revision, issued_at=at, valid_until=expiry)
    item = VerificationObligation("migration:client-receipts", target, Gate.POSTFLIGHT, CLIENT_COMPLETION_VERIFIER)
    program = replace(base, requirements=base.requirements + (
        ProgramRequirement(MigrationArea.MIGRATION, item, "Independently reconciled client receipts"),
    ))
    lifecycle = PostgresLifecycleRepository(service["connect"], tenant_id=tenant)
    pg_programs = PostgresMigrationProgramRepository(lifecycle)
    pg_programs.save_program(program, actor_id="test-publisher")
    saved = plane.register(service["people"][Role.REGISTRAR], registry_codec.kind_of(contract),
                          registry_codec.subject_of(contract), registry_codec.encode(contract), expected_revision=0)
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="client-observer", key_id="test-key")
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (target,),
                         (item.verifier_version,), at - timedelta(seconds=1), expiry)
    PostgresVerifierRegistry(service["connect"], tenant_id=tenant, application_id=app).publish(
        VerifierTrustChange(tenant, app, 1, trust, "requester", "approver", "client measurement",
                            at, expiry),
    )
    spec = {"program_sha256": program.fingerprint, "contract_sha256": saved.digest,
            "issuers": {item.verifier_version: signer.issuer_id}}
    reader = OperationalReadModels([{"tenant_id": tenant, "application_id": app, "health": None,
                                     "cost": None, "migration_program": spec}])
    issuer = Issuer()
    auth = BearerAuthenticator(issuer=ISSUER, audience=AUDIENCE, fetch_jwks=issuer.jwks)
    url = f"/v1/tenants/{tenant}/applications/{app}/migration-readiness"
    observations = PostgresEvidenceObservations(service["connect"], tenant_id=tenant)
    signed = PostgresSignedEvidence(service["connect"], tenant_id=tenant)
    bounds = contract.document["spec"]["availability"]
    projection = {
        "method": "reconciled_client_receipts_v1", "latency_budget_ref": bounds["latency_budget_ref"],
        "report_sha256": "e" * 64, "scheduled": 120, "first_attempt_accepted": 120, "client_confirmed": 120,
        "database_reconciled": 120, "maximum_completion_ms": bounds["max_client_completion_wait_ms"],
        "write_admission_pause_ms": bounds["max_write_admission_pause_ms"],
    }
    with TestClient(create_app(plane, auth, operational_reads=reader)) as client:
        statuses = (
            ({"observation": "route only"}, "unknown"),
            (projection | {"client_confirmed": 119}, "unknown"),
            (projection | {"maximum_completion_ms": bounds["max_client_completion_wait_ms"] + 1}, "unknown"),
            (projection, "pass"),
            (projection | {"latency_budget_ref": "different"}, "unknown"),
        )
        for index, (observed, expected) in enumerate(statuses):
            stamp = at + timedelta(microseconds=index)
            artifact = observations.record(app, item.obligation_id,
                bind_program_observation(program, saved.digest, item.obligation_id, observed))
            evidence = EvidenceRecord(f"client-case-{index}", item.obligation_id, target,
                revision, item.verifier_version, stamp, expiry, VerificationResult.PASS, "client-receipts", artifact)
            signed.save_envelope(signer.sign(evidence, issued_at=stamp))
            response = client.get(url, headers=issuer.token(tenant, "auditor"))
            report = response.json()["report"]
            row = next(row for group in report["areas"] for row in group["requirements"] if row["id"] == item.obligation_id)
            assert response.status_code == 200 and row["result"] == expected
            assert not report["execution_authorized"]
            if expected == "pass":
                assert row["proof"]["client_completion"] == {
                    "requests": 120, "maximum_completion_ms": bounds["max_client_completion_wait_ms"],
                    "completion_budget_ms": bounds["max_client_completion_wait_ms"],
                    "write_admission_pause_ms": bounds["max_write_admission_pause_ms"],
                    "write_pause_budget_ms": bounds["max_write_admission_pause_ms"],
                }
            else:
                assert "proof" not in row

    # The same signed summary shape is required independently by phase storage.
    step = PlanStep("readback", target, "client-check", "observe", "{}", "registered")
    actions = (PhaseAction(step.adapter_id, step.action, MigrationPhase.POSTCHECK),)
    phase = compile_migration_phase(program, MigrationPhase.POSTCHECK, plan_id="postcheck", created_by="planner",
                                   steps=(step,), action_registry=actions, valid_until=expiry)
    with pytest.raises(ContractError, match="current program and service contract"):
        pg_programs.require_evidence(phase, (evidence,))
    valid_artifact = observations.record(app, item.obligation_id,
        bind_program_observation(program, saved.digest, item.obligation_id, projection))
    pg_programs.require_evidence(phase, (replace(evidence, artifact_digest=valid_artifact),))


def test_native_readiness_verifies_one_run_and_its_completed_phases(service, now, adapter):
    from test_migration_phase_runner import runner

    plane, tenant, app = (service[key] for key in ("plane", "tenant", "app"))
    contract = service["world"]["contract"]
    registered = plane.register(service["people"][Role.REGISTRAR], registry_codec.kind_of(contract),
                                registry_codec.subject_of(contract), registry_codec.encode(contract), expected_revision=0)
    source = ResourceScope(tenant, app, "cloud-a", "orders")
    target = replace(source, environment_id="onprem")
    revisions = RevisionSet(*("b" * 64,) * 4)
    expiry = now + timedelta(minutes=10)
    run = {"run_id": "trial-one", "cutover_operation_id": "cutover-one", "postcheck_operation_id": "postcheck-one"}
    base = six_area_program(source, target, revisions, issued_at=now - timedelta(seconds=1), valid_until=expiry, run=run)
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="run-verifier", key_id="test-key")
    client_obligation = VerificationObligation(
        "migration:client-receipts", target, Gate.POSTFLIGHT, CLIENT_COMPLETION_VERIFIER,
    )
    requirements = base.requirements + (ProgramRequirement(MigrationArea.MIGRATION, client_obligation,
                                                           "Independent client completion"),)
    obligations = tuple(req.obligation for req in requirements)
    verifiers = tuple(o.verifier_version for o in obligations)
    program = replace(base, requirements=requirements, service_contract_digest=registered.digest,
                      verifier_issuers=tuple(sorted(dict.fromkeys(verifiers, signer.issuer_id).items())))
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (target,), verifiers,
                         now - timedelta(seconds=3), expiry)
    PostgresVerifierRegistry(service["connect"], tenant_id=tenant, application_id=app).publish(
        VerifierTrustChange(tenant, app, 1, trust, "requester", "approver", "one run attestor", now, expiry),
    )
    lifecycle = PostgresLifecycleRepository(service["connect"], tenant_id=tenant)
    programs = PostgresMigrationProgramRepository(lifecycle)
    operations = PostgresOperationRepository(lifecycle)
    issuer = Issuer()
    auth = BearerAuthenticator(issuer=ISSUER, audience=AUDIENCE, fetch_jwks=issuer.jwks)
    registration_base = f"/v1/tenants/{tenant}/applications/{app}/migration-programs/"
    with TestClient(create_app(plane, auth)) as client:
        registrar = issuer.token(tenant, "registrar")
        registration = {"program": program.document}
        assert client.put(registration_base + program.fingerprint, headers=issuer.token(tenant, "attestor"),
                          json=registration).status_code == 403
        assert client.put(registration_base.replace(f"/{app}/", "/other-app/") + program.fingerprint,
                          headers=registrar, json=registration).status_code == 403
        wrong_contract = replace(program, service_contract_digest="f" * 64)
        assert client.put(registration_base + wrong_contract.fingerprint, headers=registrar,
                          json={"program": wrong_contract.document}).status_code == 422
        assert client.put(registration_base + "0" * 64, headers=registrar, json=registration).status_code == 422
        for _ in range(2):
            response = client.put(registration_base + program.fingerprint, headers=registrar, json=registration)
            assert response.status_code == 200, response.text
            assert response.json() == {"program_sha256": program.fingerprint, "service_contract_sha256": registered.digest,
                                       "run_sha256": program_run_digest(run), "execution_authorized": False}
    with lifecycle.transaction() as conn:
        assert conn.execute("""SELECT count(*) FROM sova_control.lifecycle_audit
            WHERE action='migration_program_created' AND record_id=%s""", (program.fingerprint,)).fetchone() == (1,)
    phases = {}
    for phase in (MigrationPhase.CUTOVER, MigrationPhase.POSTCHECK):
        step = PlanStep(str(phase), target, "test-ingress", "set_ingress", '{"blocked":true}', "readback")
        actions = (PhaseAction(step.adapter_id, step.action, phase),)
        binding = compile_migration_phase(program, phase, created_by="planner", plan_id=f"plan-{phase}",
                                          steps=(step,), action_registry=actions, valid_until=expiry)
        lifecycle.save_plan(binding.plan)
        programs.save_binding(binding, action_registry=actions, actor_id="program-publisher")
        approval_id = f"human-approval-{phase}"
        lifecycle.save_approval(app, binding.plan.plan_id, approval_id,
                                PlanApproval(binding.plan.fingerprint, "approver", binding.plan.purpose, expiry))
        operations.submit(OperationRequest(tenant, app, run[f"{phase}_operation_id"], binding.plan.plan_id,
                          binding.plan.fingerprint, approval_id, 1, "operator", f"once-{phase}"))
        phases[phase] = binding, actions
    observations = PostgresEvidenceObservations(service["connect"], tenant_id=tenant)
    signed = PostgresSignedEvidence(service["connect"], tenant_id=tenant)
    availability = contract.document["spec"]["availability"]
    summary = {
        "method": "reconciled_client_receipts_v1", "latency_budget_ref": availability["latency_budget_ref"],
        "report_sha256": "e" * 64, "scheduled": 120, "first_attempt_accepted": 120, "client_confirmed": 120,
        "database_reconciled": 120, "maximum_completion_ms": 100, "write_admission_pause_ms": 20,
    }

    def publish(item, offset, reference):
        stamp = now - timedelta(microseconds=10 - offset)
        details = summary if item == client_obligation else {
            "report_sha256": sha256(item.obligation_id.encode()).hexdigest(),
        }
        artifact = bind_program_observation(program, registered.digest, item.obligation_id, details, run=run)
        if reference is None:
            artifact.pop("run")
            artifact["artifact_type"] = "migration_program_observation_v1"
        elif reference != run:
            artifact["run"] = reference
        fingerprint = sha256(observation_text(artifact).encode()).hexdigest()
        proof = EvidenceRecord(f"{item.obligation_id}-{offset}", item.obligation_id, target, revisions,
                               item.verifier_version, stamp, expiry, VerificationResult.PASS, "controlled-test", fingerprint)
        envelope = signer.sign(proof, issued_at=stamp)
        body = {"envelope": envelope.document, "artifact": artifact}
        response = client.post(publish_url, headers=publisher, json=body)
        if reference == run:
            assert response.status_code == 201, response.text
            assert response.json() == {"evidence_id": proof.evidence_id, "artifact_sha256": fingerprint,
                                       "program_sha256": program.fingerprint, "authorizes_execution": False}
        else:
            assert response.status_code == 422
            assert observations.get(app, fingerprint) is None
            # Exercise the fail-closed reader with a newer legacy producer on
            # the same channel, even though the native publisher rejects it.
            assert observations.record(app, item.obligation_id, artifact) == fingerprint
            signed.save_envelope(envelope)
        return proof

    spec = {"program_sha256": program.fingerprint, "contract_sha256": registered.digest,
            "issuers": dict.fromkeys(verifiers, signer.issuer_id), "run": run}
    reader = OperationalReadModels([{"tenant_id": tenant, "application_id": app, "health": None,
                                    "cost": None, "migration_program": spec}])
    url = f"/v1/tenants/{tenant}/applications/{app}/migration-readiness"
    publish_url = url.replace("migration-readiness", "migration-observations")
    headers = issuer.token(tenant, "auditor")
    publisher = issuer.token(tenant, "attestor")
    with TestClient(create_app(plane, auth, operational_reads=reader)) as client:
        def read():
            response = client.get(url, headers=headers)
            assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
            report = response.json()["report"]
            assert not report["execution_authorized"]
            return report["run_verification"]

        assert client.post(publish_url, headers=headers, json={}).status_code == 403
        evidence = tuple(publish(it, 1, run) for it in obligations)
        initial = evidence[0]
        stored = observations.get(app, initial.artifact_digest)["observation"]
        duplicate = {"envelope": signer.sign(initial, issued_at=initial.observed_at).document, "artifact": stored}
        assert client.post(publish_url, headers=publisher, json=duplicate).status_code == 201
        tampered = stored | {"observation": {"report_sha256": "f" * 64}}
        assert client.post(publish_url, headers=publisher, json=duplicate | {"artifact": tampered}).status_code == 422
        forged = duplicate["envelope"] | {"signature": "0" * 128}
        assert client.post(publish_url, headers=publisher, json=duplicate | {"envelope": forged}).status_code == 422
        changed_digest = sha256(observation_text(tampered).encode()).hexdigest()
        conflicting = signer.sign(replace(initial, artifact_digest=changed_digest), issued_at=initial.observed_at)
        assert client.post(publish_url, headers=publisher,
                           json={"envelope": conflicting.document, "artifact": tampered}).status_code == 409
        assert observations.get(app, changed_digest) is None
        extra = stored | {"observation": {"report_sha256": "f" * 64, "entry": "unexpected example data"}}
        extra_digest = sha256(observation_text(extra).encode()).hexdigest()
        extra_proof = signer.sign(replace(initial, evidence_id="unexpected-data", artifact_digest=extra_digest),
                                  issued_at=initial.observed_at)
        assert client.post(publish_url, headers=publisher,
                           json={"envelope": extra_proof.document, "artifact": extra}).status_code == 422
        assert observations.get(app, extra_digest) is None
        with lifecycle.transaction() as conn:
            assert conn.execute("""SELECT count(*) FROM sova_control.lifecycle_audit
                                   WHERE action='migration_observation_published'""").fetchone() == (25,)
        foreign_signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="other-verifier", key_id="test-key")
        other_trust = replace(trust, issuer_id=foreign_signer.issuer_id, public_key_hex=foreign_signer.public_key_hex)
        PostgresVerifierRegistry(service["connect"], tenant_id=tenant, application_id=app).publish(
            VerifierTrustChange(tenant, app, 1, other_trust, "requester", "approver", "another trusted verifier", now, expiry),
        )
        wrong_channel = replace(initial, evidence_id="foreign-channel")
        wrong_envelope = foreign_signer.sign(wrong_channel, issued_at=wrong_channel.observed_at)
        assert client.post(publish_url, headers=publisher,
                           json={"envelope": wrong_envelope.document, "artifact": stored}).status_code == 422
        signed.save_envelope(wrong_envelope)
        with pytest.raises(ContractError, match="another verifier channel"):
            programs.require_evidence(phases[MigrationPhase.CUTOVER][0], (wrong_channel, *evidence[1:]),
                                      operation_id=run["cutover_operation_id"])
        assert read()["reason"] == "cutover_unverified"
        other_run = publish(obligations[0], 2, run | {"run_id": "foreign-run"})
        assert read()["reason"] == "evidence_missing"
        publish(obligations[0], 3, run | {"postcheck_operation_id": "other-operation"})
        assert read()["reason"] == "evidence_missing"
        legacy = publish(obligations[0], 4, None)
        assert read()["reason"] == "evidence_missing"
        cutover_binding, _ = phases[MigrationPhase.CUTOVER]
        with pytest.raises(ContractError, match="superseded"):
            programs.require_evidence(cutover_binding, evidence, operation_id=run["cutover_operation_id"])
        with pytest.raises(ContractError, match="mixes different"):
            programs.require_evidence(cutover_binding, (legacy, *evidence[1:]),
                                      operation_id=run["cutover_operation_id"])
        with pytest.raises(ContractError, match="no phase evidence"):
            programs.require_evidence(cutover_binding, (), operation_id=run["cutover_operation_id"])
        with pytest.raises(ContractError, match="compiled migration run"):
            bind_program_observation(program, registered.digest, obligations[0].obligation_id,
                                     {"report_sha256": "f" * 64})
        latest = publish(obligations[0], 5, run)
        current = (latest, *evidence[1:])
        cutover_binding, _ = phases[MigrationPhase.CUTOVER]
        postcheck_binding, _ = phases[MigrationPhase.POSTCHECK]
        with pytest.raises(ContractError, match="different migration runs"):
            programs.require_evidence(cutover_binding, (other_run, *current[1:]),
                                      operation_id=run["cutover_operation_id"])
        with pytest.raises(ContractError, match="differs from the signed migration run"):
            programs.require_evidence(cutover_binding, current, operation_id="other-cutover")
        with pytest.raises(ContractError, match="no verified cutover"):
            programs.require_evidence(postcheck_binding, current, operation_id=run["postcheck_operation_id"])
        receipts = {}
        for phase in (MigrationPhase.CUTOVER, MigrationPhase.POSTCHECK):
            services = programs, operations, PostgresExecutionOwnership(lifecycle)
            binding, actions = phases[phase]
            with lifecycle.transaction() as conn:
                database_now = conn.execute("SELECT clock_timestamp()").fetchone()[0]
            def observed_now():
                # Preserve causal ordering across the two already registered
                # operations while using a fresh time for delayed readbacks.
                return max(database_now, datetime.now(UTC) - timedelta(seconds=1))

            engine = runner((programs, binding, actions, current), services, database_now, clock=observed_now,
                            governance_guard=lambda *_: observed_now() + timedelta(seconds=45))
            ended = engine.run(app, run[f"{phase}_operation_id"], owner_id="worker", evidence=current,
                               adapter_factory=lambda *_: type(adapter)())
            _, stored_phase = programs.get_phase_completion(operations, app, run[f"{phase}_operation_id"])
            assert stored_phase.run_digest == program_run_digest(run) and stored_phase.document["schema_version"] == 2
            receipts[str(phase)] = ended["completion_digest"]
            if phase == MigrationPhase.CUTOVER:
                assert read()["reason"] == "postcheck_unverified"
        assert read() == {
            "run_id": "trial-one", "reason": None, "status": "verified",
            "phase_receipts": receipts,
        }
        PostgresSecurityHolds(service["connect"], tenant_id=tenant).open_hold(
            SecurityHold("held", target, "security", "Controlled hold after postcheck", now),
        )
        assert read()["reason"] == "active_security_hold"
