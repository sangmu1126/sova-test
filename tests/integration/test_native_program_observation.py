"""Native HTTP readiness from stored programs, current signatures and role grants."""

from dataclasses import replace
from datetime import timedelta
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
from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations
from sova.adapters.postgres_migration_programs import PostgresMigrationProgramRepository
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.adapters.registration import registry_codec
from sova.domain.contracts import ResourceScope
from sova.domain.evidence import EvidenceRecord, RevisionSet, VerificationResult
from sova.domain.migration_program import bind_program_observation, six_area_program
from sova.domain.signed_evidence import VerifierTrust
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
