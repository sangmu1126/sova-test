"""Real PKCE/browser, isolated native database, synthetic observation input."""

import pytest
from test_order_http_handoff import http_business as http_business  # noqa: F401

pytestmark = pytest.mark.postgres


def test_real_pkce_browser_reads_native_history(postgres_database, http_business, tmp_path):
    import hashlib
    import json
    import os
    from datetime import UTC, datetime, timedelta
    from pathlib import Path
    import subprocess
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from qualification_runtime import RuntimeJourney
    from qualification_private_files import private_file
    from qualification_workspace_oidc import identity_provider
    from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
    from sova.adapters.postgres_change_feed import PostgresChangeFeed
    from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations
    from sova.adapters.postgres_migration_programs import PostgresMigrationProgramRepository
    from sova.adapters.postgres_plans import PostgresLifecycleRepository
    from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
    from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
    from sova.adapters.registration import registry_codec as codecs
    from sova.domain.change_impact import ChangeEvent, ChangeKind
    from sova.domain.contracts import ResourceScope
    from sova.domain.evidence import EvidenceRecord, RevisionSet, VerificationResult
    from sova.domain.migration_program import bind_program_observation, six_area_program
    from sova.domain.signed_evidence import VerifierTrust
    from sova.domain.verifier_registry import VerifierTrustChange
    from sova.service.control_plane import Principal, Role

    h = RuntimeJourney(postgres_database, http_business, tmp_path)
    h.case_name = "workspace-change-history"
    artifacts = Path(os.environ["SOVA_TEST_QUALIFICATION_ARTIFACTS"])
    visible = artifacts / "change-history-browser"
    visible.mkdir(mode=0o700)
    record = h.world["contract"]
    registrar = Principal("fixture-bootstrap", h.tenant, frozenset({Role.REGISTRAR}))
    contract = h.plane.register(registrar, "service_contract", h.app, codecs.encode(record), expected_revision=0)
    at = datetime.now(UTC) - timedelta(seconds=2)
    until = at + timedelta(minutes=16)
    program = six_area_program(ResourceScope(h.tenant, h.app, "aws", "browser-orders"),
        ResourceScope(h.tenant, h.app, "onprem", "browser-orders"), RevisionSet("a" * 64, "b" * 64, "c" * 64, "d" * 64),
        issued_at=at, valid_until=until)
    lifecycle = PostgresLifecycleRepository(h.connect, tenant_id=h.tenant)
    PostgresMigrationProgramRepository(lifecycle).save_program(program, actor_id="browser-program-publisher")
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="browser-verifier", key_id="browser-test-key")
    obligation = program.requirements[0].obligation
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (obligation.scope,),
                         (obligation.verifier_version,), at, until)
    registry = PostgresVerifierRegistry(h.connect, tenant_id=h.tenant, application_id=h.app)
    registry.publish(VerifierTrustChange(h.tenant, h.app, 1, trust, "test-requester", "test-approver",
                                        "Browser assurance observation", at, at + timedelta(minutes=1)))
    artifact = bind_program_observation(program, contract.digest, obligation.obligation_id, {"fixture_status": 200})
    artifact_digest = PostgresEvidenceObservations(h.connect, tenant_id=h.tenant).record(h.app, obligation.obligation_id, artifact)
    evidence = EvidenceRecord("browser-target-http-proof", obligation.obligation_id, obligation.scope,
        program.revisions, obligation.verifier_version, at, until, VerificationResult.PASS,
        "synthetic-signed-readback", artifact_digest)
    PostgresSignedEvidence(h.connect, tenant_id=h.tenant).save_envelope(signer.sign(evidence, issued_at=at))
    registration = private_file(tmp_path / "observations.json", json.dumps({"version": 1, "applications": [{
        "tenant_id": h.tenant, "application_id": h.app, "health": None, "cost": None,
        "migration_program": {"program_sha256": program.fingerprint, "contract_sha256": contract.digest,
                              "issuers": {obligation.verifier_version: signer.issuer_id}},
    }]}))
    h.environment["SOVA_OPERATIONAL_READ_MODELS_FILE"] = str(registration)
    event_id = "synthetic-browser-schema-change"
    feed = PostgresChangeFeed(h.connect, tenant_id=h.tenant)
    feed.record(ChangeEvent(event_id, h.tenant, h.app, ChangeKind.SCHEMA, "synthetic-source",
                            "synthetic-db", None, datetime.now(UTC)), collector_id="fixture-collector")
    feed.record(ChangeEvent("other-app-private-event", h.tenant, "unselected-app", ChangeKind.POLICY,
                            "synthetic-source", "private-resource", None, datetime.now(UTC)),
                collector_id="fixture-collector")
    try:
        # This checks authenticated UI presentation. Cold-start latency is
        # measured separately and is not a browser admission threshold.
        with identity_provider(h, startup_seconds=600) as idp:
            h.start_api()
            config = {"origin": h.origin, "idpOrigin": idp["origin"], "user": idp["users"]["planner"],
                      "application": h.app, "tenant": h.tenant, "event": event_id, "program": program.fingerprint,
                      "artifactDigest": artifact_digest,
                      "tools": os.environ["SOVA_TEST_RECOVERY_BROWSER_TOOLS"],
                      "executable": os.environ["SOVA_TEST_RECOVERY_BROWSER_EXECUTABLE"],
                      "directory": str(visible)}
            result = subprocess.run([os.environ["SOVA_TEST_RECOVERY_BROWSER_NODE"],
                str(Path(__file__).resolve().parents[1] / "qualification_change_history_browser.mjs")],
                input=json.dumps(config), capture_output=True, text=True, timeout=120)
            if result.returncode:
                # Never persist private stdin, passwords, bearer tokens or arbitrary JS diagnostics.
                (visible / "failure.json").write_text(json.dumps({"returncode": result.returncode}))
                raise AssertionError("History browser failed; see safe phase/result artifact")
            report = json.loads(result.stdout)
            assert report["pkce"] >= 1 and report["token_exchanges"] >= 1
            assert report["history_http_status"] == 200 and report["private_app_absent"]
            assert report["readiness_http_status"] == 200 and report["signed_readiness_visible"]
            assert report["artifact_digest_visible"]
            assert report["logout_cleared"] and report["persistent_tokens_absent"]
            report.update(aws_vm_migration=False, operational_qualification=False,
                          fixture_events=True, fixture_inventory=True,
                          screenshot_sha256=hashlib.sha256((visible / "history.png").read_bytes()).hexdigest())
            (visible / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    finally:
        h.stop_api()
