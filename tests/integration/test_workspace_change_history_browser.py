"""Real PKCE/browser and isolated native database with synthetic observations and billing."""

import pytest
from test_order_http_handoff import http_business as http_business  # noqa: F401

pytestmark = pytest.mark.postgres


def scoped_billing_projections(directory, scope, collected_at, valid_until):
    import csv
    import hashlib
    import json
    from io import StringIO

    from qualification_private_files import private_file
    from sova.service.focus_billing import compile_focus_projection, publish_projection

    registrations = []
    for provider, name, currency, billed, effective in (
        ("aws", "Amazon Web Services", "USD", "12.50", "10.00"),
        ("gcp", "Google Cloud", "KRW", "12400", "10700"),
        ("azure", "Microsoft", "JPY", "1860", "1430"),
    ):
        row = {
            "ProviderName": name, "BillingAccountId": "fixture-private-billing-account",
            "SubAccountId": "fixture-private-sub-account", "BillingPeriodStart": "2026-11-01",
            "BillingPeriodEnd": "2026-12-01", "BillingCurrency": currency, "BilledCost": billed,
            "EffectiveCost": effective, "Tags": json.dumps(dict(zip(("tenant", "app"), scope, strict=True))),
        }
        unrelated = row | {"Tags": json.dumps({"tenant": scope[0], "app": "unselected-app"}),
                           "BilledCost": "987654.32"}
        stream = StringIO(newline="")
        writer = csv.DictWriter(stream, row.keys())
        writer.writeheader()
        writer.writerows([row, unrelated] if provider != "azure" else [unrelated])
        export = private_file(directory / f"{provider}-focus.csv", stream.getvalue())
        binding = {
            "provider": provider, "provider_name": name, "environment_id": f"{provider}-billing-fixture",
            "file": str(export), "file_sha256": hashlib.sha256(export.read_bytes()).hexdigest(),
            "billing_account_id": row["BillingAccountId"], "sub_account_id": row["SubAccountId"],
            "currency": currency, "period_start": row["BillingPeriodStart"], "period_end": row["BillingPeriodEnd"],
            "collected_at": collected_at.isoformat(), "valid_until": valid_until.isoformat(),
            "tenant_tag": "tenant", "application_tag": "app",
        }
        projection = compile_focus_projection(binding, scope)
        encoded = (json.dumps(projection) + "\n").encode()
        path = directory / f"{provider}-projection.json"
        publish_projection(path, encoded)
        registrations.append(binding | {"format": projection["format"], "file": str(path),
                                        "file_sha256": hashlib.sha256(encoded).hexdigest()})
    return registrations


def test_real_pkce_browser_reads_history_and_scoped_billing(postgres_database, http_business, tmp_path):
    from dataclasses import replace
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
    from sova.domain.evidence import EvidenceRecord, Gate, RevisionSet, VerificationObligation, VerificationResult
    from sova.domain.migration_program import (
        CLIENT_COMPLETION_VERIFIER, MigrationArea, ProgramRequirement, bind_program_observation, six_area_program,
    )
    from sova.domain.signed_evidence import VerifierTrust
    from sova.domain.verifier_registry import VerifierTrustChange
    from sova.service.control_plane import Principal, Role
    from sova.service.direct_cloud_reads import RATE_PROFILES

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
    receipt_check = VerificationObligation("migration:client-receipts", program.target_scope,
                                           Gate.POSTFLIGHT, CLIENT_COMPLETION_VERIFIER)
    program = replace(program, requirements=program.requirements + (
        ProgramRequirement(MigrationArea.MIGRATION, receipt_check, "클라이언트 업무 완료 시간"),
    ))
    lifecycle = PostgresLifecycleRepository(h.connect, tenant_id=h.tenant)
    PostgresMigrationProgramRepository(lifecycle).save_program(program, actor_id="browser-program-publisher")
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="browser-verifier", key_id="browser-test-key")
    obligation = program.requirements[0].obligation
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (obligation.scope,),
                         (obligation.verifier_version, receipt_check.verifier_version), at, until)
    registry = PostgresVerifierRegistry(h.connect, tenant_id=h.tenant, application_id=h.app)
    registry.publish(VerifierTrustChange(h.tenant, h.app, 1, trust, "test-requester", "test-approver",
                                        "Browser assurance observation", at, at + timedelta(minutes=1)))
    run = {"run_id": "browser-observed-run", "cutover_operation_id": "browser-cutover",
           "postcheck_operation_id": "browser-postcheck"}
    artifact = bind_program_observation(program, contract.digest, obligation.obligation_id,
                                        {"fixture_status": 200}, run=run)
    observations = PostgresEvidenceObservations(h.connect, tenant_id=h.tenant)
    artifact_digest = observations.record(h.app, obligation.obligation_id, artifact)
    evidence = EvidenceRecord("browser-target-http-proof", obligation.obligation_id, obligation.scope,
        program.revisions, obligation.verifier_version, at, until, VerificationResult.PASS,
        "synthetic-signed-readback", artifact_digest)
    evidence_store = PostgresSignedEvidence(h.connect, tenant_id=h.tenant)
    evidence_store.save_envelope(signer.sign(evidence, issued_at=at))
    budgets = record.document["spec"]["availability"]
    complete = bind_program_observation(program, contract.digest, receipt_check.obligation_id, {
        "method": "reconciled_client_receipts_v1", "latency_budget_ref": budgets["latency_budget_ref"],
        "report_sha256": hashlib.sha256(b"synthetic browser target readback").hexdigest(),
        "scheduled": 120, "first_attempt_accepted": 120, "client_confirmed": 120, "database_reconciled": 120,
        "maximum_completion_ms": 1250, "write_admission_pause_ms": 250,
    }, run=run)
    completion_digest = observations.record(h.app, receipt_check.obligation_id, complete)
    measurement = replace(evidence, evidence_id="browser-client-completion",
                          obligation_id=receipt_check.obligation_id, verifier_version=receipt_check.verifier_version,
                          artifact_digest=completion_digest)
    evidence_store.save_envelope(signer.sign(measurement, issued_at=at))
    older = at - timedelta(days=2)
    prices = []
    for provider, observed, hourly in (("aws", at, "0.026"), ("azure", older, "0.106")):
        region, machine, url = RATE_PROFILES[provider]
        prices.append({"provider": provider, "region": region, "machine": machine, "source_url": url,
                       "hourly_usd": hourly, "observed_at": observed.isoformat(), "source_sha256": "c" * 64})
    pricing = private_file(tmp_path / "public-rate-fixture.json", json.dumps({
        "version": 2, "kind": "public_vm_hourly_rates", "currency": "USD",
        "observed_at": older.isoformat(), "rates": prices,
    }))
    registration = private_file(tmp_path / "observations.json", json.dumps({"version": 1, "applications": [{
        "tenant_id": h.tenant, "application_id": h.app, "health": None, "cost": None,
        "cross_cloud": {"run_id": run["run_id"], "monitoring_file": None, "pricing_file": str(pricing)},
        "focus_billing": scoped_billing_projections(tmp_path, (h.tenant, h.app), at, until),
        "migration_program": {"program_sha256": program.fingerprint, "contract_sha256": contract.digest, "run": run,
                              "issuers": {method: signer.issuer_id for method in trust.allowed_verifiers}},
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
                      "run": run["run_id"],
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
            assert report["bounded_client_completion_visible"]
            assert report["incomplete_run_visible"]
            assert report["billing_http_status"] == 200 and report["scoped_billing_visible"]
            assert report["provider_rate_capture_visible"] is True
            assert report["logout_cleared"] and report["persistent_tokens_absent"]
            report.update(aws_vm_migration=False, operational_qualification=False,
                          fixture_events=True, fixture_inventory=True, fixture_billing_exports=True, fixture_public_rates=True,
                          screenshot_sha256=hashlib.sha256((visible / "history.png").read_bytes()).hexdigest())
            (visible / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    finally:
        h.stop_api()
