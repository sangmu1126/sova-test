"""Use two independent PostgreSQL servers as the evidence producers, and a real gate."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg.conninfo import conninfo_to_dict
import pytest

from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner, Ed25519EvidenceVerifier
from sova.adapters.postgres_governance import PostgresSecurityHolds
from sova.adapters.postgres_protection_parity import PostgresProtectionParity
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.tls_protection_probe import PostgresTLSPeer, REQUIREMENT, VERIFIER, observe_postgres_tls
from sova.application.protection_parity import ProtectionParityGuard
from sova.application.signed_evidence import SignedEvidenceAuthority
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.evidence import VerificationResult
from sova.domain.governance import ControlFamily
from sova.domain.protection_parity import Availability, ProtectionEndpoint, ProtectionPolicy, ProtectionRequirement
from sova.domain.protection_profiles import ProtectionObjective, ProtectionProfile
from sova.domain.signed_evidence import VerifierTrust


pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls, pytest.mark.skipif(
    os.environ.get("SOVA_TEST_LIVE_PROTECTION") != "1", reason="requires run-owned isolated PostgreSQL servers",
)]


def test_separate_postgres_tls_proofs_are_stored_and_used_by_the_same_plan(
        postgres_bundle, postgres_database, second_postgres_database):
    lifecycle, previous, _, _, _ = postgres_bundle
    tenant, app = lifecycle.tenant_id, previous.application_id

    def clock():
        # Fixture records must not run ahead of the actual DB clock.
        return datetime.now(UTC) - timedelta(seconds=1)

    now = clock()
    valid_until = now + timedelta(minutes=5)
    profile = ProtectionProfile("isolated-postgres-tls", 1, (
        ProtectionObjective(REQUIREMENT, ControlFamily.ENCRYPTION, (VERIFIER,)),
    ))
    peers, endpoints = {}, {}
    for side, dsn, environment_digest in (("source", postgres_database[0], "a" * 64),
                                          ("target", second_postgres_database, "b" * 64)):
        params = conninfo_to_dict(dsn)
        assert params["hostaddr"] == "127.0.0.1" and params["sslmode"] == "verify-full"
        scope = ResourceScope(tenant, app, f"{side}-fixture", f"{side}-postgres")
        peer = PostgresTLSPeer(scope, params["hostaddr"], int(params["port"]),
                               f"{side}-db.sova.test", Path(params["sslrootcert"]).read_text())
        peers[side] = peer
        endpoints[side] = ProtectionEndpoint(scope, "onprem", "postgres-tls", Availability.AVAILABLE,
            Availability.AVAILABLE, environment_digest, peer.configuration_digest, "d" * 64, VERIFIER)
    assert peers["source"].ca_pem != peers["target"].ca_pem
    requirement = ProtectionRequirement(REQUIREMENT, ControlFamily.ENCRYPTION,
        "verify-peer-identity", endpoints["source"], endpoints["target"])
    policy = ProtectionPolicy(tenant, app, 1, (requirement,), now, valid_until, profile.fingerprint)
    plan = replace(previous, steps=(replace(previous.steps[0], scope=peers["target"].scope),),
                   obligations=(replace(previous.obligations[0], scope=peers["target"].scope),),
                   revisions=endpoints["target"].revisions(policy.fingerprint), valid_until=valid_until)
    repo = PostgresProtectionParity(lifecycle.connect, tenant_id=tenant)
    repo.publish_policy(policy, actor="fixture-policy-authority", expected_revision=0)

    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="fixture-observer", key_id="trial-key")
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex,
                          tuple(peer.scope for peer in peers.values()), (VERIFIER,), now, valid_until)
    record_store = PostgresSignedEvidence(lifecycle.connect, tenant_id=tenant)
    authority = SignedEvidenceAuthority(record_store, Ed25519EvidenceVerifier(lambda *_: trust), clock=clock)
    revisions = {ep.scope: ep.revisions(policy.fingerprint) for ep in endpoints.values()}
    measurements, records, saved = {}, [], []
    guard = ProtectionParityGuard(policy_provider=lambda _: repo.latest_policy(app),
        evidence_provider=lambda _: tuple(records), authenticate_policy=lambda record: record == repo.latest_policy(app),
        authenticate_evidence=authority.authenticate, profile_provider=lambda _: profile, current_revisions=revisions.__getitem__,
        holds=PostgresSecurityHolds(lifecycle.connect, tenant_id=tenant), clock=clock,
        record_assessment=lambda *args: saved.append(repo.record_assessment(*args)))

    for side, peer in peers.items():
        if side == "target":
            with pytest.raises(ContractError, match="blocks execution"):
                guard(plan, clock())
        measurement, evidence = observe_postgres_tls(policy, side, peer, clock)
        assert evidence.result == VerificationResult.PASS, measurement
        for probe in ("wrong_hostname", "untrusted_issuer"):
            assert measurement["checks"][probe]["outcome"] == "certificate_refused"
        measurements[side] = {"checks": measurement["checks"], "artifact_sha256": evidence.artifact_digest}
        authority.ingest(signer.sign(evidence, issued_at=clock()))
        records.append(evidence)
    assert len({m["checks"]["positive"]["peer_sha256"] for m in measurements.values()}) == 2
    assert guard(plan, clock()) > clock()
    reloaded = PostgresProtectionParity(lifecycle.connect, tenant_id=tenant)
    assert reloaded.get_assessment(app, saved[0])["report"]["accepted"] is False
    assert reloaded.get_assessment(app, saved[-1])["report"]["accepted"] is True
    current = revisions[peers["target"].scope]
    revisions[peers["target"].scope] = replace(current, configuration="e" * 64)
    with pytest.raises(ContractError, match="revision changed"):
        guard(plan, clock())
    revisions[peers["target"].scope] = current
    trust = replace(trust, revoked=True)
    with pytest.raises(ContractError, match="revoked"):
        guard(plan, clock())

    if directory := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
        result = {"scope": "local-postgres-tls-only", "measurements": measurements,
                  "profile_sha256": profile.fingerprint, "policy_sha256": policy.fingerprint,
                  "plan_sha256": plan.fingerprint, "assessment_sha256": saved,
                  "missing_target_blocked": True, "revision_drift_blocked": True,
                  "verifier_revocation_blocked": True, "customer_production_qualified": False}
        dest = Path(directory) / "protection-gate.json"
        with os.fdopen(os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            json.dump(result, file, indent=2)
            file.write("\n")
