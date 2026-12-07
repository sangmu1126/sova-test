"""Exercise a rolling schema change against actual pre-budget data and privileges."""

from hashlib import sha256
import json
import os
from pathlib import Path
from types import SimpleNamespace

import psycopg
import pytest

from sova.adapters.postgres_ai_dispatch import PostgresAIDispatch
from sova.domain.contracts import ContractError, ResourceScope
from sova.ports.plans import RepositoryConflict
from sova.service import schema

pytestmark = pytest.mark.postgres
MIGRATION = "postgres_ai_dispatch_budget_v1.sql"
APP, ENDPOINT = "orders", "summary"
POLICY = SimpleNamespace(fingerprint="a" * 64)
DEPLOYMENT = SimpleNamespace(endpoint_id=ENDPOINT, deployment_revision="b" * 64)


def test_ai_dispatch_upgrade_preserves_receipts_replay_and_budgets(monkeypatch):
    dsn = os.environ.get("SOVA_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("SOVA_TEST_POSTGRES_DSN is required for an actual schema upgrade")
    migrations = schema.MIGRATIONS
    previous = migrations[:migrations.index(MIGRATION)]
    role, primary, other = "sova_ai_upgrade", "tenant-primary", "tenant-other"
    scope = ResourceScope(primary, APP, "private-source", ENDPOINT)
    alternate = ResourceScope(primary, APP, "private-target", ENDPOINT)
    other_scope = ResourceScope(other, APP, scope.environment_id, ENDPOINT)

    with psycopg.connect(dsn) as admin:
        assert admin.execute("SELECT current_setting('cluster_name'),current_database()").fetchone() == (
            "sova-persistence-test", "sova_test",
        )
        assert admin.execute("SELECT to_regclass('sova_control.schema_migrations')").fetchone() == (None,)
        admin.commit()
        with monkeypatch.context() as old_schema:
            old_schema.setattr(schema, "MIGRATIONS", previous)
            assert schema.apply(admin) == list(previous)
        with admin.transaction():
            assert admin.execute("""SELECT count(*) FROM information_schema.columns WHERE table_schema='sova_control'
                AND table_name='ai_text_dispatches' AND column_name='reserved_output_tokens'""").fetchone() == (0,)
            admin.execute("CREATE ROLE sova_ai_upgrade LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT")
        schema.grant_runtime(admin, role)

    def connect():
        return psycopg.connect(dsn, user=role)

    with connect() as conn:
        conn.execute("SELECT set_config('sova.tenant_id',%s,true)", (primary,))
        before = conn.execute("""INSERT INTO sova_control.ai_text_dispatches
            (tenant_id,application_id,request_id,endpoint_id,policy_digest,deployment_revision,environment_id)
            VALUES(%s,%s,'legacy-validated',%s,%s,%s,%s),
                  (%s,%s,'legacy-unresolved',%s,%s,%s,%s) RETURNING request_id,reserved_at""",
                              (primary, APP, ENDPOINT, POLICY.fingerprint, DEPLOYMENT.deployment_revision,
                               scope.environment_id, primary, APP, ENDPOINT, POLICY.fingerprint,
                               DEPLOYMENT.deployment_revision, alternate.environment_id)).fetchall()
        validated_at = conn.execute("""INSERT INTO sova_control.ai_text_validations
            (tenant_id,application_id,request_id,validated_at)
            VALUES(%s,%s,'legacy-validated',clock_timestamp()) RETURNING validated_at""", (primary, APP)).fetchone()[0]

    with psycopg.connect(dsn) as admin:
        assert schema.apply(admin) == list(migrations[len(previous):])
        assert schema.apply(admin) == []
        checksums = dict(admin.execute("SELECT name,sha256 FROM sova_control.schema_migrations"))
        assert checksums == {name: sha256(schema.text_of(name).encode()).hexdigest() for name in migrations}

    ledger = PostgresAIDispatch(connect)
    validated = ledger.read_receipt(scope, "legacy-validated")
    unresolved = ledger.read_receipt(alternate, "legacy-unresolved")
    assert validated["reserved_at"] == dict(before)["legacy-validated"].isoformat()
    assert validated["validated_at"] == validated_at.isoformat()
    assert unresolved["reserved_at"] == dict(before)["legacy-unresolved"].isoformat()
    assert validated["state"] == "validated" and unresolved["state"] == "reserved"
    assert validated["reserved_output_tokens"] is None and unresolved["reserved_output_tokens"] is None
    assert ledger.read_receipt(alternate, "legacy-validated") is None
    assert ledger.read_receipt(other_scope, "legacy-validated") is None

    limits = {"daily_limit": 10, "endpoint": DEPLOYMENT, "policy": POLICY,
              "output_tokens": 32, "daily_token_limit": 1056}
    with pytest.raises(RepositoryConflict, match="already reserved"):
        ledger.reserve(alternate, request_id="legacy-validated", **limits)
    with pytest.raises(ContractError, match="unresolved dispatch reservations"):
        ledger.reserve(scope, request_id="blocked-unresolved", unresolved_limit=1, **limits)
    ledger.reserve(alternate, request_id="new-reservation", **limits)
    with pytest.raises(ContractError, match="daily output reservation"):
        ledger.reserve(scope, request_id="blocked-daily", **limits)
    assert ledger.read_receipt(scope, "blocked-daily") is None
    ledger.reserve(other_scope, request_id="new-reservation", unresolved_limit=1,
                   **(limits | {"daily_token_limit": 32}))
    assert ledger.read_receipt(alternate, "new-reservation")["reserved_output_tokens"] == 32
    assert ledger.read_receipt(other_scope, "new-reservation")["reserved_output_tokens"] == 32

    if output := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
        Path(output, "ai-dispatch-schema-upgrade.json").write_text(json.dumps({
            "prior_migration_count": len(previous), "applied": list(migrations[len(previous):]),
            "current_migration_count": len(migrations), "idempotent_second_apply": True,
            "historical_receipts_preserved": 2, "per_legacy_reservation_tokens": 512,
            "replay_rejected_across_environments": True, "unresolved_budget_denied": True,
            "daily_budget_denied": True, "other_tenant_unaffected": True, "provider_calls": 0,
        }, indent=2) + "\n")
