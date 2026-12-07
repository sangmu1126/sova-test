"""The control-plane schema: ordered migrations and the runtime role's grants.

``apply`` runs as the migration owner (never as the runtime role). Each
migration is applied once, in order, inside its own transaction, and recorded
with the SHA-256 of its text; a recorded migration whose text has changed
stops the run, since the database no longer matches what the code expects.
Concurrent runners (two deploy jobs) serialize on an advisory lock, so a
second runner finds the work done.

``grant_runtime`` gives the runtime role exactly what the adapters need:
SELECT and INSERT everywhere, and UPDATE only on the columns that move (heads,
leases, states). Nothing can delete, and history tables cannot be rewritten.
The role itself is created by the operator (it owns no object and bypasses no
row security; the adapters refuse to run otherwise).
"""

from hashlib import sha256
from importlib.resources import files

from psycopg import sql

from sova.adapters.sql_resources import migration_sql
from sova.domain.contracts import ContractError, identifier

LOCK = 0x50FA_0001
MIGRATIONS = (
    "postgres_lifecycle_v1.sql",
    "postgres_lifecycle_v2.sql",
    "postgres_handoff_claims_v1.sql",
    "postgres_handoff_authority_v1.sql",
    "postgres_change_feed_v1.sql",
    "postgres_change_feed_v2.sql",
    "postgres_change_feed_v3.sql",
    "postgres_compiled_plans_v1.sql",
    "postgres_operations_v1.sql",
    "postgres_monitoring_v1.sql",
    "postgres_execution_v1.sql",
    "postgres_governance_v1.sql",
    "postgres_governance_v2.sql",
    "postgres_security_observations_v1.sql",
    "postgres_security_response_v1.sql",
    "postgres_security_response_v2.sql",
    "postgres_signed_evidence_v1.sql",
    "postgres_protection_parity_v1.sql",
    "postgres_verifier_registry_v1.sql",
    "postgres_modernization_v1.sql",
    "postgres_migration_programs_v1.sql",
    "postgres_registrations_v1.sql",
    "postgres_plan_requests_v1.sql",
    "postgres_evidence_observations_v1.sql",
    "postgres_verifier_requests_v1.sql",
    "postgres_registry_change_outbox_v1.sql",
    "postgres_registry_change_barrier_v1.sql",
    "postgres_registry_change_bindings_v1.sql",
    "postgres_verifier_grant_impact_v1.sql",
    "postgres_ai_text_dispatch_v1.sql",
    "postgres_workload_telemetry_v1.sql",
    "postgres_workload_telemetry_v2.sql",
    "postgres_program_observation_v1.sql",
    "postgres_harbor_patch_registration_v1.sql",
    "postgres_ai_text_validation_v1.sql",
    "postgres_program_evidence_barrier_v1.sql",
    "postgres_ai_dispatch_environment_v1.sql",
    "postgres_program_handoff_bindings_v1.sql",
    "postgres_ai_dispatch_budget_v1.sql",
)
# (table, columns) the runtime role may UPDATE; None means the whole row.
RUNTIME_UPDATES = (
    ("approvals", ("revision", "revoked_at")),
    ("handoff_claims", ("released_at", "released_by")),
    ("handoff_authority", ("plan_digest", "compiled_digest", "revision", "state",
                           "document", "updated_at")),
    ("change_feed_watermarks", ("observed_through", "updated_at")),
    ("monitor_jobs", None),
    ("monitor_runs", None),
    ("monitor_alerts", None),
    ("operations", ("status", "revision", "updated_at")),
    ("operation_outbox", ("owner_id", "lease_token", "lease_until", "attempt", "published_at",
                          "suppressed_at", "publisher_id", "message_id")),
    ("app_execution", ("operation_id", "owner_id", "token", "epoch", "valid_until", "mode",
                       "proof_digest", "proof_valid_until", "recovery_effects")),
    ("effects", ("status", "revision", "observation_document")),
    ("registration_heads", ("revision", "digest", "updated_at")),
)


def text_of(name):
    if name == "postgres_lifecycle_v1.sql":
        return files("sova.adapters").joinpath("sql", name).read_text(encoding="utf-8")
    return migration_sql(name)


def apply(conn):
    """Apply every pending migration; returns the names applied now."""
    conn.autocommit = False
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))
        conn.execute("CREATE SCHEMA IF NOT EXISTS sova_control")
        conn.execute("""CREATE TABLE IF NOT EXISTS sova_control.schema_migrations (
            name text PRIMARY KEY, sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
            applied_at timestamptz NOT NULL DEFAULT clock_timestamp())""")
        conn.execute("REVOKE ALL ON sova_control.schema_migrations FROM PUBLIC")
        done = dict(conn.execute("SELECT name, sha256 FROM sova_control.schema_migrations"))
        applied = []
        for name in MIGRATIONS:
            text = text_of(name)
            checksum = sha256(text.encode()).hexdigest()
            if name in done:
                if done[name] != checksum:
                    raise ContractError(f"Applied migration {name} has changed since")
                continue
            conn.execute(text)
            conn.execute("INSERT INTO sova_control.schema_migrations(name, sha256) "
                         "VALUES (%s, %s)", (name, checksum))
            applied.append(name)
        unknown = sorted(set(done) - set(MIGRATIONS))
        if unknown:
            raise ContractError("The database has migrations this code does not know: "
                                + ", ".join(unknown))
    return applied


def grant_runtime(conn, role):
    """Grant the runtime role its exact privileges (idempotent)."""
    who = sql.Identifier(role)
    with conn.transaction():
        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA sova_control TO {}").format(who))
        conn.execute(sql.SQL(
            "GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA sova_control TO {}").format(who))
        conn.execute(sql.SQL(
            "REVOKE INSERT ON sova_control.schema_migrations FROM {}").format(who))
        conn.execute(sql.SQL(
            "GRANT USAGE ON ALL SEQUENCES IN SCHEMA sova_control TO {}").format(who))
        for table, columns in RUNTIME_UPDATES:
            target = sql.SQL("sova_control.{}").format(sql.Identifier(table))
            if columns is None:
                conn.execute(sql.SQL("GRANT UPDATE ON {} TO {}").format(target, who))
            else:
                conn.execute(sql.SQL("GRANT UPDATE ({}) ON {} TO {}").format(
                    sql.SQL(", ").join(sql.Identifier(c) for c in columns), target, who))


def grant_recovery_route_writer(conn, role):
    """Grant only the route CAS to a separate, non-owner deployment role."""
    who = sql.Identifier(role)
    with conn.transaction():
        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA sova_control TO {}").format(who))
        conn.execute(sql.SQL("GRANT SELECT ON sova_control.security_routes TO {}").format(who))
        conn.execute(sql.SQL("GRANT UPDATE (target_environment, revision, plan_digest, updated_at) "
                             "ON sova_control.security_routes TO {}").format(who))


def grant_recovery_settlement_observer(conn, role):
    """The observer can attest, but cannot change plans, trust, routes or effects."""
    who = sql.Identifier(role)
    with conn.transaction():
        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA sova_control TO {}").format(who))
        conn.execute(sql.SQL("""GRANT SELECT ON sova_control.schema_migrations, sova_control.plans,
            sova_control.app_execution, sova_control.effects, sova_control.security_routes,
            sova_control.verifier_trust_events, sova_control.signed_security_evidence,
            sova_control.evidence_observations TO {}""").format(who))
        conn.execute(sql.SQL("GRANT INSERT ON sova_control.signed_security_evidence, "
                             "sova_control.evidence_observations TO {}").format(who))


def grant_workload_telemetry(conn, role, *, tenant_id, ingest=False, expire=False):
    """Register one tenant for a dedicated read, ingest or retention role."""
    if type(ingest) is not bool or type(expire) is not bool or (ingest and expire):
        raise ContractError("Explicit and disjoint telemetry ingestion and retention roles required")
    identifier(role, "role", limit=63)
    if len(role.encode()) > 63:
        raise ContractError("Telemetry login role name exceeds database limit")
    tenant_id = identifier(tenant_id, "tenant_id")
    who = sql.Identifier(role)
    with conn.transaction():
        active = conn.execute("""SELECT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
            AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication
            AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
            AND NOT EXISTS (SELECT 1 FROM pg_class AS object JOIN pg_namespace AS space ON object.relnamespace=space.oid
                            WHERE object.relowner=pg_roles.oid AND space.nspname IN ('sova_control', 'sova_observability'))
            FROM pg_roles WHERE rolname=%s""", (role,)).fetchone()
        if active != (True,):
            raise ContractError("Dedicated, non-owner telemetry login role required")
        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA sova_observability TO {}").format(who))
        conn.execute(sql.SQL("GRANT EXECUTE ON FUNCTION sova_observability.tenant_allowed(text, text) TO {}").format(who))
        conn.execute(sql.SQL("GRANT SELECT ON sova_observability.workload_samples TO {}").format(who))
        conn.execute("""INSERT INTO sova_observability.tenant_roles (role_name, tenant_id, may_ingest, may_expire)
            VALUES (%s,%s,%s,%s) ON CONFLICT(role_name, tenant_id) DO UPDATE
            SET may_ingest=EXCLUDED.may_ingest, may_expire=EXCLUDED.may_expire""", (role, tenant_id, ingest, expire))
        writes, deletes = conn.execute("""SELECT coalesce(bool_or(may_ingest), false), coalesce(bool_or(may_expire), false)
            FROM sova_observability.tenant_roles WHERE role_name=%s""", (role,)).fetchone()
        if writes and deletes:
            raise ContractError("A telemetry login cannot be assigned ingestion and retention duties")
        for operation, enabled in (("INSERT", writes), ("DELETE", deletes)):
            table = sql.SQL("sova_observability.workload_samples")
            statement = (sql.SQL("GRANT {} ON {} TO {}") if enabled else sql.SQL("REVOKE {} ON {} FROM {}"))
            conn.execute(statement.format(sql.SQL(operation), table, who))
