"""Reserve AI dispatch at most once. Ambiguous provider sends are never replayed."""

from sova_security.adapters.postgres_session import ScopedPostgresSession

from sova.domain.contracts import ContractError, utc
from sova.ports.plans import RepositoryConflict


class PostgresAIDispatch:
    def __init__(self, connect):
        self.connect = connect

    def reserve(self, scope, *, request_id, endpoint, policy, daily_limit):
        key = (scope.tenant_id, scope.application_id)
        with ScopedPostgresSession(self.connect, tenant_id=scope.tenant_id).transaction() as conn:
            conn.execute("SET LOCAL lock_timeout TO '2s'")
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                         ("sova-ai-text:" + ":".join(key),))
            duplicate = conn.execute(
                "SELECT 1 FROM sova_control.ai_text_dispatches WHERE tenant_id=%s AND application_id=%s AND request_id=%s",
                (*key, request_id),
            ).fetchone()
            if duplicate:
                raise RepositoryConflict("AI request already reserved")
            used = conn.execute(
                """SELECT count(*) FROM sova_control.ai_text_dispatches
                    WHERE tenant_id=%s AND application_id=%s
                    AND reserved_at >= date_trunc('day',clock_timestamp(),'UTC')""", key,
            ).fetchone()[0]
            if used >= daily_limit:
                raise ContractError("AI application daily dispatch limit reached")
            conn.execute(
                """INSERT INTO sova_control.ai_text_dispatches
                (tenant_id,application_id,request_id,endpoint_id,policy_digest,deployment_revision)
                VALUES (%s,%s,%s,%s,%s,%s)""",
                (*key, request_id, endpoint.endpoint_id, policy.fingerprint, endpoint.deployment_revision),
            )

    def record_validated(self, scope, *, request_id, endpoint, policy):
        if endpoint.scope != scope:
            raise ContractError("AI response validation crosses request scope")
        deadline = min(utc(endpoint.valid_until), utc(policy.valid_until))
        with ScopedPostgresSession(self.connect, tenant_id=scope.tenant_id).transaction() as conn:
            conn.execute("SET LOCAL statement_timeout TO '2s'")
            row = conn.execute(
                """WITH checked_at AS MATERIALIZED (SELECT clock_timestamp() AS at)
                   INSERT INTO sova_control.ai_text_validations
                       (tenant_id,application_id,request_id,validated_at)
                   SELECT d.tenant_id,d.application_id,d.request_id,t.at
                   FROM sova_control.ai_text_dispatches d CROSS JOIN checked_at t
                   WHERE d.tenant_id=%s AND d.application_id=%s AND d.request_id=%s
                     AND d.endpoint_id=%s AND d.policy_digest=%s AND d.deployment_revision=%s
                     AND d.reserved_at <= t.at AND t.at < %s
                   ON CONFLICT DO NOTHING RETURNING validated_at""",
                (scope.tenant_id, scope.application_id, request_id, endpoint.endpoint_id,
                 policy.fingerprint, endpoint.deployment_revision, deadline),
            ).fetchone()
            if row is None:
                raise ContractError("AI response validation lacks its current reservation")
            return row[0]
