"""Reserve AI dispatch at most once. Ambiguous provider sends are never replayed."""

from sova_security.adapters.postgres_session import ScopedPostgresSession

from sova.domain.contracts import ContractError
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
