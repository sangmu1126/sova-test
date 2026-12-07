"""Reserve AI dispatch at most once. Ambiguous provider sends are never replayed."""

from sova_security.adapters.postgres_session import ScopedPostgresSession

from sova.domain.contracts import ContractError, digest, identifier, utc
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
                (tenant_id,application_id,request_id,environment_id,endpoint_id,policy_digest,deployment_revision)
                VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (*key, request_id, scope.environment_id, endpoint.endpoint_id, policy.fingerprint, endpoint.deployment_revision),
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
                     AND (d.environment_id=%s OR d.environment_id IS NULL)
                     AND d.endpoint_id=%s AND d.policy_digest=%s AND d.deployment_revision=%s
                     AND d.reserved_at <= t.at AND t.at < %s
                   ON CONFLICT DO NOTHING RETURNING validated_at""",
                (scope.tenant_id, scope.application_id, request_id, scope.environment_id, endpoint.endpoint_id,
                 policy.fingerprint, endpoint.deployment_revision, deadline),
            ).fetchone()
            if row is None:
                raise ContractError("AI response validation lacks its current reservation")
            return row[0]

    def read_receipt(self, scope, request_id):
        request = identifier(request_id, "AI request", limit=256)
        with ScopedPostgresSession(self.connect, tenant_id=scope.tenant_id).transaction() as conn:
            conn.execute("SET LOCAL statement_timeout TO '2s'")
            row = conn.execute(
                """SELECT d.reserved_at, v.validated_at, d.policy_digest, d.deployment_revision,
                          clock_timestamp()
                   FROM sova_control.ai_text_dispatches d LEFT JOIN sova_control.ai_text_validations v
                     USING (tenant_id, application_id, request_id)
                   WHERE d.tenant_id=%s AND d.application_id=%s AND d.request_id=%s
                     AND d.environment_id=%s AND d.endpoint_id=%s""",
                (scope.tenant_id, scope.application_id, request, scope.environment_id, scope.resource_id),
            ).fetchone()
        if row is None:
            return None
        reserved, validated, policy, deployment, now = row
        if not utc(reserved) <= (utc(validated) if validated is not None else utc(reserved)) <= utc(now):
            raise ContractError("Invalid persisted AI receipt timestamps")
        return {"request_id": request, "environment_id": scope.environment_id, "endpoint_id": scope.resource_id,
                "reserved_at": reserved.isoformat(), "validated_at": validated.isoformat() if validated else None,
                "policy_digest": digest(policy), "deployment_revision": digest(deployment),
                "state": "validated" if validated else "reserved", "delivery_confirmed": False}
