"""Reserve AI dispatch at most once. Ambiguous provider sends are never replayed."""

from sova_security.adapters.postgres_session import ScopedPostgresSession

from sova.domain.contracts import ContractError, digest, identifier, utc
from sova.ports.plans import RepositoryConflict


class PostgresAIDispatch:
    def __init__(self, connect):
        self.connect = connect

    def reserve(self, scope, *, request_id, endpoint, policy, daily_limit, output_tokens=512,
                daily_token_limit=None, unresolved_limit=None):
        if type(daily_limit) is not int or not 1 <= daily_limit <= 10000:
            raise ContractError("Bounded AI application daily dispatch count required")
        if daily_token_limit is None:
            daily_token_limit = daily_limit * 512
        if (type(output_tokens) is not int or not 1 <= output_tokens <= 512
                or type(daily_token_limit) is not int or not 1 <= daily_token_limit <= 5120000
                or (unresolved_limit is not None and (type(unresolved_limit) is not int or not 1 <= unresolved_limit <= 64))):
            raise ContractError("Bounded AI application dispatch budgets required")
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
            used, reserved_tokens, unresolved = conn.execute(
                """WITH time AS MATERIALIZED (
                       SELECT clock_timestamp() AS now
                   ), bounds AS (
                       SELECT date_trunc('day', now, 'UTC') AS day, now - interval '60 seconds' AS recent FROM time
                   )
                   SELECT count(*) FILTER (WHERE d.reserved_at>=b.day),
                          coalesce(sum(coalesce(d.reserved_output_tokens,512))
                              FILTER (WHERE d.reserved_at>=b.day), 0),
                          count(*) FILTER (WHERE d.reserved_at>=b.recent AND v.request_id IS NULL)
                   FROM sova_control.ai_text_dispatches d CROSS JOIN bounds b
                   LEFT JOIN sova_control.ai_text_validations v USING (tenant_id,application_id,request_id)
                   WHERE d.tenant_id=%s AND d.application_id=%s AND d.reserved_at>=least(b.day,b.recent)""", key,
            ).fetchone()
            if used >= daily_limit:
                raise ContractError("AI application daily dispatch limit reached")
            if reserved_tokens + output_tokens > daily_token_limit:
                raise ContractError("AI application daily output reservation reached")
            if unresolved_limit is not None and unresolved >= unresolved_limit:
                raise ContractError("AI application has too many unresolved dispatch reservations")
            conn.execute(
                """INSERT INTO sova_control.ai_text_dispatches
                (tenant_id,application_id,request_id,environment_id,endpoint_id,policy_digest,deployment_revision,
                 reserved_output_tokens)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (*key, request_id, scope.environment_id, endpoint.endpoint_id, policy.fingerprint,
                 endpoint.deployment_revision, output_tokens),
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
                """SELECT d.reserved_at, v.validated_at, d.policy_digest, d.deployment_revision, d.reserved_output_tokens,
                          clock_timestamp()
                   FROM sova_control.ai_text_dispatches d LEFT JOIN sova_control.ai_text_validations v
                     USING (tenant_id, application_id, request_id)
                   WHERE d.tenant_id=%s AND d.application_id=%s AND d.request_id=%s
                     AND d.environment_id=%s AND d.endpoint_id=%s""",
                (scope.tenant_id, scope.application_id, request, scope.environment_id, scope.resource_id),
            ).fetchone()
        if row is None:
            return None
        reserved, validated, policy, deployment, output_tokens, now = row
        if not utc(reserved) <= (utc(validated) if validated is not None else utc(reserved)) <= utc(now):
            raise ContractError("Invalid persisted AI receipt timestamps")
        return {"request_id": request, "environment_id": scope.environment_id, "endpoint_id": scope.resource_id,
                "reserved_at": reserved.isoformat(), "validated_at": validated.isoformat() if validated else None,
                "policy_digest": digest(policy), "deployment_revision": digest(deployment),
                "reserved_output_tokens": output_tokens,
                "state": "validated" if validated else "reserved", "delivery_confirmed": False}
