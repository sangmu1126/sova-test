"""Scoped persistence for projected operational events and correlating spans."""

from contextlib import contextmanager

from psycopg.types.json import Jsonb

from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.domain.contracts import ContractError, ResourceScope, digest, utc
from sova.domain.telemetry import SpanObservation, WorkloadHealthEvent


_INPUT = """jsonb_to_recordset(%s) AS input (
    application_id text, environment_id text, resource_id text, deployment_digest text,
    trace_id text, span_id text, signal text, timestamp_ns bigint, end_ns bigint,
    event_code text, status_code smallint, route_template text)"""


class TelemetryTenantUnavailable(ContractError):
    """The database role has no current binding for the registered tenant."""


def _row(sample):
    if not isinstance(sample, (SpanObservation, WorkloadHealthEvent)):
        raise ContractError("Only projected workload samples are supported")
    scope = sample.scope
    span = isinstance(sample, SpanObservation)
    return {"application_id": scope.application_id, "environment_id": scope.environment_id,
            "resource_id": scope.resource_id, "deployment_digest": sample.deployment_digest,
            "trace_id": sample.trace_id, "span_id": sample.span_id, "signal": "span" if span else "health",
            "timestamp_ns": sample.start_ns if span else sample.timestamp_ns,
            "end_ns": sample.end_ns if span else None, "event_code": None if span else sample.event,
            "status_code": sample.http_status if span else None, "route_template": sample.route_template if span else None}


class PostgresWorkloadTelemetry:
    def __init__(self, connect, *, tenant_id):
        self.repository = PostgresLifecycleRepository(connect, tenant_id=tenant_id)
        self.tenant_id = self.repository.tenant_id

    @contextmanager
    def _transaction(self, *, permission="read"):
        with self.repository.transaction() as conn:
            if conn.execute("""SELECT pg_has_role(current_user, relowner, 'MEMBER') FROM pg_class
                WHERE oid='sova_observability.workload_samples'::regclass""").fetchone() != (False,):
                raise ContractError("Telemetry role must not own the sample table")
            if conn.execute("SELECT sova_observability.tenant_allowed(%s,%s)", (self.tenant_id, permission)).fetchone() != (True,):
                raise TelemetryTenantUnavailable("Telemetry login has no permission for this tenant and operation")
            yield conn

    def record(self, samples):
        """Commit one authenticated projection batch. A conflicting retry rolls back the batch."""
        if type(samples) is not tuple or not 1 <= len(samples) <= 4096:
            raise ContractError("Bounded nonempty projected sample batch required")
        rows = {}
        for sample in samples:
            row = _row(sample)
            self.repository.require_scope(sample.scope)
            key = (sample.scope, sample.deployment_digest, sample.trace_id, sample.span_id, row["signal"])
            if key in rows and rows[key] != row:
                raise ContractError("Conflicting samples in one telemetry batch")
            rows[key] = row
        batch = Jsonb(list(rows.values()))
        with self._transaction(permission="ingest") as conn:
            conn.execute("SET LOCAL lock_timeout='750ms'")
            conn.execute("SET LOCAL statement_timeout='2s'")
            conn.execute("""INSERT INTO sova_observability.workload_samples
                (tenant_id, application_id, environment_id, resource_id, deployment_digest, trace_id, span_id,
                 signal, timestamp_ns, end_ns, event_code, status_code, route_template)
                SELECT %s, input.* FROM """ + _INPUT + """
                ORDER BY application_id, environment_id, resource_id, deployment_digest, trace_id, span_id, signal
                ON CONFLICT DO NOTHING""", (self.tenant_id, batch))
            conflict = conn.execute("""SELECT 1 FROM """ + _INPUT + """
                LEFT JOIN sova_observability.workload_samples AS stored
                  ON (stored.tenant_id, stored.application_id, stored.environment_id, stored.resource_id,
                      stored.deployment_digest, stored.trace_id, stored.span_id, stored.signal) =
                     (%s, input.application_id, input.environment_id, input.resource_id,
                      input.deployment_digest, input.trace_id, input.span_id, input.signal)
                WHERE stored.tenant_id IS NULL OR
                    (stored.timestamp_ns, stored.end_ns, stored.event_code, stored.status_code, stored.route_template)
                    IS DISTINCT FROM
                    (input.timestamp_ns, input.end_ns, input.event_code, input.status_code, input.route_template)
                LIMIT 1""", (batch, self.tenant_id)).fetchone()
            if conflict is not None:
                raise ContractError("Stored telemetry sample differs from attempted retry")

    def expire_samples(self, *, retention_hours=168, batch=1024):
        """Remove one bounded batch of aged observations using the database clock."""
        if (type(retention_hours) is not int or not 24 <= retention_hours <= 8760
                or type(batch) is not int or not 1 <= batch <= 4096):
            raise ContractError("Bounded workload telemetry retention period and batch required")
        with self._transaction(permission="expire") as conn:
            conn.execute("SET LOCAL lock_timeout='750ms'")
            conn.execute("SET LOCAL statement_timeout='2s'")
            return conn.execute("""WITH expired AS (
                SELECT ctid FROM sova_observability.workload_samples WHERE tenant_id=%s
                AND timestamp_ns < floor(extract(epoch FROM statement_timestamp() - make_interval(hours => %s)) * 1000000000)
                ORDER BY timestamp_ns, ctid LIMIT %s
            ), removed AS (
                DELETE FROM sova_observability.workload_samples AS sample USING expired
                WHERE sample.ctid=expired.ctid RETURNING 1
            ) SELECT count(*) FROM removed""", (self.tenant_id, retention_hours, batch)).fetchone()[0]

    def recent_health(self, scope, deployment_digest, *, now, window_seconds=300):
        """Read a bounded observation window; a missing span is visible as unconfirmed."""
        return self.recent_health_many({scope: deployment_digest}, now=now, window_seconds=window_seconds)[scope]

    def recent_health_many(self, workloads, *, now, window_seconds=300):
        if (type(workloads) is not dict or not 1 <= len(workloads) <= 16
                or type(window_seconds) is not int or not 1 <= window_seconds <= 900):
            raise ContractError("Typed telemetry scope and bounded read window required")
        for scope, revision in workloads.items():
            if not isinstance(scope, ResourceScope):
                raise ContractError("Typed telemetry scope required")
            self.repository.require_scope(scope)
            digest(revision)
        now_ns = int(utc(now).timestamp() * 10**9)
        boundary = now_ns - window_seconds * 10**9
        with self._transaction() as conn:
            conn.execute("SET LOCAL statement_timeout='750ms'")
            return {scope: self._recent_health(conn, scope, revision, boundary, now_ns, window_seconds)
                    for scope, revision in workloads.items()}

    def _recent_health(self, conn, scope, deployment_digest, boundary, now_ns, window_seconds):
        result = conn.execute("""SELECT event.timestamp_ns, event.event_code, event.trace_id, event.span_id,
                    CASE WHEN span.signal IS NULL THEN 'trace_unavailable'
                         WHEN span.route_template = '/health'
                          AND event.timestamp_ns BETWEEN span.timestamp_ns AND span.end_ns
                          AND ((event.event_code = 'sova.workload.degraded' AND span.status_code BETWEEN 500 AND 599)
                            OR (event.event_code <> 'sova.workload.degraded' AND span.status_code = 200))
                         THEN 'matched' ELSE 'trace_mismatch' END
                FROM sova_observability.workload_samples AS event
                LEFT JOIN sova_observability.workload_samples AS span
                  ON (event.tenant_id, event.application_id, event.environment_id, event.resource_id,
                      event.deployment_digest, event.trace_id, event.span_id) =
                     (span.tenant_id, span.application_id, span.environment_id, span.resource_id,
                      span.deployment_digest, span.trace_id, span.span_id) AND span.signal = 'span'
                WHERE event.signal = 'health' AND (event.tenant_id, event.application_id, event.environment_id,
                      event.resource_id, event.deployment_digest) = (%s,%s,%s,%s,%s)
                  AND event.timestamp_ns BETWEEN %s AND %s
                ORDER BY event.timestamp_ns DESC, event.trace_id, event.span_id LIMIT 65""",
            (self.tenant_id, scope.application_id, scope.environment_id, scope.resource_id,
             deployment_digest, boundary, now_ns)).fetchall()
        return {"window_seconds": window_seconds, "truncated": len(result) > 64, "authorizes_execution": False,
                "events": [{"timestamp_ns": str(when), "event": event, "trace_id": trace_id,
                            "span_id": span_id, "correlation": correlation}
                           for when, event, trace_id, span_id, correlation in result[:64]]}
