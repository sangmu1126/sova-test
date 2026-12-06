from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import psycopg
import pytest

from sova.adapters.postgres_workload_telemetry import PostgresWorkloadTelemetry
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.telemetry import SpanObservation, WorkloadHealthEvent


pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls]


def test_correlates_after_out_of_order_delivery_and_refuses_conflicting_retries(telemetry_database, now):
    dsn, ingest, read = telemetry_database
    scope = ResourceScope("tenant-" + uuid4().hex, "consultation", "vm", "app")
    at = int(now.timestamp() * 10**9) - 1000000000
    event = WorkloadHealthEvent(scope, "a" * 64, "1" * 32, "2" * 16, at, "sova.workload.degraded")
    span = SpanObservation(scope, "a" * 64, event.trace_id, event.span_id, at - 100, at + 100, 503, "/health")
    writer = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=ingest), tenant_id=scope.tenant_id)
    reader = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=read), tenant_id=scope.tenant_id)
    writer.record((event, event))
    assert reader.recent_health(scope, "a" * 64, now=now)["events"][0]["correlation"] == "trace_unavailable"
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(writer.record, (event, span)) for _ in range(2)]
        for future in futures:
            future.result(timeout=10)
    history = reader.recent_health(scope, "a" * 64, now=now)
    assert len(history["events"]) == 1 and history["events"][0]["correlation"] == "matched"
    assert history["events"][0]["timestamp_ns"] == str(at)
    assert history["authorizes_execution"] is False
    new = replace(event, trace_id="3" * 32)
    with pytest.raises(ContractError, match="differs"):
        writer.record((new, replace(event, event="sova.workload.recovered")))
    assert reader.recent_health(scope, "a" * 64, now=now) == history
    assert not reader.recent_health(scope, "b" * 64, now=now)["events"]
    assert not reader.recent_health(scope, "a" * 64, now=now + timedelta(minutes=6))["events"]
    writer.record((new, replace(span, trace_id=new.trace_id, http_status=200)))
    assert {item["correlation"] for item in reader.recent_health(scope, "a" * 64, now=now)["events"]} == {
        "trace_mismatch", "matched",
    }


def test_dedicated_writer_and_reader_cannot_change_other_control_plane_state(telemetry_database, now):
    dsn, ingest, read = telemetry_database
    scope = ResourceScope("tenant-" + uuid4().hex, "consultation", "vm", "app")
    other = replace(scope, tenant_id="tenant-" + uuid4().hex)
    at = int(now.timestamp() * 10**9) - 1000000000
    event = WorkloadHealthEvent(scope, "a" * 64, "1" * 32, "2" * 16, at, "sova.workload.ready")
    writer = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=ingest), tenant_id=scope.tenant_id)
    reader = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=read), tenant_id=scope.tenant_id)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        reader.record((event,))
    with pytest.raises(ContractError, match="tenant scope"):
        writer.record((replace(event, scope=other),))
    with pytest.raises(ContractError, match="tenant scope"):
        reader.recent_health(other, "a" * 64, now=now)
    writer.record((event,))
    with psycopg.connect(dsn, user=ingest, autocommit=True) as conn:
        assert conn.execute("SELECT count(*) FROM sova_observability.workload_samples").fetchone() == (0,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM sova_control.plans")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM sova_observability.workload_samples")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE sova_observability.workload_samples SET event_code='sova.workload.degraded'")
    assert len(reader.recent_health(scope, "a" * 64, now=now)["events"]) == 1
