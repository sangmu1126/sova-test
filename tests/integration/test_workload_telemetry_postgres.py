from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from fastapi.testclient import TestClient
from oidc_fixture import AUDIENCE, ISSUER, Issuer
from test_service_control_plane import register_everything, request_of, service as service  # noqa: F401

from sova.adapters.postgres_workload_telemetry import PostgresWorkloadTelemetry
from sova.adapters.registration import registry_codec
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.telemetry import SpanObservation, WorkloadHealthEvent, utc_nanoseconds
from sova.service.api import create_app
from sova.service.auth import BearerAuthenticator
from sova.service.control_plane import Role
from sova.service.operational_reads import OperationalReadModels
from sova.service.schema import grant_workload_telemetry


pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls]


def test_correlates_after_out_of_order_delivery_and_refuses_conflicting_retries(telemetry_database, now):
    scope = ResourceScope("tenant-" + uuid4().hex, "consultation", "vm", "app")
    dsn, ingest, read = telemetry_database(scope.tenant_id)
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


def test_persisted_health_uses_exact_as_of_and_window_start(telemetry_database):
    now = datetime(2026, 12, 12, 5, 25, 0, 1, tzinfo=UTC)
    now_ns = 1797053100000001000
    window_start = now_ns - 300 * 10**9
    scope = ResourceScope("tenant-" + uuid4().hex, "consultation", "vm", "app")
    dsn, ingest, view = telemetry_database(scope.tenant_id)
    writer = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=ingest), tenant_id=scope.tenant_id)
    reader = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=view), tenant_id=scope.tenant_id)
    writer.record(tuple(WorkloadHealthEvent(scope, "a" * 64, str(index) * 32, "f" * 16, at, "sova.workload.ready")
                        for index, at in enumerate((window_start - 1, window_start, now_ns, now_ns + 1), start=1)))
    assert [event["timestamp_ns"] for event in reader.recent_health(scope, "a" * 64, now=now)["events"]] == [
        str(now_ns), str(window_start),
    ]


def test_dedicated_writer_and_reader_cannot_change_other_control_plane_state(telemetry_database, now):
    scope = ResourceScope("tenant-" + uuid4().hex, "consultation", "vm", "app")
    other = replace(scope, tenant_id="tenant-" + uuid4().hex)
    dsn, ingest, read = telemetry_database(scope.tenant_id)
    _, other_ingest, _ = telemetry_database(other.tenant_id)
    at = int(now.timestamp() * 10**9) - 1000000000
    event = WorkloadHealthEvent(scope, "a" * 64, "1" * 32, "2" * 16, at, "sova.workload.ready")
    writer = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=ingest), tenant_id=scope.tenant_id)
    reader = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=read), tenant_id=scope.tenant_id)
    with pytest.raises(ContractError, match="no permission"):
        reader.record((event,))
    with pytest.raises(ContractError, match="tenant scope"):
        writer.record((replace(event, scope=other),))
    with pytest.raises(ContractError, match="tenant scope"):
        reader.recent_health(other, "a" * 64, now=now)
    writer.record((event,))
    other_writer = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=other_ingest), tenant_id=other.tenant_id)
    other_writer.record((replace(event, scope=other),))
    impersonated = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=ingest), tenant_id=other.tenant_id)
    with pytest.raises(ContractError, match="no permission"):
        impersonated.recent_health(other, "a" * 64, now=now)
    with pytest.raises(ContractError, match="no permission"):
        impersonated.record((replace(event, scope=other, trace_id="3" * 32),))
    with psycopg.connect(dsn, user=ingest, autocommit=True) as conn:
        assert conn.execute("SELECT count(*) FROM sova_observability.workload_samples").fetchone() == (0,)
        with conn.transaction():
            conn.execute("SELECT set_config('sova.tenant_id',%s,true)", (other.tenant_id,))
            assert conn.execute("SELECT count(*) FROM sova_observability.workload_samples").fetchone() == (0,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with conn.transaction():
                conn.execute("SELECT set_config('sova.tenant_id',%s,true)", (other.tenant_id,))
                conn.execute("""INSERT INTO sova_observability.workload_samples
                    (tenant_id,application_id,environment_id,resource_id,deployment_digest,trace_id,span_id,signal,timestamp_ns,event_code)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,'health',%s,%s)""",
                    (other.tenant_id, other.application_id, other.environment_id, other.resource_id,
                     event.deployment_digest, "3" * 32, event.span_id, at, event.event))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM sova_control.plans")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM sova_observability.tenant_roles")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM sova_observability.workload_samples")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE sova_observability.workload_samples SET event_code='sova.workload.degraded'")
    assert len(reader.recent_health(scope, "a" * 64, now=now)["events"]) == 1


def test_only_registered_app_auditor_can_query_persisted_health(service, telemetry_database, now):
    tenant, app, plane = service["tenant"], service["app"], service["plane"]
    dsn, ingest, read = telemetry_database(tenant)
    scope = ResourceScope(tenant, app, "aws-source", "consultation")
    event = WorkloadHealthEvent(scope, "a" * 64, "1" * 32, "2" * 16, utc_nanoseconds(now), "sova.workload.ready")
    writer = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=ingest), tenant_id=tenant)
    writer.record((event,))
    entry = {"tenant_id": tenant, "application_id": app, "health": None, "cost": None,
             "workload_health": [
                {"environment_id": "aws-source", "resource_id": "consultation", "deployment_digest": "a" * 64,
                 "valid_until": (now + timedelta(minutes=1)).isoformat()},
                {"environment_id": "onprem", "resource_id": "consultation", "deployment_digest": "b" * 64,
                 "valid_until": (now - timedelta(minutes=1)).isoformat()},
                {"environment_id": "gcp", "resource_id": "consultation", "deployment_digest": "c" * 64,
                 "valid_until": (now + timedelta(minutes=1)).isoformat()},
             ]}
    reader = OperationalReadModels([entry], clock=lambda: now, connect_telemetry=lambda: psycopg.connect(dsn, user=read))
    issuer = Issuer()
    auth = BearerAuthenticator(issuer=ISSUER, audience=AUDIENCE, fetch_jwks=issuer.jwks)
    url = f"/v1/tenants/{tenant}/applications/{app}/operational-observations"
    headers = issuer.token(tenant, "auditor")
    with TestClient(create_app(plane, auth, operational_reads=reader)) as client:
        assert client.get(url, headers=headers).status_code == 404
        contract = service["world"]["contract"]
        plane.register(service["people"][Role.REGISTRAR], registry_codec.kind_of(contract),
                       registry_codec.subject_of(contract), registry_codec.encode(contract), expected_revision=0)
        assert client.get(url).status_code == 401
        assert client.get(url, headers=issuer.token(tenant, "operator")).status_code == 403
        assert client.get(url, headers=issuer.token("another-tenant", "auditor")).status_code == 403
        report = client.get(url, headers=headers).json()["workload_health"]
        assert report["authorizes_execution"] is False
        aws, onprem, gcp = report["workloads"]
        assert aws["events"][0]["correlation"] == "trace_unavailable"
        assert (aws["status"], onprem["status"], gcp["status"]) == ("observed", "expired", "empty")
        reader.connect_telemetry = lambda: psycopg.connect(dsn, user="unused-telemetry-role")
        aws, onprem, gcp = client.get(url, headers=headers).json()["workload_health"]["workloads"]
        assert (aws["status"], onprem["status"], gcp["status"]) == ("unavailable", "expired", "unavailable")
        assert not any(row["events"] for row in (aws, onprem, gcp))


def test_plan_map_joins_only_current_http_correlated_health_for_exact_deployment(service, telemetry_database):
    tenant, app, plane, world = (service[name] for name in ("tenant", "app", "plane", "world"))
    dsn, ingest, read = telemetry_database(tenant)
    deployment = "a" * 64
    original = world["snapshot"]
    node = replace(original.graph.resources[0], resource_revision=deployment)
    world["snapshot"] = replace(original, graph=replace(original.graph,
        resources=(node, *original.graph.resources[1:])))
    register_everything(service)
    plan = plane.compile(service["people"][Role.PLANNER], request_of(world))
    assert plan["status"] == "COMPILED", plan["blockers"]
    at = int(datetime.now(UTC).timestamp() * 10**9) - 1000000000
    phase = WorkloadHealthEvent(node.scope, deployment, "1" * 32, "2" * 16, at, "sova.workload.degraded")
    later = replace(phase, deployment_digest="b" * 64, trace_id="3" * 32, timestamp_ns=at + 10000,
                    event="sova.workload.recovered")

    def span(event, status):
        return SpanObservation(event.scope, event.deployment_digest, event.trace_id, event.span_id,
                               event.timestamp_ns - 100, event.timestamp_ns + 100, status, "/health")

    writer = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=ingest), tenant_id=tenant)
    writer.record((phase, span(phase, 503), later, span(later, 200)))
    entry = {"tenant_id": tenant, "application_id": app, "health": None, "cost": None,
             "workload_health": [{"environment_id": node.scope.environment_id, "resource_id": node.scope.resource_id,
                 "deployment_digest": deployment, "valid_until": (datetime.now(UTC) + timedelta(minutes=1)).isoformat()}]}
    reader = OperationalReadModels([entry], connect_telemetry=lambda: psycopg.connect(dsn, user=read))
    user = Issuer()
    auth = BearerAuthenticator(issuer=ISSUER, audience=AUDIENCE, fetch_jwks=user.jwks)
    url = f"/v1/tenants/{tenant}/applications/{app}/plans/{plan['plan_id']}/workload-map"
    with TestClient(create_app(plane, auth, operational_reads=reader)) as client:
        def observed(role):
            response = client.get(url, headers=user.token(tenant, role))
            assert response.status_code == 200, response.text
            return next(item["health"] for item in response.json()["nodes"] if item["id"] == node.node_id)

        assert observed("auditor")["kind"] == "sova.workload.degraded"
        assert observed("operator") is None
        # A newer orphaned log for the correct revision prevents using the older
        # correlated observation as its substitute.
        overlap = replace(phase, trace_id="4" * 32, timestamp_ns=at + 20000,
                          event="sova.workload.recovered")
        writer.record((overlap,))
        assert observed("auditor") is None
        writer.record((span(overlap, 200),))
        assert observed("auditor")["kind"] == "sova.workload.recovered"


def test_retention_role_cannot_delete_fresh_or_other_tenant_observations(telemetry_database, now):
    scope = ResourceScope("tenant-" + uuid4().hex, "app", "vm", "api")
    other = replace(scope, tenant_id="tenant-" + uuid4().hex)
    dsn, write, read = telemetry_database(scope.tenant_id)
    _, other_write, _ = telemetry_database(other.tenant_id)
    maintenance = "sova_expire_" + uuid4().hex
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOINHERIT")
                      .format(sql.Identifier(maintenance)))
        grant_workload_telemetry(admin, maintenance, tenant_id=scope.tenant_id, expire=True)
        with pytest.raises(ContractError):
            grant_workload_telemetry(admin, maintenance, tenant_id=other.tenant_id, ingest=True)
    current = int(now.timestamp() * 10**9) - 1000000000
    recent = WorkloadHealthEvent(scope, "a" * 64, "1" * 32, "2" * 16, current, "sova.workload.ready")
    aged = replace(recent, trace_id="3" * 32, timestamp_ns=current - 48 * 3600 * 10**9)
    writer = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=write), tenant_id=scope.tenant_id)
    writer.record((recent, aged, replace(aged, trace_id="4" * 32)))
    foreign = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=other_write), tenant_id=other.tenant_id)
    foreign.record((replace(aged, scope=other),))
    retention = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=maintenance), tenant_id=scope.tenant_id)
    with pytest.raises(ContractError, match="no permission"):
        writer.expire_samples(retention_hours=24)
    with pytest.raises(ContractError, match="no permission"):
        retention.record((replace(recent, trace_id="5" * 32),))
    assert retention.expire_samples(retention_hours=24, batch=1) == 1
    assert retention.expire_samples(retention_hours=24, batch=1) == 1
    assert retention.expire_samples(retention_hours=24, batch=1) == 0
    with psycopg.connect(dsn, user=maintenance, autocommit=True) as conn:
        with conn.transaction():
            conn.execute("SELECT set_config('sova.tenant_id',%s,true)", (scope.tenant_id,))
            assert conn.execute("DELETE FROM sova_observability.workload_samples RETURNING trace_id").fetchall() == []
        with conn.transaction():
            conn.execute("SELECT set_config('sova.tenant_id',%s,true)", (other.tenant_id,))
            assert conn.execute("DELETE FROM sova_observability.workload_samples RETURNING trace_id").fetchall() == []
    reader = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=read), tenant_id=scope.tenant_id)
    assert len(reader.recent_health(scope, "a" * 64, now=now)["events"]) == 1
    with psycopg.connect(dsn, user=other_write) as conn:
        conn.execute("SELECT set_config('sova.tenant_id',%s,true)", (other.tenant_id,))
        assert conn.execute("SELECT trace_id FROM sova_observability.workload_samples").fetchall() == [(aged.trace_id,)]
