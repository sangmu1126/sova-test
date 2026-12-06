from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from oidc_fixture import AUDIENCE, ISSUER, Issuer
from test_service_control_plane import service as service  # noqa: F401

from sova.adapters.postgres_workload_telemetry import PostgresWorkloadTelemetry
from sova.adapters.registration import registry_codec
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.telemetry import SpanObservation, WorkloadHealthEvent
from sova.service.api import create_app
from sova.service.auth import BearerAuthenticator
from sova.service.control_plane import Role
from sova.service.operational_reads import OperationalReadModels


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


def test_only_registered_app_auditor_can_query_persisted_health(service, telemetry_database, now):
    dsn, ingest, read = telemetry_database
    tenant, app, plane = service["tenant"], service["app"], service["plane"]
    scope = ResourceScope(tenant, app, "aws-source", "consultation")
    event = WorkloadHealthEvent(scope, "a" * 64, "1" * 32, "2" * 16, int(now.timestamp() * 10**9), "sova.workload.ready")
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
