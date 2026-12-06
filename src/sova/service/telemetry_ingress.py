"""Private OTLP ingress for one operator-registered Collector and tenant."""

import asyncio
from datetime import UTC, datetime
import hmac
from pathlib import Path
import re
import ssl

from fastapi import FastAPI, Request, Response
from psycopg import Error as PostgresError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from sova.adapters.kubernetes.https import private_text
from sova.adapters.otel_collector import TelemetryProducer
from sova.adapters.otlp_projection import project_otlp, project_otlp_health_events
from sova.adapters.postgres_workload_telemetry import PostgresWorkloadTelemetry, TelemetryTenantUnavailable
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.json_documents import json_document


_LIMIT = 1048576
_MEDIA_TYPE = "application/x-protobuf"


def database_connection(env, *, name, read_only):
    from psycopg import connect
    from psycopg.conninfo import conninfo_to_dict

    from sova.service.config import _secret

    try:
        parameters = conninfo_to_dict(_secret(name, env))
    except PostgresError:
        raise ContractError("Invalid telemetry database connection details") from None
    host = parameters.get("host", "")
    if (parameters.get("sslmode") != "verify-full" or not host
            or any(c in ",/\\" or c.isspace() for c in host)
            or "service" in parameters or not parameters.get("user") or not parameters.get("dbname")
            or not Path(parameters.get("sslrootcert", "")).is_absolute()):
        raise ContractError("Telemetry requires one registered, identity-verified PostgreSQL endpoint")

    def open_database():
        conn = connect(**(parameters | {"connect_timeout": 2, "gssencmode": "disable"}))
        conn.read_only = read_only
        return conn

    return open_database


def _producers(path):
    if not Path(path).is_absolute():
        raise ContractError("Absolute telemetry registrations path required")
    raw = json_document(private_text(path, limit=65536), 65536)
    if (type(raw) is not dict or set(raw) != {"version", "producers"}
            or type(raw["version"]) is not int or raw["version"] != 1
            or type(raw["producers"]) is not list or not 1 <= len(raw["producers"]) <= 16):
        raise ContractError("Bounded workload registrations required")
    registrations = []
    for row in raw["producers"]:
        if (type(row) is not dict or set(row) != {"producer_id", "scope", "deployment_digest", "port",
                                                "token_file", "routes", "valid_until", "operational_signals"}
                or type(row["scope"]) is not dict
                or set(row["scope"]) != {"tenant_id", "application_id", "environment_id", "resource_id"}
                or type(row["routes"]) is not list or type(row["valid_until"]) is not str):
            raise ContractError("Exact workload producer registration required")
        registrations.append(TelemetryProducer(**(row | {"scope": ResourceScope(**row["scope"]),
                                                         "routes": tuple(row["routes"]),
                                                         "valid_until": datetime.fromisoformat(row["valid_until"])})))
    return tuple(registrations)


def _token(path):
    if not Path(path).is_absolute():
        raise ContractError("Absolute Collector credential path required")
    token = private_text(path, limit=4096).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.~+/-]{32,256}", token):
        raise ContractError("Bounded Collector bearer token required")
    return "Bearer " + token


def create_telemetry_ingress(producers, credential, writer, *, clock=lambda: datetime.now(UTC)):
    """The TLS listener must require a dedicated Collector client CA before serving this app."""
    if (type(producers) is not tuple or not 1 <= len(producers) <= 16
            or any(not isinstance(p, TelemetryProducer) for p in producers)
            or len({p.scope for p in producers}) != len(producers)
            or len({p.scope.tenant_id for p in producers}) != 1
            or not isinstance(writer, PostgresWorkloadTelemetry) or writer.tenant_id != producers[0].scope.tenant_id
            or type(credential) is not str or not re.fullmatch(r"Bearer [A-Za-z0-9_.~+/-]{32,256}", credential)):
        raise ContractError("Ingress requires a single registered tenant, Collector and dedicated writer")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    async def receive(request, project):
        headers = request.headers
        presented = headers.getlist("authorization")
        if (request.url.scheme != "https" or len(presented) != 1 or not presented[0].isascii()
                or not hmac.compare_digest(credential, presented[0])):
            return Response(status_code=403)
        if (headers.getlist("content-type") != [_MEDIA_TYPE]
                or headers.getlist("content-encoding") not in ([], ["identity"])
                or "transfer-encoding" in headers):
            return Response(status_code=415)
        lengths = headers.getlist("content-length")
        if len(lengths) != 1 or not re.fullmatch(r"[1-9][0-9]{0,6}", lengths[0]):
            return Response(status_code=411)
        length = int(lengths[0])
        if length > _LIMIT:
            return Response(status_code=413)
        raw = bytearray()
        try:
            async with asyncio.timeout(2.5):
                async for chunk in request.stream():
                    if len(raw) + len(chunk) > length:
                        return Response(status_code=400)
                    raw.extend(chunk)
        except TimeoutError:
            return Response(status_code=408)
        except ClientDisconnect:
            return Response(status_code=400)
        if len(raw) != length:
            return Response(status_code=400)
        try:
            batch = project(bytes(raw), producers, authenticate_collector=lambda: True, now=clock())
        except ContractError:
            return Response(status_code=400)
        if batch:
            try:
                await run_in_threadpool(writer.record, batch)
            except (TelemetryTenantUnavailable, PostgresError, OSError):
                return Response(status_code=503)
            except ContractError:
                return Response(status_code=409)
        return Response(content=b"", status_code=200, media_type=_MEDIA_TYPE)

    @app.post("/v1/traces")
    async def traces(request: Request):
        return await receive(request, project_otlp)

    @app.post("/v1/logs")
    async def logs(request: Request):
        return await receive(request, project_otlp_health_events)

    return app


def serve_telemetry(*, host, port, env):
    import uvicorn

    from sova.service.config import _required

    bindings = _producers(_required("SOVA_TELEMETRY_PRODUCERS_FILE", env))
    credential = _token(_required("SOVA_TELEMETRY_COLLECTOR_TOKEN_FILE", env))
    connect = database_connection(env, name="SOVA_WORKLOAD_TELEMETRY_WRITE_DSN_FILE", read_only=False)
    writer = PostgresWorkloadTelemetry(connect, tenant_id=bindings[0].scope.tenant_id)
    app = create_telemetry_ingress(bindings, credential, writer)
    uvicorn.run(app, host=host, port=port, proxy_headers=False, server_header=False, access_log=False, log_config=None,
                ssl_certfile=_required("SOVA_TELEMETRY_CERT_FILE", env),
                ssl_keyfile=_required("SOVA_TELEMETRY_KEY_FILE", env),
                ssl_ca_certs=_required("SOVA_TELEMETRY_CLIENT_CA_FILE", env), ssl_cert_reqs=ssl.CERT_REQUIRED,
                limit_concurrency=32, timeout_keep_alive=3, timeout_graceful_shutdown=6)
    return 0
