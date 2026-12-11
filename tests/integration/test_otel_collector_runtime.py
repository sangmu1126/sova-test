"""Opt-in qualification against a pinned, real OTel Collector container.

Only synthetic telemetry, ephemeral certificates and loopback listeners. No cloud
credentials, production apps or external telemetry backends are used.
"""

from contextlib import contextmanager, ExitStack
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
from threading import Thread, Lock
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("SOVA_TEST_COLLECTOR") != "1",
    reason="explicit real Collector qualification required",
)


@pytest.mark.postgres_tls
def test_actual_database_login_failure_alerts_through_collector(postgres_database, tmp_path):
    qualify_application_alert(postgres_database, tmp_path, dependency="database")


@pytest.mark.postgres_tls
def test_actual_attachment_unavailability_alerts_through_collector(postgres_database, tmp_path):
    qualify_application_alert(postgres_database, tmp_path, dependency="attachment")


def qualify_application_alert(postgres_database, tmp_path, *, dependency):
    configured = os.environ.get("SOVA_TEST_LOCAL_ALERT_RUNTIME")
    if not configured:
        pytest.skip("Explicit metric, Collector and alert runtime images required")
    import psycopg
    from psycopg import sql
    from fastapi.testclient import TestClient
    from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from examples.consultation.objects import LocalObjects
    from examples.consultation.operator import prepare
    from examples.consultation.service import create_app
    from examples.consultation.storage import ConsultationStore
    from examples.consultation.telemetry import WorkloadTelemetry
    from qualification_alert_delivery import main
    from sova.service.prometheus_samples import ATTACHMENT_ALERT, ATTACHMENT_ROUTE, HEALTH_ALERTS

    dsn, _ = postgres_database
    namespace = "alert_" + uuid4().hex[:16]
    role = namespace + "_app"
    paired = dependency == "database"
    target_schema, target_role = namespace + "_target", namespace + "_target_app"
    out = Path(os.environ["SOVA_TEST_QUALIFICATION_ARTIFACTS"]) / "application-alert-delivery"
    runtime = json.loads(Path(configured).read_text())
    assert type(runtime) is dict and set(runtime) == {"prometheus", "alertmanager", "haproxy", "python", "collector"}
    if dependency == "attachment":
        out = out.with_name("attachment-alert-delivery")
    args = ["--artifacts", str(out)]
    for name, image in runtime.items():
        args.extend(("--" + name, image))
    with psycopg.connect(dsn, autocommit=True) as admin:
        principal = sql.Identifier(role)
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOINHERIT").format(principal))
        try:
            users = prepare(admin, schema=namespace, app_role=role, valid_until=datetime.now(UTC) + timedelta(minutes=10))
            spans = InMemorySpanExporter()
            telemetry = WorkloadTelemetry(application_id="orders", environment="source",
                                           deployment_revision="a" * 64, exporter=spans)
            store = ConsultationStore(lambda: psycopg.connect(dsn, user=role), environment="source", schema=namespace)
            origin = "http://127.0.0.1:8799"
            objects = LocalObjects(tmp_path / "objects")
            with ExitStack() as applications:
                client = applications.enter_context(TestClient(create_app(store, origin=origin, telemetry=telemetry, objects=objects),
                                                               base_url=origin, headers={"Origin": origin}))
                if paired:
                    admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOINHERIT")
                                  .format(sql.Identifier(target_role)))
                    prepare(admin, schema=target_schema, app_role=target_role, valid_until=datetime.now(UTC) + timedelta(minutes=10))
                    target_spans = InMemorySpanExporter()
                    target_telemetry = WorkloadTelemetry(application_id="orders", environment="target",
                                                         deployment_revision="b" * 64, exporter=target_spans)
                    target_store = ConsultationStore(lambda: psycopg.connect(dsn, user=target_role),
                                                     environment="target", schema=target_schema)
                    target_client = applications.enter_context(TestClient(
                        create_app(target_store, origin=origin, telemetry=target_telemetry,
                                   objects=LocalObjects(tmp_path / "target-objects")), base_url=origin,
                        headers={"Origin": origin},
                    ))
                path, route = "/health", "/health"
                if dependency == "attachment":
                    user = users[0]
                    login = client.post("/api/session", json={"invite": user["invite"]})
                    assert login.status_code == 200
                    client.headers["X-Consultation-CSRF"] = login.json()["csrf"]
                    attachment_id = str(uuid4())
                    filename = objects.root / attachment_id
                    offline = tmp_path / "temporarily-unavailable-attachment"
                    content = b"isolated attachment availability proof"
                    route = ATTACHMENT_ROUTE
                    path = f"/api/rooms/{user['room_id']}/attachments/{attachment_id}"
                    upload = client.put(path, content=content, headers={"Content-Type": "application/octet-stream"})
                    assert upload.status_code == 200
                    assert telemetry.provider.force_flush(timeout_millis=4000)
                    spans.clear()

                def capture(phase):
                    if phase in ("first-failure", "recovered"):
                        if dependency == "attachment":
                            (filename if phase == "first-failure" else offline).rename(
                                offline if phase == "first-failure" else filename
                            )
                        else:
                            verb = sql.SQL("NOLOGIN" if phase == "first-failure" else "LOGIN")
                            admin.execute(sql.SQL("ALTER ROLE {} {}").format(principal, verb))
                    expected = [503] if phase == "first-failure" else ([503] * 4 if phase == "repeated-failure" else [200])
                    responses = [client.get(path) for _ in expected]
                    assert [res.status_code for res in responses] == expected
                    if dependency == "attachment":
                        assert client.get("/health").status_code == 200
                        for res in responses:
                            if res.status_code == 200:
                                assert res.content == content
                            else:
                                assert res.json() == {"error": "object_store_unavailable"}
                    assert telemetry.provider.force_flush(timeout_millis=4000)
                    finished = spans.get_finished_spans()
                    current = [span for span in finished if span.attributes["http.route"] == route]
                    assert len(current) == len(expected)
                    if dependency == "attachment":
                        health, = [span for span in finished if span.attributes["http.route"] == "/health"]
                        assert health.attributes["http.response.status_code"] == 200
                    payload = encode_spans(finished).SerializeToString()
                    if dependency == "attachment":
                        assert content not in payload and path.encode() not in payload
                    spans.clear()
                    target_payload = None
                    if paired:
                        assert target_client.get("/health").status_code == 200
                        assert target_telemetry.provider.force_flush(timeout_millis=4000)
                        target_payload = encode_spans(target_spans.get_finished_spans()).SerializeToString()
                        target_spans.clear()
                    return payload, expected, target_payload

                main(args, capture_http=capture, attachments=dependency == "attachment", paired=paired)
        finally:
            if paired:
                admin.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(target_schema)))
                admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(target_role)))
            admin.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(namespace)))
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(principal))
    receipt = json.loads((out / "qualification.json").read_text())
    assert receipt["application_http_responses"] == [200, 503, 503, 503, 503, 503, 200]
    assert receipt["selected_alert"] == (ATTACHMENT_ALERT if dependency == "attachment" else HEALTH_ALERTS[0])
    assert receipt["delivery"][:3] == [["firing", 503], ["firing", 204], ["resolved", 204]]
    assert receipt["scoped_api_firing_seen"] and receipt["containers_removed"] and receipt["network_removed"]
    if paired:
        assert receipt["paired_observations"] == {"target_http_only_200": True, "source_http_503_seen": True,
                                                 "wrong_producer_refused": True, "one_observation_timestamp": True}


def certificates(root, *, extra_names=()):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "sova-private-collector-test")]
    )
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    root.mkdir(mode=0o700)
    (root / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for name in ("collector", "backend", "producer", "metrics-collector", "observer", *extra_names):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.DNSName("host.docker.internal"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                        *([x509.DNSName("collector.sova.internal")] if name in {"collector", "metrics-collector"} else []),
                        *([x509.DNSName("observer.sova.internal")] if name == "observer" else []),
                        *([x509.DNSName(name + ".sova.internal")] if name in extra_names else []),
                    ]
                ),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        (root / (name + ".pem")).write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
        )
        path = root / (name + ".key")
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        path.chmod(0o600)


@contextmanager
def live_ingress(tmp_path, producers, token, dsn, session):
    import requests

    def private(name, text):
        path = tmp_path / name
        path.write_text(text)
        path.chmod(0o600)
        return str(path)

    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    tls = tmp_path / "tls"
    serialized = [asdict(p) | {"valid_until": p.valid_until.isoformat()} for p in producers]
    config = os.environ | {
        "SOVA_TELEMETRY_PRODUCERS_FILE": private("registrations.json", json.dumps({"version": 1, "producers": serialized})),
        "SOVA_TELEMETRY_COLLECTOR_TOKEN_FILE": private("receiver.token", token),
        "SOVA_WORKLOAD_TELEMETRY_WRITE_DSN_FILE": private("receiver.dsn", dsn),
        "SOVA_TELEMETRY_CERT_FILE": str(tls / "backend.pem"),
        "SOVA_TELEMETRY_KEY_FILE": str(tls / "backend.key"),
        "SOVA_TELEMETRY_CLIENT_CA_FILE": str(tls / "ca.pem"),
    }
    with (tmp_path / "ingress.log").open("w+") as log:
        process = subprocess.Popen([sys.executable, "-m", "sova.service.main", "serve-telemetry", "--port", str(port)],
                                   env=config, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        client = {"verify": str(tls / "ca.pem"), "cert": (str(tls / "collector.pem"), str(tls / "collector.key")),
                  "timeout": 2}
        url = f"https://127.0.0.1:{port}/v1/traces"
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and process.poll() is None:
                try:
                    if session.post(url, **client).status_code == 403:
                        break
                except requests.ConnectionError:
                    time.sleep(.1)
            else:
                log.seek(0)
                pytest.fail(f"Own ingress did not start: {log.read()[-3000:]}")
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/x-protobuf"}
            with pytest.raises(requests.ConnectionError):
                with requests.Session() as anonymous:
                    anonymous.trust_env = False
                    anonymous.post(url, data=b"bad protobuf", headers=headers, verify=client["verify"], timeout=2)
            assert session.post(url, data=b"bad protobuf", headers=headers, **client).status_code == 400
            assert session.post(url, data=b"gzip", headers=headers | {"Content-Encoding": "gzip"}, **client).status_code == 415
            assert session.post(url, data=b"0" * 1048577, headers=headers, **client).status_code == 413
            yield f"https://host.docker.internal:{port}"
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)


@pytest.mark.parametrize("operational_signals", [False, True])
def test_real_collector_tls_auth_scope_and_minimal_projection(tmp_path, operational_signals, monkeypatch, request):
    requests = pytest.importorskip("requests")
    pytest.importorskip("opentelemetry.proto")
    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
        ExportTraceServiceRequest,
    )
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
    from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
    from sova.adapters.otel_collector import (
        TelemetryProducer,
        COLLECTOR_IMAGE,
        collector_configuration,
    )
    from sova.adapters.otlp_projection import project_otlp, project_otlp_health_events
    from sova.domain.contracts import ResourceScope

    candidate = os.environ.get("SOVA_TEST_COLLECTOR_IMAGE", COLLECTOR_IMAGE)
    assert re.fullmatch(r"(?:[a-z0-9./_-]+@)?sha256:[0-9a-f]{64}", candidate), (
        "Qualification requires an immutable candidate image, never a tag")
    certificates(tmp_path / "tls")
    tokens = tmp_path / "secrets"
    tokens.mkdir(mode=0o700)
    values = {name: secrets.token_hex(32) for name in ("source", "target", "backend")}
    for name, value in values.items():
        path = tokens / (name + ".token")
        path.write_text(value)
        path.chmod(0o600)
    now = datetime.now(UTC)
    source = TelemetryProducer(
        "source",
        ResourceScope("tenant-test", "consultation", "source", "app"),
        "a" * 64,
        4318,
        "/secrets/source.token",
        ("/health",),
        now + timedelta(minutes=5),
        operational_signals=operational_signals,
    )
    target = replace(
        source,
        producer_id="target",
        scope=replace(source.scope, environment_id="target"),
        port=4319,
        token_file="/secrets/target.token",
    )
    observations = []
    operational = {"logs": [], "metrics": []}
    projected_events = []
    raw_safe = []
    errors = []
    lock = Lock()
    reader = writer_dsn = None
    if operational_signals and os.environ.get("SOVA_TEST_OTLP_POSTGRES") == "1":
        import psycopg
        from psycopg.conninfo import make_conninfo
        from sova.adapters.postgres_workload_telemetry import PostgresWorkloadTelemetry

        dsn, ingest_role, read_role = request.getfixturevalue("telemetry_database")(source.scope.tenant_id)
        writer_dsn = make_conninfo(dsn, user=ingest_role)
        reader = PostgresWorkloadTelemetry(lambda: psycopg.connect(dsn, user=read_role), tenant_id=source.scope.tenant_id)

    class Sink(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            cert = self.connection.getpeercert()
            cn = dict(pair for group in cert.get("subject", ()) for pair in group).get(
                "commonName"
            )
            signal = self.path.rsplit("/", 1)[-1]
            paths = {"/v1/traces", "/v1/logs", "/v1/metrics"} if operational_signals else {"/v1/traces"}
            if self.path not in paths or cn != "collector" or self.headers.get("Authorization") != "Bearer " + values["backend"]:
                self.send_response(403)
                self.end_headers()
                return
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 1048576:
                self.send_response(413)
                self.end_headers()
                return
            payload = self.rfile.read(size)
            try:
                # Memory-only privacy assertion; raw telemetry is never persisted.
                assert (
                    b"private-content" not in payload
                    and b"attacker-tenant" not in payload
                )
                if signal == "traces":
                    rows = project_otlp(payload, (source, target), authenticate_collector=lambda: None,
                                        now=datetime.now(UTC))
                    with lock:
                        observations.extend(rows)
                        raw_safe.append(True)
                else:
                    message = ExportLogsServiceRequest() if signal == "logs" else ExportMetricsServiceRequest()
                    message.ParseFromString(payload)
                    events = project_otlp_health_events(payload, (source, target), authenticate_collector=lambda: None,
                                                       now=datetime.now(UTC)) if signal == "logs" else ()
                    with lock:
                        operational[signal].append(message)
                        projected_events.extend(events)
            except Exception as exc:
                with lock:
                    errors.append(type(exc).__name__ + ": " + str(exc))
                self.send_response(400)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Sink)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(tmp_path / "tls/backend.pem", tmp_path / "tls/backend.key")
    context.load_verify_locations(tmp_path / "tls/ca.pem")
    context.verify_mode = ssl.CERT_REQUIRED
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    config = collector_configuration(
        (source, target),
        backend_endpoint=f"https://host.docker.internal:{server.server_port}",
        now=now,
    )
    configpath = tmp_path / "collector.json"
    configpath.write_text(json.dumps(config))
    name = "sova-otel-test-" + uuid4().hex[:12]
    common = [
        "--pull", "never",
        "--label", "io.sova.owner=" + name,
        "--user",
        str(os.getuid()),
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        "256m",
        "--cpus",
        "0.5",
        "--mount",
        f"type=bind,src={tmp_path}/tls,dst=/tls,readonly",
        "--mount",
        f"type=bind,src={tokens},dst=/secrets,readonly",
        "--mount",
        f"type=bind,src={configpath},dst=/config.json,readonly",
    ]

    def docker(*args, check=True):
        return subprocess.run(
            ["docker", *args], capture_output=True, text=True, timeout=120, check=check
        )

    session = requests.Session()
    session.trust_env = False
    owned_processes = ExitStack()
    try:
        metrics_query = restart_metrics = metrics_registration = None
        metrics_image = os.environ.get("SOVA_TEST_PROMETHEUS_IMAGE")
        if operational_signals and metrics_image:
            from otel_metrics_backend import prometheus_runtime

            metric_endpoint, metrics_query, restart_metrics, metrics_registration = owned_processes.enter_context(
                prometheus_runtime(docker, session, tmp_path, metrics_image))
            for dest, source_file in (("metrics-ca.pem", "ca.pem"), ("metrics-client.pem", "metrics-collector.pem"),
                                      ("metrics-client.key", "metrics-collector.key")):
                path = tmp_path / "tls" / dest
                path.write_bytes((tmp_path / "tls" / source_file).read_bytes())
                path.chmod(0o600)
            path = tokens / "metrics-backend.token"
            path.write_text(secrets.token_hex(32))
            path.chmod(0o600)
            config = collector_configuration((source, target), backend_endpoint=f"https://host.docker.internal:{server.server_port}",
                                             metrics_backend_endpoint=metric_endpoint, now=now)
            for pipe, value in config["service"]["pipelines"].items():
                if pipe.startswith("metrics/"):
                    value["exporters"].append("otlp_http/backend")
        if writer_dsn:
            origin = owned_processes.enter_context(live_ingress(tmp_path, (source, target), values["backend"], writer_dsn, session))
            config["exporters"]["otlp_http/qualified-ingress"] = config["exporters"]["otlp_http/backend"] | {"endpoint": origin}
            for pipe, value in config["service"]["pipelines"].items():
                if pipe.startswith(("traces/", "logs/")):
                    value["exporters"].append("otlp_http/qualified-ingress")
        configpath.write_text(json.dumps(config))
        validation = docker(
            "run",
            "--rm",
            "--name", name + "-validate",
            *common,
            candidate,
            "validate",
            "--config=/config.json",
            check=False,
        )
        assert validation.returncode == 0, validation.stderr[-8000:]
        with socket.socket() as source_socket, socket.socket() as target_socket:
            source_socket.bind(("127.0.0.1", 0))
            target_socket.bind(("127.0.0.1", 0))
            source_port, target_port = source_socket.getsockname()[1], target_socket.getsockname()[1]
        docker(
            "run",
            "-d",
            "--name",
            name,
            "--label",
            "io.sova.fixture=collector-qualification",
            "--publish",
            f"127.0.0.1:{source_port}:4318",
            "--publish",
            f"127.0.0.1:{target_port}:4319",
            *common,
            candidate,
            "--config=/config.json",
        )
        ports = json.loads(docker("inspect", name).stdout)[0]["NetworkSettings"][
            "Ports"
        ]
        endpoints = {
            key: f"https://127.0.0.1:{ports[str(port) + '/tcp'][0]['HostPort']}/v1/traces"
            for key, port in (("source", 4318), ("target", 4319))
        }
        msg = ExportTraceServiceRequest()
        resource = msg.resource_spans.add()
        resource.resource.attributes.add(
            key="sova.tenant.id"
        ).value.string_value = "attacker-tenant"
        group = resource.scope_spans.add()
        group.scope.name = "private-content"
        span = group.spans.add(
            name="private-content",
            kind=2,
            trace_id=bytes.fromhex("1" * 32),
            span_id=bytes.fromhex("2" * 16),
            start_time_unix_nano=time.time_ns() - 1000000,
            end_time_unix_nano=time.time_ns(),
        )
        span.attributes.add(key="http.route").value.string_value = "/health"
        span.attributes.add(key="http.request.method").value.string_value = "GET"
        span.attributes.add(key="http.response.status_code").value.int_value = 200
        span.attributes.add(key="authorization").value.string_value = "private-content"
        data = msg.SerializeToString()

        def send(name, token, certificate=True, payload=data, *, signal="traces"):
            class VerifiedTLS(requests.adapters.HTTPAdapter):
                def init_poolmanager(self, *args, **kwargs):
                    ctx = ssl.create_default_context(
                        cafile=str(tmp_path / "tls/ca.pem")
                    )
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    kwargs["ssl_context"] = ctx
                    return super().init_poolmanager(*args, **kwargs)

            # A new pool prevents a previously authenticated mTLS connection
            # from invalidating the missing-certificate negative test.
            local = requests.Session()
            local.trust_env = False
            local.mount("https://", VerifiedTLS())
            try:
                return local.post(
                    endpoints[name].rsplit("/", 1)[0] + "/" + signal,
                    data=payload,
                    headers={
                        "Content-Type": "application/x-protobuf",
                        "Authorization": "Bearer " + token,
                    },
                    verify=str(tmp_path / "tls/ca.pem"),
                    cert=(
                        str(tmp_path / "tls/producer.pem"),
                        str(tmp_path / "tls/producer.key"),
                    )
                    if certificate
                    else None,
                    timeout=4,
                )
            finally:
                local.close()

        # A published Docker port can accept TCP before the TLS receiver
        # has initialized. Only the startup check retries connection failures.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                response = send("source", values["target"])
                break
            except requests.ConnectionError:
                time.sleep(0.3)
        else:
            pytest.fail(
                "Own Collector did not start: "
                + docker("logs", name, check=False).stderr[-8000:]
            )
        assert response.status_code in (401, 403)
        with pytest.raises(requests.exceptions.SSLError):
            send("source", values["source"], False)
        for producer in ("source", "target"):
            assert send(producer, values[producer]).status_code == 200
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and len(observations) < 2 and not errors:
            time.sleep(0.1)
        assert not errors, errors
        assert len(observations) == 2, docker("logs", name).stderr[-8000:]
        assert {s.scope.environment_id for s in observations} == {"source", "target"}
        assert (
            all(s.scope.tenant_id == "tenant-test" for s in observations)
            and len(raw_safe) >= 1
        )
        if operational_signals:
            logs = ExportLogsServiceRequest()
            group = logs.resource_logs.add().scope_logs.add()
            group.scope.name = "private-content"
            for code in ("sova.workload.degraded", "private-content"):
                record = group.log_records.add(event_name=code, severity_text="private-content",
                                               time_unix_nano=time.time_ns(), trace_id=span.trace_id, span_id=span.span_id)
                record.body.string_value = "private-content"
                record.attributes.add(key="customer").value.string_value = "private-content"
            for producer in ("source", "target"):
                assert send(producer, values[producer], payload=logs.SerializeToString(), signal="logs").status_code == 200
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and not errors:
                with lock:
                    log_resources = [r for payload in operational["logs"] for r in payload.resource_logs]
                    metric_resources = [r for payload in operational["metrics"] for r in payload.resource_metrics]
                if len(log_resources) >= 2 and len(metric_resources) >= 2:
                    break
                time.sleep(.1)
            assert not errors, errors

            def labels(resource):
                return {a.key: a.value.string_value for a in resource.resource.attributes}

            for resources in (log_resources, metric_resources):
                assert {labels(resource)["sova.environment.id"] for resource in resources} == {"source", "target"}
                assert all(labels(resource)["sova.tenant.id"] == "tenant-test" for resource in resources)
            logs = [record for resource in log_resources for group in resource.scope_logs for record in group.log_records]
            assert [record.event_name for record in logs] == ["sova.workload.degraded"] * 2
            assert all(record.trace_id == span.trace_id and not record.attributes and not record.body.string_value for record in logs)
            assert {event.scope.environment_id for event in projected_events} == {"source", "target"}
            metrics = [metric for r in metric_resources for group in r.scope_metrics for metric in group.metrics]
            assert metrics and all(metric.name.startswith("sova.sampled_http.") for metric in metrics)
            assert {metric.WhichOneof("data") for metric in metrics} == {"sum", "histogram"}
            for metric in metrics:
                for point in getattr(metric, metric.WhichOneof("data")).data_points:
                    assert not point.exemplars
                    dimensions = {a.key for a in point.attributes}
                    assert {"http.route", "http.response.status_code", "collector.instance.id"} <= dimensions
            if metrics_query:
                deadline = time.monotonic() + 12
                while True:
                    rows = metrics_query()
                    environments = {item["metric"]["sova_environment_id"] for item in rows if float(item["value"][1]) >= 1}
                    if environments == {"source", "target"} or time.monotonic() >= deadline:
                        break
                    time.sleep(.2)
                assert environments == {"source", "target"}, rows
                at = time.time()
                baseline = metrics_query(at=at)
                from sova.service.operational_reads import OperationalReadModels

                scopes = (source, target)
                read_models = OperationalReadModels([{
                    "tenant_id": source.scope.tenant_id, "application_id": source.scope.application_id,
                    "health": None, "cost": None, "prometheus_backend": metrics_registration(),
                    "workload_health": [{"environment_id": p.scope.environment_id, "resource_id": p.scope.resource_id,
                                         "deployment_digest": p.deployment_digest, "valid_until": p.valid_until.isoformat()}
                                        for p in scopes],
                }])
                rendered = read_models.read(source.scope.tenant_id, source.scope.application_id)["prometheus_samples"]
                assert rendered["authorizes_execution"] is False
                assert all(item["status"] == "observed" and item["counts"] == [{"http_status": 200, "sampled_count": 1}]
                           for item in rendered["workloads"])
                assert "prometheus_samples" not in read_models.read("other-tenant", source.scope.application_id)
                restart_metrics()
                restored = metrics_query(at=at)
                assert sorted(restored, key=lambda item: json.dumps(item["metric"], sort_keys=True)) == sorted(
                    baseline, key=lambda item: json.dumps(item["metric"], sort_keys=True))
                if directory := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
                    receipt = Path(directory) / "sampled-metric-restart.json"
                    receipt.write_text(json.dumps({"image": metrics_image, "query_timestamp": at,
                                                   "before_restart": baseline, "after_restart": restored,
                                                   "scoped_dashboard_samples": rendered}, indent=2))
        # The actual reference workload SDK exports through the same mTLS path.
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
            OTLPSpanExporter,
        )
        from examples.consultation.telemetry import WorkloadTelemetry

        exporter_session = requests.Session()
        exporter_session.trust_env = False
        exporter = OTLPSpanExporter(
            endpoint=endpoints["source"],
            certificate_file=str(tmp_path / "tls/ca.pem"),
            client_certificate_file=str(tmp_path / "tls/producer.pem"),
            client_key_file=str(tmp_path / "tls/producer.key"),
            headers={"Authorization": "Bearer " + values["source"]},
            session=exporter_session,
            timeout=3,
        )
        telemetry = WorkloadTelemetry(
            application_id="consultation",
            environment="source",
            deployment_revision="a" * 64,
            exporter=exporter,
        )
        try:
            with telemetry.span("GET", "/health") as actual:
                actual.set_attribute("http.response.status_code", 200)
                actual.set_attribute("gen_ai.input.messages", "private-content")
            assert telemetry.provider.force_flush(timeout_millis=5000)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and len(observations) < 3 and not errors:
                time.sleep(0.1)
            assert not errors and len(observations) == 3
        finally:
            telemetry.close()
        # Unapproved raw path and event payload must be dropped, not merely hidden in UI.
        span.attributes[0].value.string_value = "/private-content"
        assert (
            send(
                "source", values["source"], payload=msg.SerializeToString()
            ).status_code
            == 200
        )
        span.attributes[0].value.string_value = "/health"
        span.events.add(name="private-content")
        assert (
            send(
                "source", values["source"], payload=msg.SerializeToString()
            ).status_code
            == 200
        )
        time.sleep(0.7)
        assert len(observations) == 3
        if operational_signals:
            from fastapi.testclient import TestClient
            from examples.consultation.service import create_app
            from examples.consultation.storage import DatabaseBoundary

            def install_credential(path, value):
                replacement = path.with_suffix(".next")
                replacement.touch(mode=0o600)
                replacement.write_text(value)
                replacement.replace(path)

            def credential_status(value):
                return send("source", value, payload=b"").status_code

            def restart_own_collector(allowed, retiring=None):
                found = docker("inspect", "--format", '{{index .Config.Labels "io.sova.fixture"}}', name)
                assert found.stdout.strip() == "collector-qualification"
                docker("restart", name)
                current = json.loads(docker("inspect", name).stdout)[0]["NetworkSettings"]["Ports"]
                assert current == ports
                deadline = time.monotonic() + 30
                status = None
                while time.monotonic() < deadline:
                    try:
                        status = credential_status(allowed)
                        if status == 200:
                            break
                    except requests.ConnectionError:
                        pass
                    time.sleep(.3)
                else:
                    container = docker("inspect", "--format", "{{.State.Status}}", name).stdout.strip()
                    pytest.fail(f"The owned Collector did not activate the registration (HTTP {status}, container {container})")
                if retiring is not None:
                    status = credential_status(retiring)
                    assert status in (401, 403)

            producer_file = tmp_path / "active-producer.token"
            install_credential(producer_file, values["source"])
            collector_file = tokens / "source.token"
            following = secrets.token_hex(32)
            route = tmp_path / "producer.json"
            route.write_text(json.dumps({"origin": endpoints["source"].removesuffix("/v1/traces"),
                "ca_file": str(tmp_path / "tls/ca.pem"), "cert_file": str(tmp_path / "tls/producer.pem"),
                "key_file": str(tmp_path / "tls/producer.key"), "token_file": str(producer_file)}))
            route.chmod(0o600)
            monkeypatch.setenv("CONSULTATION_OTLP_CONFIG_FILE", str(route))

            class ReadinessStore:
                environment = "source"
                ready = True

                def health(self):
                    if not self.ready:
                        raise DatabaseBoundary()
                    return {"status": "ready"}

            store = ReadinessStore()
            origin = "http://127.0.0.1:8794"
            consultation = create_app(store, origin=origin, objects=object())
            with TestClient(consultation, base_url=origin) as client:
                assert client.get("/health").status_code == client.get("/health").status_code == 200
                assert consultation.state.telemetry.log_provider.force_flush(timeout_millis=5000)
                assert consultation.state.telemetry.provider.force_flush(timeout_millis=5000)
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    with lock:
                        before = len(observations)
                        delivered = any(record.event_name == "sova.workload.ready"
                                        for payload in operational["logs"] for r in payload.resource_logs
                                        for group in r.scope_logs for record in group.log_records)
                    if before >= 5 and delivered:
                        break
                    time.sleep(.1)
                else:
                    pytest.fail("Readiness telemetry did not drain before Collector replacement")
                install_credential(collector_file, values["source"] + "\n" + following + "\n")
                restart_own_collector(following)
                previous_status = credential_status(values["source"])
                assert previous_status == 200
                install_credential(producer_file, following)
                install_credential(collector_file, following + "\n")
                restart_own_collector(following, retiring=values["source"])
                foreign_status = send("target", following, payload=b"").status_code
                assert foreign_status in (401, 403)
                replacement_status = credential_status(following)
                retired_status = credential_status(values["source"])
                assert replacement_status == 200 and retired_status in (401, 403)
                store.ready = False
                assert client.get("/health").status_code == client.get("/health").status_code == 503
                store.ready = True
                assert client.get("/health").status_code == 200
                assert consultation.state.telemetry.log_provider.force_flush(timeout_millis=5000)
                assert consultation.state.telemetry.provider.force_flush(timeout_millis=5000)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not errors:
                with lock:
                    workload_logs = [record for payload in operational["logs"] for r in payload.resource_logs
                                     for group in r.scope_logs for record in group.log_records
                                     if record.trace_id != span.trace_id]
                if len(workload_logs) >= 3 and len(observations) >= 8:
                    break
                time.sleep(.1)
            assert not errors, errors
            assert len(observations) == 8
            assert [record.event_name for record in workload_logs] == [
                "sova.workload.ready", "sova.workload.degraded", "sova.workload.recovered",
            ]
            assert {record.trace_id.hex() for record in workload_logs} <= {item.trace_id for item in observations}
            if artifacts := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
                proof = {
                    "scope": "run-owned mTLS Collector",
                    "previous_credential_during_overlap": previous_status,
                    "previous_credential_after_retirement": retired_status,
                    "current_credential": replacement_status,
                    "current_credential_at_other_listener": foreign_status,
                    "application_process_restarted": False,
                    "collector_restarts": 2,
                    "projected_application_spans": 5,
                    "projected_application_events": [record.event_name for record in workload_logs],
                }
                (Path(artifacts) / "collector-credential-rotation.json").write_text(json.dumps(proof) + "\n")
            if reader:
                deadline = time.monotonic() + 8
                while True:
                    history = reader.recent_health(source.scope, source.deployment_digest, now=datetime.now(UTC))
                    current = [item for item in history["events"] if item["trace_id"] != span.trace_id.hex()]
                    if (len(current) == 3 and all(item["correlation"] == "matched" for item in current)) or time.monotonic() >= deadline:
                        break
                    time.sleep(.1)
                assert [(item["event"], item["correlation"]) for item in current] == [
                    ("sova.workload.recovered", "matched"), ("sova.workload.degraded", "matched"),
                    ("sova.workload.ready", "matched"),
                ]
                target_history = reader.recent_health(target.scope, target.deployment_digest, now=datetime.now(UTC))
                assert len(target_history["events"]) == 1 and not history["authorizes_execution"]
                if artifacts := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
                    (Path(artifacts) / "collector-persisted-health.json").write_text(json.dumps({
                        "source_events": [{"event": row["event"], "correlation": row["correlation"]}
                                          for row in current],
                        "destination_events": len(target_history["events"]),
                        "authorizes_execution": False,
                    }) + "\n")
    finally:
        try:
            docker("rm", "-f", name, name + "-validate", check=False)
        finally:
            owned_processes.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            session.close()
        assert not docker("ps", "-aq", "--filter", "label=io.sova.owner=" + name).stdout.strip()
