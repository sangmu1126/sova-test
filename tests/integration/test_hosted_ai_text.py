"""Actual HTTPS, authenticated service API and PostgreSQL reservation, with a protocol fixture."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import subprocess
from threading import Thread

from fastapi.testclient import TestClient
import psycopg
import pytest

from sova.adapters.postgres_ai_dispatch import PostgresAIDispatch
from sova.domain.ai_residency import DataPhase
from sova.domain.contracts import ResourceScope
from sova.ports.plans import RepositoryConflict
from sova.service.ai_text import HostedTextAI
from sova.service.api import create_app
from sova.service.control_plane import ControlPlane, Principal, Role

pytestmark = pytest.mark.postgres
TENANT, APP, ENV, ROUTE = "tenant-ai", "text-app", "private-vm", "summary"
URL = f"/v1/tenants/{TENANT}/applications/{APP}/environments/{ENV}/ai/{ROUTE}"


@pytest.fixture
def completion_endpoint(tmp_path):
    cert, key = tmp_path / "tls.pem", tmp_path / "tls.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        "-keyout", key, "-out", cert,
    ], check=True, capture_output=True, timeout=10)
    cert.chmod(0o600)
    calls, status = [], [200]

    class Listener(BaseHTTPRequestHandler):
        def do_POST(self):
            forwarded = json.loads(self.rfile.read(int(self.headers["content-length"])))
            calls.append((self.path, self.headers["authorization"], forwarded))
            self.send_response(status[0])
            if status[0] == 302:
                self.send_header("location", "/unapproved")
            self.end_headers()
            self.wfile.write(json.dumps({
                "model": "pinned-summary",
                "choices": [{"message": {"role": "assistant", "content": "합성 상담 요약"},
                             "finish_reason": "stop"}],
                "usage": {"completion_tokens": 5},
            }).encode())

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Listener) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://localhost:{server.server_port}", cert, calls, status
        finally:
            server.shutdown()
            thread.join(5)


def test_authenticated_route_checks_residency_tls_and_at_most_once_dispatch(
    postgres_database, tmp_path, now, completion_endpoint,
):
    origin, cert, calls, status = completion_endpoint
    dsn, role = postgres_database

    def connect():
        return psycopg.connect(dsn, user=role)

    token = tmp_path / "token"
    token.write_text("c" * 32)
    token.chmod(0o600)
    source = tmp_path / "approved-routes.json"
    rules = {str(phase): ["customer-zone"] for phase in DataPhase}
    doc = {"daily_dispatch_limit": 2, "routes": [{
        "tenant_id": TENANT, "application_id": APP, "environment_id": ENV,
        "endpoint_id": ROUTE, "provider": "vllm", "subjects": ["caller"], "purpose": "summary",
        "policy": {"id": "summary-policy", "revision": 1, "rules": rules,
                   "issued_at": (now - timedelta(minutes=1)).isoformat(),
                   "valid_until": (now + timedelta(minutes=2)).isoformat(), "max_input_bytes": 1024},
        "facts": {"rules": rules, "evidence_sha256": "a" * 64, "deployment_sha256": "b" * 64,
                  "observed_at": (now - timedelta(minutes=1)).isoformat(),
                  "valid_until": (now + timedelta(minutes=2)).isoformat()},
        "transport": {"origin": origin, "model": "pinned-summary", "ca_file": str(cert),
                      "ca_sha256": hashlib.sha256(cert.read_bytes()).hexdigest(),
                      "token_file": str(token), "max_tokens": 32},
    }]}

    def save():
        source.write_text(json.dumps(doc))
        source.chmod(0o600)

    save()
    principal = {"allow": Principal("caller", TENANT, frozenset({Role.AI_INVOKER})),
                 "no-role": Principal("caller", TENANT, frozenset({Role.AUDITOR})),
                 "other": Principal("other", TENANT, frozenset({Role.AI_INVOKER}))}
    hosted = HostedTextAI(str(source), reserve=PostgresAIDispatch(connect).reserve, clock=lambda: now)
    plane = ControlPlane(connect, settings=None, clock=lambda: now)
    app = create_app(plane, principal.__getitem__, ai_text=hosted)
    headers = {"authorization": "allow"}
    with TestClient(app) as api:
        assert api.get(URL, headers={"authorization": "no-role"}).status_code == 403
        assert api.get(URL, headers={"authorization": "other"}).status_code == 404
        assert api.get(URL.replace(TENANT, "another-tenant"), headers=headers).status_code == 403
        assert api.get(f"/v1/tenants/{TENANT}/applications/{APP}/plans", headers=headers).status_code == 403

        def body(request_id):
            route = api.get(URL, headers=headers).json()
            return {"request_id": request_id, "text": "합성 입력 자료",
                    **{key: route[key] for key in ("deployment_revision", "policy_digest")}}

        first = body("case-first")
        denied = first | {"policy_digest": "0" * 64}
        assert api.post(URL, json=denied, headers=headers).status_code == 422
        assert calls == []
        doc["routes"][0]["facts"]["rules"] = rules | {"storage": ["outside-customer-zone"]}
        save()
        assert api.post(URL, json=body("case-denied"), headers=headers).status_code == 422
        assert calls == []
        doc["routes"][0]["facts"]["rules"] = rules
        save()
        result = api.post(URL, json=first, headers=headers)
        assert result.status_code == 200, result.text
        assert result.json()["response"] == "합성 상담 요약"
        assert "합성" not in str(result.json()["receipt"])
        assert api.post(URL, json=first, headers=headers).status_code == 409
        assert len(calls) == 1 and calls[0][0] == "/v1/chat/completions"
        assert calls[0][2]["max_tokens"] == 32 and "tools" not in calls[0][2]
        status[0] = 302
        second = body("case-uncertain")
        assert api.post(URL, json=second, headers=headers).status_code == 422
        assert api.post(URL, json=second, headers=headers).status_code == 409
        assert api.post(URL, json=body("case-over-limit"), headers=headers).status_code == 422
        assert len(calls) == 2

    with connect() as conn:
        conn.execute("SELECT set_config('sova.tenant_id', %s, true)", (TENANT,))
        rows = conn.execute("SELECT to_jsonb(d) FROM sova_control.ai_text_dispatches d ORDER BY request_id").fetchall()
        assert [row[0]["request_id"] for row in rows] == ["case-first", "case-uncertain"]
        assert "합성 입력 자료" not in str(rows)
        conn.execute("SELECT set_config('sova.tenant_id', 'another-tenant', true)")
        assert conn.execute("SELECT count(*) FROM sova_control.ai_text_dispatches").fetchone()[0] == 0


def test_shared_application_reservation_does_not_replay_across_processes(postgres_database):
    from types import SimpleNamespace

    dsn, role = postgres_database
    scope = ResourceScope("tenant-parallel", APP, ENV, ROUTE)

    def reserve_once():
        repo = PostgresAIDispatch(lambda: psycopg.connect(dsn, user=role))
        try:
            repo.reserve(scope, request_id="concurrent", daily_limit=2,
                         endpoint=SimpleNamespace(endpoint_id=ROUTE, deployment_revision="b" * 64),
                         policy=SimpleNamespace(fingerprint="a" * 64))
        except RepositoryConflict:
            return False
        return True

    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(lambda _: reserve_once(), range(3))).count(True) == 1
