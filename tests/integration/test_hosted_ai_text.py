"""Actual HTTPS, authenticated service API and PostgreSQL reservation, with a protocol fixture."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
from threading import Event, Thread
import time
from urllib.parse import urlsplit

from fastapi.testclient import TestClient
import httpx
import psycopg
import pytest

from sova.adapters.kubernetes.https import private_text
from sova.adapters.azure_arm_inventory import ARM_SCOPE, OPENAI_SCOPE
from sova.adapters.postgres_ai_dispatch import PostgresAIDispatch
from sova.domain.ai_residency import DataPhase
from sova.domain.contracts import ResourceScope, canonical_json
from sova.ports.plans import RepositoryConflict
from sova.service.ai_text import HostedTextAI
from sova.service.api import create_app
from sova.service.control_plane import ControlPlane, Principal, Role

pytestmark = pytest.mark.postgres
TENANT, APP, ENV, ROUTE = "tenant-ai", "text-app", "private-vm", "summary"
URL = f"/v1/tenants/{TENANT}/applications/{APP}/environments/{ENV}/ai/{ROUTE}"


class JSONResponseStream(httpx.AsyncByteStream):
    def __init__(self, value):
        self.value = value

    async def __aiter__(self):
        yield json.dumps(self.value).encode()


def route_document(transport, now, *, deployment_sha256, evidence_sha256, provider="vllm", tenant=TENANT):
    rules = {str(phase): ["fixture-zone"] for phase in DataPhase}
    return {"daily_dispatch_limit": 2, "routes": [{
        "tenant_id": tenant, "application_id": APP, "environment_id": ENV,
        "endpoint_id": ROUTE, "provider": provider, "subjects": ["caller"], "purpose": "summary",
        "policy": {"id": "summary-policy", "revision": 1, "rules": rules,
                   "issued_at": (now - timedelta(minutes=1)).isoformat(),
                   "valid_until": (now + timedelta(minutes=2)).isoformat(), "max_input_bytes": 1024},
        "facts": {"rules": rules, "evidence_sha256": evidence_sha256, "deployment_sha256": deployment_sha256,
                  "observed_at": (now - timedelta(minutes=1)).isoformat(),
                  "valid_until": (now + timedelta(minutes=2)).isoformat()},
        "transport": transport,
    }]}


@pytest.fixture
def completion_endpoint(tmp_path, request):
    cert, key = tmp_path / "tls.pem", tmp_path / "tls.key"
    hostname = getattr(request, "param", "localhost")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", f"/CN={hostname}", "-addext", f"subjectAltName=DNS:{hostname}",
        "-keyout", key, "-out", cert,
    ], check=True, capture_output=True, timeout=10)
    cert.chmod(0o600)
    calls, status = [], [200]
    release = Event()

    class Listener(BaseHTTPRequestHandler):
        def do_POST(self):
            forwarded = json.loads(self.rfile.read(int(self.headers["content-length"])))
            calls.append((self.path, self.headers["authorization"], forwarded, self.headers["host"]))
            stalled = status[0] == "stalled-body"
            self.send_response(200 if stalled else status[0])
            if status[0] == 302:
                self.send_header("location", "/unapproved")
            self.end_headers()
            if stalled:
                self.wfile.write(b'{"model":')
                self.wfile.flush()
                release.wait(5)
                return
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
            yield f"https://{hostname}:{server.server_port}", cert, calls, status
        finally:
            release.set()
            server.shutdown()
            thread.join(5)


def test_authenticated_route_checks_residency_tls_and_at_most_once_dispatch(
    postgres_database, tmp_path, now, completion_endpoint, monkeypatch,
):
    origin, cert, calls, status = completion_endpoint
    dsn, role = postgres_database

    def connect():
        return psycopg.connect(dsn, user=role)

    token = tmp_path / "token"
    token.write_text("c" * 32)
    token.chmod(0o600)
    source = tmp_path / "approved-routes.json"
    doc = route_document({"origin": origin, "model": "pinned-summary", "ca_file": str(cert),
                          "ca_sha256": hashlib.sha256(cert.read_bytes()).hexdigest(),
                          "token_file": str(token), "max_tokens": 32}, now,
                         deployment_sha256="b" * 64, evidence_sha256="a" * 64)
    rules = doc["routes"][0]["policy"]["rules"]

    def save():
        source.write_text(json.dumps(doc))
        source.chmod(0o600)

    save()
    principal = {"allow": Principal("caller", TENANT, frozenset({Role.AI_INVOKER})),
                 "no-role": Principal("caller", TENANT, frozenset({Role.AUDITOR})),
                 "other": Principal("other", TENANT, frozenset({Role.AI_INVOKER}))}
    hosted = HostedTextAI(str(source), ledger=PostgresAIDispatch(connect), clock=lambda: now)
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
        validated_at = result.json()["receipt"]["validated_at"]
        auditor = {"authorization": "no-role"}
        receipt_url = URL + "/receipt"
        first_id = {"request_id": "case-first"}
        assert api.get(receipt_url, params=first_id, headers=headers).status_code == 403
        receipt = api.get(receipt_url, params=first_id, headers=auditor)
        assert receipt.status_code == 200 and receipt.headers["cache-control"] == "no-store"
        assert receipt.json()["state"] == "validated" and receipt.json()["validated_at"] == validated_at
        assert receipt.json()["delivery_confirmed"] is False and "합성" not in receipt.text
        assert receipt.json()["reserved_output_tokens"] == 32
        assert receipt.json()["policy_digest"] == first["policy_digest"]
        for wrong in (receipt_url.replace(f"/{APP}/", "/other-app/"),
                      receipt_url.replace(f"/{ENV}/", "/other-environment/"),
                      receipt_url.replace(f"/{ROUTE}/", "/other-endpoint/")):
            assert api.get(wrong, params=first_id, headers=auditor).status_code == 404
        assert api.get(receipt_url.replace(TENANT, "another-tenant"), params=first_id, headers=auditor).status_code == 403
        assert api.get(receipt_url, params={"request_id": "case-denied"}, headers=auditor).status_code == 404
        assert api.post(URL, json=first, headers=headers).status_code == 409
        assert len(calls) == 1 and calls[0][0] == "/v1/chat/completions"
        assert calls[0][2]["max_tokens"] == 32 and "tools" not in calls[0][2]
        status[0] = 302
        second = body("case-uncertain")
        assert api.post(URL, json=second, headers=headers).status_code == 422
        assert api.post(URL, json=second, headers=headers).status_code == 409
        assert api.post(URL, json=body("case-over-limit"), headers=headers).status_code == 422
        unresolved = api.get(receipt_url, params={"request_id": "case-uncertain"}, headers=auditor)
        assert unresolved.status_code == 200 and unresolved.json()["state"] == "reserved"
        assert unresolved.json()["validated_at"] is None and unresolved.json()["delivery_confirmed"] is False
        assert len(calls) == 2
        doc["daily_dispatch_limit"] = 4
        doc["dispatch_budget"] = {"daily_output_tokens": 96, "unresolved_requests": 1}
        save()
        pending = api.post(URL, json=body("case-pending-cap"), headers=headers)
        assert pending.status_code == 422 and "unresolved dispatch reservations" in pending.text
        assert len(calls) == 2
        doc["dispatch_budget"]["daily_output_tokens"] = 64
        save()
        spent = api.post(URL, json=body("case-token-cap"), headers=headers)
        assert spent.status_code == 422 and "daily output reservation" in spent.text
        assert len(calls) == 2
        del doc["dispatch_budget"]
        doc["daily_dispatch_limit"] = 3
        save()
        status[0] = 200

        def receipt_unavailable(*_, **__):
            raise psycopg.OperationalError("Controlled validation receipt write failure")

        monkeypatch.setattr(hosted.ledger, "record_validated", receipt_unavailable)
        no_receipt = body("case-receipt-unavailable")
        refused = api.post(URL, json=no_receipt, headers=headers)
        assert refused.status_code == 422 and "합성 상담 요약" not in refused.text
        assert api.post(URL, json=no_receipt, headers=headers).status_code == 409
        assert len(calls) == 3

    with connect() as conn:
        conn.execute("SELECT set_config('sova.tenant_id', %s, true)", (TENANT,))
        rows = conn.execute("SELECT to_jsonb(d) FROM sova_control.ai_text_dispatches d ORDER BY request_id").fetchall()
        assert [row[0]["request_id"] for row in rows] == ["case-first", "case-receipt-unavailable", "case-uncertain"]
        assert [row[0]["reserved_output_tokens"] for row in rows] == [32, 32, 32]
        assert "합성 입력 자료" not in str(rows)
        validations = conn.execute("SELECT request_id, validated_at FROM sova_control.ai_text_validations").fetchall()
        assert [(request_id, at.isoformat()) for request_id, at in validations] == [("case-first", validated_at)]
        conn.execute("SELECT set_config('sova.tenant_id', 'another-tenant', true)")
        assert conn.execute("SELECT count(*) FROM sova_control.ai_text_dispatches").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM sova_control.ai_text_validations").fetchone()[0] == 0


@pytest.mark.parametrize("completion_endpoint", ["local-model.sova.invalid"], indirect=True)
def test_local_model_uses_pinned_address_and_verifies_the_registered_tls_name(
    postgres_database, tmp_path, now, completion_endpoint, monkeypatch,
):
    origin, ca, calls, _ = completion_endpoint
    host = urlsplit(origin)
    account = "tenant-ai-pinned-transport"
    dsn, role = postgres_database

    def connect():
        return psycopg.connect(dsn, user=role)

    resolved_names = []
    original_resolver = socket.getaddrinfo

    def reject_model_resolution(name, *args, **kwargs):
        if name in {"local-model.sova.invalid", "unexpected.sova.invalid"}:
            resolved_names.append(name)
            raise AssertionError("The model address must come from the registration")
        return original_resolver(name, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", reject_model_resolution)
    token, path = tmp_path / "token", tmp_path / "registration"
    token.write_text("c" * 32)
    token.chmod(0o600)
    route = {"origin": origin, "model": "pinned-summary", "ca_file": str(ca),
             "ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest(),
             "token_file": str(token), "max_tokens": 16}

    def register(binding):
        path.write_text(json.dumps(route_document(
            binding, now, tenant=account, deployment_sha256="b" * 64, evidence_sha256="a" * 64)))
        path.chmod(0o600)

    actor = Principal("caller", account, frozenset({Role.AI_INVOKER}))
    hosted = HostedTextAI(str(path), ledger=PostgresAIDispatch(connect), clock=lambda: now)
    app = create_app(ControlPlane(connect, settings=None, clock=lambda: now), lambda _: actor, ai_text=hosted)
    url = URL.replace(TENANT, account)
    with TestClient(app) as client:
        def dispatch(request_id):
            binding = client.get(url).json()
            return client.post(url, json={"request_id": request_id, "text": "synthetic",
                "policy_digest": binding["policy_digest"], "deployment_revision": binding["deployment_revision"]})

        register(route)
        assert client.get(url).status_code == 422
        register(route | {"network_address": "8.8.8.8"})
        assert client.get(url).status_code == 422
        register(route | {"network_address": "127.0.0.1"})
        received = dispatch("pinned")
        assert received.status_code == 200 and received.json()["response"] == "합성 상담 요약"
        assert len(calls) == 1 and calls[0][3] == host.netloc
        register(route | {"origin": f"https://unexpected.sova.invalid:{host.port}", "network_address": "127.0.0.1"})
        assert dispatch("wrong-certificate-name").status_code == 422
        assert len(calls) == 1 and resolved_names == []


def test_gemini_uses_only_the_approved_jurisdiction_and_discards_revoked_results(
        postgres_database, tmp_path, now, completion_endpoint):
    _, ca, _, _ = completion_endpoint
    dsn, role = postgres_database
    tenant = "tenant-vertex-gemini"
    scope = ResourceScope(tenant, APP, ENV, ROUTE)
    url = URL.replace(TENANT, tenant)
    token_path, registration = (tmp_path / name for name in ("gemini-token.json", "gemini.json"))
    credential = {"project_id": "qualified-test", "jurisdiction": "eu", "access_token": "test." + "a" * 40,
                  "expires_at": (now + timedelta(minutes=10)).isoformat()}
    transport = {"project_id": credential["project_id"], "jurisdiction": credential["jurisdiction"],
                 "model": "gemini-3.5-flash", "model_version": "gemini-3.5-flash-001", "ca_file": str(ca),
                 "ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest(), "token_file": str(token_path), "max_tokens": 16}
    doc = route_document(transport, now, deployment_sha256="b" * 64, evidence_sha256="a" * 64,
                         provider="vertex-gemini", tenant=tenant)
    doc["daily_dispatch_limit"] = 15
    binding = doc["routes"][0]
    for side in ("facts", "policy"):
        binding[side]["rules"] = {str(phase): ["eu"] for phase in DataPhase}

    def save(path, value):
        path.write_text(json.dumps(value))
        path.chmod(0o600)

    save(token_path, credential)
    save(registration, doc)
    calls, mode, at = [], ["ok"], [now]

    def provider(request):
        assert request.url == ("https://aiplatform.eu.rep.googleapis.com/v1/projects/qualified-test/locations/eu/"
                               "publishers/google/models/gemini-3.5-flash:generateContent")
        assert request.method == "POST" and request.headers["authorization"] == "Bearer " + credential["access_token"]
        assert json.loads(request.content) == {"contents": [{"role": "user", "parts": [{"text": "Synthetic text"}]}],
            "generationConfig": {"candidateCount": 1, "maxOutputTokens": 16}}
        calls.append(mode[0])
        if mode[0] == "redirect":
            return httpx.Response(302, headers={"location": "https://aiplatform.googleapis.com/unapproved"})
        response = {"modelVersion": transport["model_version"], "candidates": [{"finishReason": "STOP",
            "content": {"role": "model", "parts": [{"text": "Synthetic answer"}]}}],
            "usageMetadata": {"candidatesTokenCount": 4, "thoughtsTokenCount": 2}}
        if mode[0] == "thoughts":
            response["usageMetadata"]["thoughtsTokenCount"] = 15
        if mode[0] == "different-model":
            response["modelVersion"] = "changed"
        if mode[0] == "tool":
            response["candidates"][0]["content"]["parts"] = [{"functionCall": {"name": "unregistered"}}]
        if mode[0] == "withdrawn":
            binding["subjects"] = ["replacement"]
            save(registration, doc)
        if mode[0] == "expired-after-send":
            at[0] = now + timedelta(minutes=3)
        return httpx.Response(200, stream=JSONResponseStream(response))

    def connect():
        return psycopg.connect(dsn, user=role)

    principal = Principal("caller", tenant, frozenset({Role.AI_INVOKER}))
    hosted = HostedTextAI(str(registration), ledger=PostgresAIDispatch(connect), clock=lambda: at[0],
                          gemini_transport=httpx.MockTransport(provider))
    app = create_app(ControlPlane(connect, settings=None, clock=lambda: at[0]), lambda _: principal, ai_text=hosted)
    headers = {"authorization": "opaque-fixture"}
    with TestClient(app) as client:
        def body(request_id):
            current = client.get(url, headers=headers)
            assert current.status_code == 200
            return {"request_id": request_id, "text": "Synthetic text",
                    **{k: current.json()[k] for k in ("deployment_revision", "policy_digest")}}

        save(token_path, credential | {"expires_at": now.isoformat()})
        assert client.post(url, headers=headers, json=body("expired-token")).status_code == 422
        save(token_path, credential)
        binding["facts"]["rules"]["processing"] = ["us"]
        save(registration, doc)
        assert client.post(url, headers=headers, json=body("wrong-region")).status_code == 422
        assert not calls
        binding["facts"]["rules"]["processing"] = ["eu"]
        save(registration, doc)

        for name, expected in (("ok", 200), ("different-model", 422), ("tool", 422), ("thoughts", 422),
                               ("redirect", 422), ("withdrawn", 404), ("expired-after-send", 422)):
            mode[0] = name
            request = body(name)
            response = client.post(url, headers=headers, json=request)
            assert response.status_code == expected, response.text
            if expected == 200:
                assert response.json()["response"] == "Synthetic answer"
            else:
                assert "Synthetic answer" not in response.text
            binding["subjects"] = ["caller"]
            at[0] = now
            save(registration, doc)
            assert client.post(url, headers=headers, json=request).status_code == 409
        assert calls == ["ok", "different-model", "tool", "thoughts", "redirect", "withdrawn", "expired-after-send"]

    with connect() as conn:
        conn.execute("SELECT set_config('sova.tenant_id', %s, true)", (scope.tenant_id,))
        rows = conn.execute("SELECT to_jsonb(d) FROM sova_control.ai_text_dispatches d").fetchall()
        assert len(rows) == len(calls) + 1  # Expired token still has its unique pre-dispatch reservation.
        assert "Synthetic text" not in str(rows) and credential["access_token"] not in str(rows)


def test_azure_text_checks_private_deployment_and_uses_distinct_credentials_before_payload(
        postgres_database, tmp_path, now, completion_endpoint):
    _, ca, _, _ = completion_endpoint
    dsn, role = postgres_database
    tenant = "tenant-azure-openai"
    url = URL.replace(TENANT, tenant)
    subscription, account = "0327bb67-1888-4857-85d1-05d8e35b45c3", "regional-fixture"
    account_id = f"/subscriptions/{subscription}/resourceGroups/sova/providers/Microsoft.CognitiveServices/accounts/{account}"
    origin = f"https://{account}.openai.azure.com"
    deployment_id = f"{account_id}/deployments/chat-deployed"
    expected = {"format": "OpenAI", "name": "gpt-4o-mini", "version": "2024-07-18"}
    paths = {name: tmp_path / name for name in ("arm-token", "inference-token", "route")}
    tokens = {ARM_SCOPE: "a" * 40, OPENAI_SCOPE: "b" * 40}

    def token_file(key, audience):
        paths[key].write_text(json.dumps({"scope": audience, "token": tokens[audience],
                                         "expires_on": int((now + timedelta(minutes=30)).timestamp())}))
        paths[key].chmod(0o600)

    token_file("arm-token", ARM_SCOPE)
    token_file("inference-token", OPENAI_SCOPE)
    doc = route_document({"arm": {"resource_id": deployment_id, "subscription": subscription, "resource_group": "sova",
        "account": account, "name": "chat-deployed", "region": "koreacentral"},
        "model_descriptor_sha256": hashlib.sha256(canonical_json(expected).encode()).hexdigest(),
        "response_model": "gpt-4o-mini-2024-07-18", "arm_token_file": str(paths["arm-token"]),
        "inference_token_file": str(paths["inference-token"]), "ca_file": str(ca), "max_tokens": 24,
        "ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest()}, now, deployment_sha256="b" * 64,
        evidence_sha256="a" * 64, provider="azure-openai", tenant=tenant)
    doc["daily_dispatch_limit"] = 20
    for side in ("facts", "policy"):
        doc["routes"][0][side]["rules"] = {str(phase): ["azure-korea"] for phase in DataPhase}
    paths["route"].write_text(json.dumps(doc))
    paths["route"].chmod(0o600)
    modes, arm_calls, inference_calls = ["ok"], [], []

    def observe(request):
        assert request.method == "GET" and request.url.host == "management.azure.com"
        assert request.url.params["api-version"] == "2025-06-01" and not request.content
        assert request.headers["authorization"] == "Bearer " + tokens[ARM_SCOPE]
        arm_calls.append(request.url.path)
        if request.url.path == account_id:
            props = {"endpoint": origin + "/", "disableLocalAuth": True, "publicNetworkAccess": "Disabled"}
            if modes[0] == "endpoint-changed":
                props["endpoint"] = "https://other.openai.azure.com/"
            if modes[0] == "public-network":
                props["publicNetworkAccess"] = "Enabled"
            doc = {"id": account_id, "type": "Microsoft.CognitiveServices/accounts", "location": "koreacentral",
                   "kind": "OpenAI", "properties": props}
        else:
            assert request.url.path == deployment_id
            model = expected if modes[0] != "model-changed" else expected | {"version": "changed"}
            doc = {"id": deployment_id, "type": "Microsoft.CognitiveServices/accounts/deployments",
                   "sku": {"name": "GlobalStandard" if modes[0] == "global" else "Standard"}, "properties": {
                        "model": model, "provisioningState": "Succeeded", "versionUpgradeOption":
                            "OnceNewDefaultVersionAvailable" if modes[0] == "auto-upgrade" else "NoAutoUpgrade"}}
        return httpx.Response(200, stream=JSONResponseStream(doc))

    def infer(request):
        assert request.method == "POST" and request.url == origin + "/openai/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer " + tokens[OPENAI_SCOPE]
        assert json.loads(request.content) == {"model": "chat-deployed", "stream": False, "store": False, "n": 1,
            "max_completion_tokens": 24, "messages": [{"role": "user", "content": "Fixture prompt"}]}
        inference_calls.append(modes[0])
        return httpx.Response(200, stream=JSONResponseStream({"model": "gpt-4o-mini-2024-07-18" if modes[0] == "ok" else "wrong",
            "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "Fixture answer"}}],
            "usage": {"completion_tokens": 4}}))

    def connect():
        return psycopg.connect(dsn, user=role)

    principal = Principal("caller", tenant, frozenset({Role.AI_INVOKER}))
    hosted = HostedTextAI(str(paths["route"]), ledger=PostgresAIDispatch(connect),
        clock=lambda: now, azure_inventory_transport=httpx.MockTransport(observe), azure_inference_transport=httpx.MockTransport(infer))
    app = create_app(ControlPlane(connect, settings=None, clock=lambda: now), lambda _: principal, ai_text=hosted)
    headers = {"authorization": "fixture"}
    with TestClient(app) as client:
        binding = client.get(url, headers=headers).json()
        for mode in ("ok", "global", "endpoint-changed", "public-network", "model-changed", "auto-upgrade",
                     "incorrect-audience", "wrong-response"):
            modes[0] = mode
            if mode == "incorrect-audience":
                token_file("inference-token", ARM_SCOPE)
            request = {"request_id": mode, "text": "Fixture prompt", "deployment_revision": binding["deployment_revision"],
                       "policy_digest": binding["policy_digest"]}
            reply = client.post(url, json=request, headers=headers)
            assert reply.status_code == (200 if mode == "ok" else 422), reply.text
            assert client.post(url, json=request, headers=headers).status_code == 409
            if mode == "incorrect-audience":
                token_file("inference-token", OPENAI_SCOPE)
        assert arm_calls == [account_id, deployment_id] * 8
        assert inference_calls == ["ok", "wrong-response"]


@pytest.mark.postgres_tls
def test_local_dispatch_reaches_the_registered_model_once(postgres_database, tmp_path, now):
    location = os.environ.get("SOVA_TEST_LOCAL_MODEL_CONFIG")
    if not location:
        pytest.skip("An isolated, run-owned local model serving configuration is required")
    config = json.loads(private_text(location))
    transport = config["transport"]
    provider = config.get("provider", "vllm")
    metric = {"vllm": "vllm:request_success_total", "llama-cpp": "llamacpp:tokens_predicted_total"}[provider]
    tenant = "tenant-ai-live"
    live_url = f"/v1/tenants/{tenant}/applications/{APP}/environments/{ENV}/ai/{ROUTE}"
    origin = transport["origin"]
    endpoint = urlsplit(origin)
    assert endpoint.scheme == "https" and endpoint.hostname in ("localhost", "127.0.0.1")
    assert endpoint.path == "" and endpoint.port and not endpoint.username and not endpoint.fragment and not endpoint.query
    dsn, role = postgres_database

    def connect():
        return psycopg.connect(dsn, user=role)

    def completion_counter():
        ca = private_text(transport["ca_file"])
        assert hashlib.sha256(ca.encode()).hexdigest() == transport["ca_sha256"]
        tls = ssl.create_default_context(cadata=ca)
        token = private_text(transport["token_file"]).strip()
        with httpx.Client(verify=tls, trust_env=False, timeout=5) as probe:
            response = probe.get(origin + "/metrics", headers={"authorization": "Bearer " + token})
            response.raise_for_status()
        return sum(float(line.split()[-1]) for line in response.text.splitlines()
                   if line.startswith((metric + "{", metric + " ")))

    def save(doc):
        source.write_text(json.dumps(doc))
        source.chmod(0o600)

    source = tmp_path / "route.json"
    good = route_document(transport, now, deployment_sha256=config["deployment_sha256"],
                          evidence_sha256=config["evidence_sha256"], provider=provider, tenant=tenant)
    save(good)
    actor = Principal("caller", tenant, frozenset({Role.AI_INVOKER}))
    hosted = HostedTextAI(str(source), ledger=PostgresAIDispatch(connect), clock=lambda: now)
    app = create_app(ControlPlane(connect, settings=None, clock=lambda: now), lambda _: actor, ai_text=hosted)
    prompt = "Reply with one short sentence: an apple and a pear are fruits."
    before = completion_counter()
    with TestClient(app) as api:
        headers = {"authorization": "local-synthetic-test"}
        registered = api.get(live_url, headers=headers)
        assert registered.status_code == 200, registered.text
        route = registered.json()
        body = {"request_id": "local-inference", "text": prompt,
                **{field: route[field] for field in ("deployment_revision", "policy_digest")}}
        denied = json.loads(json.dumps(good))
        denied["routes"][0]["facts"]["rules"]["storage"] = ["outside-fixture-zone"]
        save(denied)
        mismatch = api.get(live_url, headers=headers).json()
        denied_body = {**body, "deployment_revision": mismatch["deployment_revision"]}
        assert api.post(live_url, headers=headers, json=denied_body).status_code == 422
        assert completion_counter() == before
        save(good)
        result = api.post(live_url, headers=headers, json=body)
        assert result.status_code == 200, result.text
        assert len(result.json()["response"].strip()) > 0
        assert prompt not in json.dumps(result.json()["receipt"])
        after = completion_counter()
        assert 0 < after - before <= transport["max_tokens"]
        if provider == "vllm":
            assert after == before + 1
        assert api.post(live_url, headers=headers, json=body).status_code == 409
        assert completion_counter() == after

    with connect() as conn:
        conn.execute("SELECT set_config('sova.tenant_id', %s, true)", (tenant,))
        rows = conn.execute("SELECT to_jsonb(d) FROM sova_control.ai_text_dispatches d").fetchall()
        assert [row[0]["request_id"] for row in rows] == ["local-inference"]
        assert prompt not in json.dumps(rows)
    if directory := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
        evidence = {"block_before_dispatch": True, "duplicate_http_status": 409, "provider": provider,
                    "provider_counter": metric, "provider_counter_delta": after - before,
                    "reservation_count": len(rows), "prompt_in_reservation": False,
                    "deployment_sha256": config["deployment_sha256"], "evidence_sha256": config["evidence_sha256"],
                    "customer_residency_qualified": False}
        dest = Path(directory) / "local-model-dispatch.json"
        with os.fdopen(os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            json.dump(evidence, file, indent=2)
            file.write("\n")


@pytest.mark.postgres_tls
@pytest.mark.parametrize("profile", ["english-six", "multilingual-54"])
def test_local_model_quality_for_synthetic_ticket_classification(postgres_database, tmp_path, now, profile):
    import time

    config_path = os.environ.get("SOVA_TEST_LOCAL_MODEL_CONFIG")
    if not config_path or os.environ.get("SOVA_TEST_LOCAL_MODEL_QUALITY") != "1":
        pytest.skip("Opt in to quality evaluation with an isolated, run-owned local model")
    multilingual = profile == "multilingual-54"
    if multilingual != (os.environ.get("SOVA_TEST_LOCAL_MODEL_MULTILINGUAL") == "1"):
        pytest.skip("Only the explicitly selected synthetic quality profile is qualified")
    config = json.loads(private_text(config_path))
    transport, provider = config["transport"], config.get("provider", "vllm")
    endpoint = urlsplit(transport["origin"])
    assert endpoint.scheme == "https" and endpoint.hostname in ("localhost", "127.0.0.1")
    assert endpoint.path == "" and endpoint.port and not endpoint.username and not endpoint.fragment and not endpoint.query
    cases = (
        ("en", "Password reset link expired", "login"),
        ("en", "My account sign in stopped working", "login"),
        ("en", "I was charged twice for my order", "billing"),
        ("en", "Please send a copy of my invoice", "billing"),
        ("en", "What time is telephone support open?", "other"),
        ("en", "How do I change my display language?", "other"),
    )
    prefix = "Classify the ticket as login, billing, or other. Reply with exactly one lowercase label. Ticket: "
    required_correct = 5
    if multilingual:
        from ai_quality_samples import MULTILINGUAL_TICKETS

        cases = tuple((locale, text, label) for locale, labels in MULTILINGUAL_TICKETS.items()
                      for label, examples in labels.items() for text in examples)
        prefix = ("Classify the support ticket. login = cannot access account. billing = charges, invoices, payments, refunds. "
                  "other = everything else. Reply with exactly one lowercase label. Ticket: ")
        required_correct = 45
    dataset = hashlib.sha256(json.dumps({"instructions": prefix, "cases": cases},
                                        separators=(",", ":")).encode()).hexdigest()
    tenant = "tenant-ai-quality-" + profile
    document = route_document(transport, now, deployment_sha256=config["deployment_sha256"],
                              evidence_sha256=config["evidence_sha256"], provider=provider, tenant=tenant)
    document["daily_dispatch_limit"] = len(cases) + 1
    token_budget = len(cases) * transport["max_tokens"]
    document["dispatch_budget"] = {"daily_output_tokens": token_budget, "unresolved_requests": 1}
    path = tmp_path / "quality-route.json"
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    dsn, role = postgres_database

    def connect():
        return psycopg.connect(dsn, user=role)

    local = HostedTextAI(str(path), ledger=PostgresAIDispatch(connect), clock=lambda: now)
    actor = Principal("caller", tenant, frozenset({Role.AI_INVOKER}))
    url = f"/v1/tenants/{tenant}/applications/{APP}/environments/{ENV}/ai/{ROUTE}"
    results = []
    with TestClient(create_app(ControlPlane(connect, settings=None, clock=lambda: now), lambda _: actor, ai_text=local)) as api:
        headers = {"authorization": "local-synthetic-classification"}
        registered = api.get(url, headers=headers)
        assert registered.status_code == 200, registered.text
        route = registered.json()
        binding = {field: route[field] for field in ("deployment_revision", "policy_digest")}
        for index, (locale, text, label) in enumerate(cases):
            case = f"ticket-{index + 1:02d}"
            start = time.monotonic()
            response = api.post(url, headers=headers,
                                json=binding | {"request_id": case, "text": prefix + text})
            ms = round((time.monotonic() - start) * 1000, 3)
            result = response.json().get("response", "").strip() if response.status_code == 200 else ""
            results.append({"case": case, "locale": locale, "expected_class": label,
                            "http_status": response.status_code, "elapsed_ms": ms,
                            "correct": result == label, "valid_label": result in {"login", "billing", "other"}})
        denied = api.post(url, headers=headers, json=binding | {"request_id": "over-budget", "text": prefix + cases[0][1]})

    with connect() as conn:
        conn.execute("SELECT set_config('sova.tenant_id', %s, true)", (tenant,))
        stored = conn.execute("SELECT request_id,to_jsonb(d) FROM sova_control.ai_text_dispatches d ORDER BY request_id").fetchall()
        validations = conn.execute("""SELECT v.request_id, v.validated_at >= d.reserved_at,
                to_jsonb(v) - 'validated_at' - 'request_id' - 'tenant_id' - 'application_id'
            FROM sova_control.ai_text_validations v JOIN sova_control.ai_text_dispatches d
            USING (tenant_id, application_id, request_id) ORDER BY v.request_id""").fetchall()
    correct = sum(item["correct"] for item in results)
    all_returned = all(item["http_status"] == 200 for item in results)
    by_locale = {locale: {label: sum(item["correct"] for item in results
                                    if item["locale"] == locale and item["expected_class"] == label)
                          for label in ("login", "billing", "other")} for locale in {case[0] for case in cases}}
    accepted = all_returned and correct >= required_correct
    if multilingual:
        accepted &= all(sum(counts.values()) >= 15 and min(counts.values()) >= 4 for counts in by_locale.values())
    if directory := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
        dest = Path(directory) / "local-model-classification.json"
        report = {"provider": provider, "profile": profile, "dataset_sha256": dataset,
                  "deployment_sha256": config["deployment_sha256"], "correct_by_locale_and_class": by_locale,
                  "tested": len(cases), "correct": correct, "required_correct": required_correct, "customer_quality_qualified": False,
                  "eligible_for_this_synthetic_task": accepted, "qualifies_residency": False, "cases": results,
                  "budget_excess_status": denied.status_code, "durable_reservations": len(stored),
                  "durable_validations": len(validations), "prompt_or_output_in_validation": False,
                  "daily_output_token_budget": token_budget,
                  "reserved_output_tokens": sum(row[1]["reserved_output_tokens"] for row in stored)}
        with os.fdopen(os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            json.dump(report, file, indent=2)
            file.write("\n")
    assert denied.status_code == 422 and "daily output reservation" in denied.text
    assert [row[0] for row in stored] == [item["case"] for item in results]
    assert sum(row[1]["reserved_output_tokens"] for row in stored) == token_budget
    assert all(text not in repr(stored) for _, text, _ in cases)
    assert validations == [(item["case"], True, {}) for item in results if item["http_status"] == 200]
    assert accepted, "The registered local model did not meet this synthetic ticket task's threshold"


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


def test_output_reservation_cap_spans_environments_and_charges_legacy_rows_conservatively(postgres_database):
    from types import SimpleNamespace
    from sova.domain.contracts import ContractError

    dsn, role = postgres_database
    tenant = "tenant-output-budget"
    policy = SimpleNamespace(fingerprint="a" * 64)
    endpoint = SimpleNamespace(endpoint_id=ROUTE, deployment_revision="b" * 64)

    def connect():
        return psycopg.connect(dsn, user=role)

    # Row shape used before environment and token accounting migrations.
    with connect() as connection:
        connection.execute("SELECT set_config('sova.tenant_id',%s,true)", (tenant,))
        connection.execute("""INSERT INTO sova_control.ai_text_dispatches
            (tenant_id,application_id,request_id,endpoint_id,policy_digest,deployment_revision)
            VALUES(%s,%s,'legacy',%s,%s,%s)""",
                           (tenant, APP, ROUTE, policy.fingerprint, endpoint.deployment_revision))

    def attempt(n):
        ledger = PostgresAIDispatch(connect)
        scope = ResourceScope(tenant, APP, f"env-{n}", ROUTE)
        key = f"output-{n}"
        try:
            ledger.reserve(scope, request_id=key, daily_limit=5, endpoint=endpoint, policy=policy,
                           output_tokens=32, daily_token_limit=576)
        except ContractError as error:
            assert "daily output reservation" in str(error)
            assert ledger.read_receipt(scope, key) is None
            return False
        assert ledger.read_receipt(scope, key)["reserved_output_tokens"] == 32
        return True

    with ThreadPoolExecutor(max_workers=3) as pool:
        assert list(pool.map(attempt, range(3))).count(True) == 2


def test_model_deadline_covers_response_body_and_keeps_one_reservation(
        postgres_database, tmp_path, now, completion_endpoint, monkeypatch):
    from sova.adapters import ai_text_routes

    monkeypatch.setattr(ai_text_routes, "_LOCAL_RESPONSE_SECONDS", 1.0)
    origin, cert, calls, status = completion_endpoint
    status[0] = "stalled-body"
    dsn, role = postgres_database

    def connect():
        return psycopg.connect(dsn, user=role)

    scope = ResourceScope("tenant-deadline", APP, ENV, ROUTE)
    url = f"/v1/tenants/{scope.tenant_id}/applications/{APP}/environments/{ENV}/ai/{ROUTE}"
    token = tmp_path / "token"
    token.write_text("c" * 32)
    token.chmod(0o600)
    path = tmp_path / "route.json"
    document = route_document({"origin": origin, "model": "pinned-summary", "ca_file": str(cert),
        "ca_sha256": hashlib.sha256(cert.read_bytes()).hexdigest(), "token_file": str(token), "max_tokens": 32},
        now, deployment_sha256="b" * 64, evidence_sha256="a" * 64, tenant=scope.tenant_id)
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    actor = Principal("caller", scope.tenant_id, frozenset({Role.AI_INVOKER}))
    hosted = HostedTextAI(str(path), ledger=PostgresAIDispatch(connect), clock=lambda: now)
    app = create_app(ControlPlane(connect, settings=None, clock=lambda: now), lambda _: actor, ai_text=hosted)
    headers = {"authorization": "local-synthetic-test"}
    with TestClient(app) as api:
        route = api.get(url, headers=headers).json()
        body = {"request_id": "stalled-body", "text": "Synthetic fruit summary",
                **{field: route[field] for field in ("deployment_revision", "policy_digest")}}
        started = time.monotonic()
        assert api.post(url, headers=headers, json=body).status_code == 422
        assert time.monotonic() - started < 4
        assert api.post(url, headers=headers, json=body).status_code == 409
        assert len(calls) == 1
