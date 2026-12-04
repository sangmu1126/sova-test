"""Transparent completion only for the registered, idempotent order contract."""

from collections import deque
import ssl

from fastapi.testclient import TestClient
import httpx
import pytest

from sova.qualification import order_gateway as gateway

TOKEN = "b" * 32
HEADERS = {
    "authorization": "Bearer " + TOKEN, "x-qualification-tenant": "tenant",
    "x-qualification-run": "trial", "idempotency-key": "order-key",
}
ORDER = {"customer": "customer", "amount": "12.34"}
RECEIPT = ORDER | {"idempotency_key": "order-key", "order_id": 7, "result": "confirmed"}


@pytest.fixture
def protocol(monkeypatch):
    monkeypatch.setattr(gateway, "RETRY_INTERVAL_SECONDS", 0)
    replies, requests = deque(), []

    def upstream(request):
        requests.append(request)
        reply = replies.popleft()
        if reply is None:
            raise httpx.ReadTimeout("Ambiguous transport outcome", request=request)
        return reply

    app = gateway.order_gateway("https://active.example.test", ca_file=ssl.get_default_verify_paths().cafile,
                                bearer_token=TOKEN, tenant="tenant", run="trial",
                                transport=httpx.MockTransport(upstream))
    with TestClient(app) as client:
        yield client, replies, requests


def test_lost_response_is_resolved_in_one_client_call(protocol):
    client, pending, requests = protocol
    pending.extend([None, httpx.Response(200, headers={"x-sova-side": "target"}, json=RECEIPT)])
    response = client.post("/orders", headers=HEADERS, json=ORDER)
    assert response.status_code == 200 and response.json() == RECEIPT
    assert response.headers["x-sova-order-waited"] == "true"
    assert [item.method for item in requests] == ["POST", "GET"]
    assert requests[1].url.params["idempotency_key"] == "order-key"


def test_replays_only_after_a_trusted_lookup_404(protocol):
    client, pending, requests = protocol
    pending.extend([httpx.Response(503), httpx.Response(404, headers={"x-sova-side": "target"}),
                    httpx.Response(200, headers={"x-sova-side": "target"}, json=RECEIPT)])
    response = client.post("/orders", headers=HEADERS, json=ORDER)
    assert response.status_code == 200
    assert [item.method for item in requests] == ["POST", "GET", "POST"]
    assert all(item.headers["idempotency-key"] == "order-key" for item in requests)


@pytest.mark.parametrize("reply", [
    httpx.Response(404),
    httpx.Response(302, headers={"location": "https://unregistered.example.test/orders"}),
    httpx.Response(200, headers={"x-sova-side": "source"}, json=RECEIPT | {"customer": "other"}),
])
def test_untrusted_reply_cannot_trigger_a_write_or_grant_a_receipt(protocol, reply):
    client, pending, requests = protocol
    pending.extend([httpx.Response(503), reply])
    assert client.post("/orders", headers=HEADERS, json=ORDER).status_code == 502
    assert [item.method for item in requests] == ["POST", "GET"]


def test_scope_and_ambiguous_input_are_refused_before_any_upstream_call(protocol):
    client, _, requests = protocol
    assert client.post("/orders", json=ORDER).status_code == 401
    assert client.post("/orders", headers=HEADERS | {"x-qualification-run": "other"}, json=ORDER).status_code == 403
    assert client.post("/orders", headers=HEADERS | {"x-qualification-tenant": "other"}, json=ORDER).status_code == 403
    duplicate = list(HEADERS.items()) + [("idempotency-key", "other")]
    assert client.post("/orders", headers=duplicate, json=ORDER).status_code == 422
    assert not requests


def test_long_upstream_retry_hint_does_not_extend_the_request_budget(protocol):
    client, pending, requests = protocol
    pending.append(httpx.Response(503, headers={"retry-after": "60"}))
    assert client.post("/orders", headers=HEADERS, json=ORDER).status_code == 503
    assert [item.method for item in requests] == ["POST"]
