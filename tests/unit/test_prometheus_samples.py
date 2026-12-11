import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import hashlib
import json
import ssl

import httpx
import pytest
from qualification_postgres import certificates

from sova.domain.contracts import ContractError, ResourceScope
from sova.service.prometheus_samples import (
    ATTACHMENT_ALERT, ATTACHMENT_ROUTE, _context, _observe, _query, _series, read_prometheus_samples, sampled_health_labels,
)


NOW = datetime(2026, 12, 7, tzinfo=UTC)
SCOPE = ResourceScope("tenant", "application", "source", "gateway")
REVISION = "a" * 64
LABELS = sampled_health_labels(SCOPE, REVISION)


def vector(*rows):
    return {"status": "success", "data": {"resultType": "vector", "result": list(rows)}}


def sample(status="200", count="1"):
    return {"metric": LABELS | {"__name__": "sova_sampled_http_calls_total",
                                "http_response_status_code": status}, "value": [NOW.timestamp(), count]}


def test_prometheus_query_is_fixed_scope_and_projects_only_counts():
    assert _query(LABELS).count('sova_tenant_id="tenant"') == 8
    assert _query(LABELS).count('http_route="/health"') == 6
    assert _query(LABELS).count(f'http_route="{ATTACHMENT_ROUTE}"') == 2
    assert "time() - timestamp" in _query(LABELS)
    assert _series(vector(sample(), sample("502")), LABELS, NOW.timestamp()) == [
        {"http_status": 200, "sampled_count": 1}, {"http_status": 502, "sampled_count": 1},
    ]
    assert _series(vector(), LABELS, NOW.timestamp()) == []


def test_health_alerts_cannot_be_reported_without_a_valid_evaluator_or_across_scope():
    evaluator = {"metric": LABELS | {"__name__": "sova_health_alert_evaluation"}, "value": [NOW.timestamp(), "1"]}
    firing = {"metric": LABELS | {"__name__": "ALERTS", "alertname": "SovaSampledHealthErrors", "alertstate": "firing"},
              "value": [NOW.timestamp(), "1"]}
    assert _observe(vector(sample(), firing), LABELS, NOW.timestamp())[1] == {"evaluation": "unverified", "active": []}
    assert _observe(vector(sample(), evaluator, firing), LABELS, NOW.timestamp())[1] == {
        "evaluation": "observed", "active": [{"name": "SovaSampledHealthErrors", "state": "firing"}],
    }
    assert _observe(vector(evaluator), LABELS, NOW.timestamp())[1] == {"evaluation": "observed", "active": []}
    with pytest.raises(ContractError, match="scope"):
        _observe(vector(evaluator, firing | {"metric": firing["metric"] | {"sova_resource_id": "foreign"}}),
                 LABELS, NOW.timestamp())


def test_attachment_alert_requires_exact_route_deployment_and_current_evaluation():
    evaluator = {"metric": LABELS | {"__name__": "sova_health_alert_evaluation"}, "value": [NOW.timestamp(), "1"]}
    firing = {"metric": LABELS | {"__name__": "ALERTS", "alertname": ATTACHMENT_ALERT, "alertstate": "firing",
                                 "http_route": ATTACHMENT_ROUTE}, "value": [NOW.timestamp(), "1"]}
    points, alerts = _observe(vector(sample(), evaluator, firing), LABELS, NOW.timestamp())
    assert points == [{"http_status": 200, "sampled_count": 1}]
    assert alerts == {"evaluation": "observed", "active": [{"name": ATTACHMENT_ALERT, "state": "firing"}]}
    assert _observe(vector(firing), LABELS, NOW.timestamp())[1] == {"evaluation": "unverified", "active": []}
    for mismatch in ({"http_route": "/health"}, {"sova_deployment_digest": "b" * 64}):
        bad = firing | {"metric": firing["metric"] | mismatch}
        with pytest.raises(ContractError, match="scope"):
            _observe(vector(evaluator, bad), LABELS, NOW.timestamp())


def test_scope_mismatch_and_duplicate_series_cannot_claim_counts():
    crossed = sample()
    crossed["metric"]["sova_tenant_id"] = "other"
    stale = sample()
    stale["value"][0] -= 5
    distant = sample()
    distant["value"][0] = 10 ** 320
    for raw in (vector(crossed), vector(sample(), sample()), vector(stale),
                vector(distant), vector(sample("200", "0.5")), vector(sample("000")), vector(sample("200", "inf"))):
        with pytest.raises(ContractError):
            _series(raw, LABELS, NOW.timestamp())


def test_expired_placement_is_not_used_when_backend_is_unavailable():
    report = read_prometheus_samples({}, {
        SCOPE: (REVISION, NOW + timedelta(minutes=1)),
        replace(SCOPE, environment_id="target"): (REVISION, NOW),
    }, clock=lambda: NOW)
    assert [row["status"] for row in report["workloads"]] == ["unavailable", "expired"]
    assert [row["counts"] for row in report["workloads"]] == [[], []]
    assert report["authorizes_execution"] is False


def test_metrics_transport_loads_private_certificate_and_key_from_verified_files(tmp_path):
    certificates(tmp_path)
    ca, certificate, key = (tmp_path / name for name in ("ca.pem", "client.pem", "client-key.pem"))
    for path in (ca, certificate, key):
        path.chmod(0o600)
    spec = {"ca_file": str(ca), "ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest(),
            "certificate_file": str(certificate), "key_file": str(key)}

    assert _context(spec).verify_mode == ssl.CERT_REQUIRED

    link = tmp_path / "link.pem"
    link.symlink_to(key)
    with pytest.raises(ContractError, match="Unreadable private operator file"):
        _context(spec | {"key_file": str(link)})
    certificate.chmod(0o644)
    with pytest.raises(ContractError, match="Private operator file permissions"):
        _context(spec)


@pytest.mark.parametrize("annotation", [
    None,
    {"warnings": ["store timeout"]},
    {"infos": ["series skipped"]},
    {"warnings": None},
])
def test_both_environments_share_one_query_time_and_an_unverified_peer_cannot_hide_the_other(
    monkeypatch, annotation,
):
    from sova.service import prometheus_samples

    monkeypatch.setattr(prometheus_samples, "check_metrics_backend", lambda _: None)
    monkeypatch.setattr(prometheus_samples, "_context", lambda _: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    target = replace(SCOPE, environment_id="target")
    expired = replace(SCOPE, environment_id="old")
    requests = []
    ready = asyncio.Event()

    async def backend(request):
        assert request.url.path == "/api/v1/query"
        requests.append(float(request.url.params["time"]))
        query = request.url.params["query"]
        if 'sova_environment_id="source"' in query:
            await asyncio.wait_for(ready.wait(), .5)
            if annotation is None:
                return httpx.Response(503)
            # An evaluation marker and a successful counter can still arrive
            # with an incomplete alert vector.
            evaluator = {"metric": LABELS | {"__name__": "sova_health_alert_evaluation"},
                         "value": [NOW.timestamp(), "1"]}
            raw = vector(sample(), evaluator) | annotation
            return httpx.Response(200, stream=httpx.ByteStream(json.dumps(raw).encode()))
        assert 'sova_environment_id="target"' in query
        ready.set()
        row = sample() | {"metric": sample()["metric"] | {"sova_environment_id": "target"}}
        return httpx.Response(200, stream=httpx.ByteStream(json.dumps(vector(row)).encode()))

    report = read_prometheus_samples({"origin": "https://metrics.invalid"}, {
        SCOPE: (REVISION, NOW + timedelta(minutes=1)),
        target: (REVISION, NOW + timedelta(seconds=12)),
        expired: (REVISION, NOW),
    }, clock=lambda: NOW, transport=httpx.MockTransport(backend))
    assert ready.is_set() and requests == [NOW.timestamp()] * 2
    assert [row["status"] for row in report["workloads"]] == ["unavailable", "observed", "expired"]
    assert report["workloads"][0]["counts"] == []
    assert report["workloads"][0]["alerts"] == {"evaluation": "unverified", "active": []}
    assert report["workloads"][1]["counts"] == [{"http_status": 200, "sampled_count": 1}]
    assert report["valid_until"] == (NOW + timedelta(seconds=12)).isoformat()
