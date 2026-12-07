from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from sova.domain.contracts import ContractError, ResourceScope
from sova.service.prometheus_samples import _labels, _query, _series, read_prometheus_samples


NOW = datetime(2026, 12, 7, tzinfo=UTC)
SCOPE = ResourceScope("tenant", "application", "source", "gateway")
REVISION = "a" * 64
LABELS = _labels(SCOPE, REVISION)


def vector(*rows):
    return {"status": "success", "data": {"resultType": "vector", "result": list(rows)}}


def sample(status="200", count="1"):
    return {"metric": LABELS | {"__name__": "sova_sampled_http_calls_total",
                                "http_response_status_code": status}, "value": [NOW.timestamp(), count]}


def test_prometheus_query_is_fixed_scope_and_projects_only_counts():
    assert _query(LABELS).count('sova_tenant_id="tenant"') == 2
    assert _query(LABELS).count('http_route="/health"') == 2
    assert "time() - timestamp" in _query(LABELS)
    assert _series(vector(sample(), sample("502")), LABELS, NOW.timestamp()) == [
        {"http_status": 200, "sampled_count": 1}, {"http_status": 502, "sampled_count": 1},
    ]
    assert _series(vector(), LABELS, NOW.timestamp()) == []


def test_scope_mismatch_and_duplicate_series_cannot_claim_counts():
    crossed = sample()
    crossed["metric"]["sova_tenant_id"] = "other"
    stale = sample()
    stale["value"][0] -= 5
    for raw in (vector(crossed), vector(sample(), sample()), vector(stale),
                vector(sample("200", "0.5")), vector(sample("000")), vector(sample("200", "inf"))):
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
