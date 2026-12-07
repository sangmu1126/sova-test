from datetime import UTC, datetime, timedelta
import json

import pytest

from sova.domain.contracts import ContractError
from sova.service.prometheus_alert_rules import alert_rules


def test_alerts_bind_every_scope_label_and_the_registered_time_window():
    now = datetime(2026, 12, 7, 1, tzinfo=UTC)
    deadline = now + timedelta(minutes=3)
    binding = {"application_id": 'app"test', "environment_id": "primary", "resource_id": "orders",
               "deployment_digest": "b" * 64, "valid_until": deadline.isoformat()}
    registration = {"version": 1, "tenant_id": "tenant", "bindings": [binding]}
    evaluated, errors, absent = alert_rules(registration, now=now)["groups"][0]["rules"]
    assert evaluated["record"] == "sova_health_alert_evaluation"
    for rule in (evaluated, errors, absent):
        assert rule["labels"]["sova_application_id"] == binding["application_id"]
        assert f"vector(time()) < {deadline.timestamp():.3f}" in rule["expr"]
    for rule in (errors, absent):
        assert 'sova_application_id=' + json.dumps(binding["application_id"]) in rule["expr"]
        assert 'http_route="/health"' in rule["expr"]
    assert 'http_response_status_code=~"5.."' in errors["expr"]
    assert "absent_over_time" in absent["expr"]
    with pytest.raises(ContractError, match="deployment registration"):
        alert_rules(registration | {"bindings": [binding, binding | {"deployment_digest": "c" * 64}]}, now=now)
    with pytest.raises(ContractError, match="validity"):
        alert_rules(registration, now=deadline)
