"""Controller counts do not establish service health or execution authority."""

from datetime import datetime
import json
from pathlib import Path

import pytest

from sova.adapters.kubernetes.readiness_snapshot import inspect_readiness
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


EXAMPLES = Path(__file__).resolve().parents[2] / "examples/platform"
BINDING = EXAMPLES / "k8s-readiness-binding.json"
SNAPSHOT = EXAMPLES / "k8s-readiness-snapshot.json"
AS_OF = "2026-12-04T01:03:00+09:00"


@pytest.fixture
def inputs():
    return json.loads(BINDING.read_text()), json.loads(SNAPSHOT.read_text())


def inspect(inputs):
    return inspect_readiness(*inputs, now=datetime.fromisoformat(AS_OF), max_age_seconds=300)


def test_cli_projects_only_nonterminating_explicitly_ready_endpoints(capsys):
    assert main(["platform-k8s-readiness", str(BINDING), str(SNAPSHOT), "--as-of", AS_OF]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "CONTROLLER_READY_REPORTED"
    assert report["endpoints"] == {"total": 3, "ready": 1, "readiness_unknown": 1}
    assert report["live_verified"] is report["authorizes_execution"] is False


@pytest.mark.parametrize(("field", "value", "message"), [
    ("observed_at", "2026-12-04T00:53:00+09:00", "observation window"),
    ("observed_at", "2026-12-04T01:04:00+09:00", "observation window"),
    ("namespace_uid", "another-namespace", "namespace binding"),
    ("service_revision_after", "13", "Service was replaced or changed"),
])
def test_rejects_stale_future_wrong_scope_and_racing_service(inputs, field, value, message):
    inputs[1][field] = value
    with pytest.raises(ContractError, match=message):
        inspect(inputs)


def test_controller_status_and_selector_are_independently_evaluated(inputs):
    _, snapshot = inputs
    snapshot["deployments"][0]["status"]["updatedReplicas"] = 0
    assert inspect(inputs)["status"] == "CONTROLLER_READBACK_INCOMPLETE"
    snapshot["deployments"][0]["status"]["updatedReplicas"] = 1
    snapshot["deployments"][0]["metadata"]["generation"] += 1
    assert inspect(inputs)["deployments"][0]["generation_current"] is False
    snapshot["service"]["spec"]["selector"]["site"] = "source"
    assert inspect(inputs)["status"] == "ROUTE_SELECTOR_DRIFT"


def test_missing_deployment_cannot_pass(inputs):
    inputs[1]["deployments"].pop()
    report = inspect(inputs)
    assert report["status"] == "CONTROLLER_READBACK_INCOMPLETE"
    assert report["deployments"][-1] == {"deployment": "orders-db", "state": "MISSING"}


def test_endpoint_slice_owned_by_previous_service_fails(inputs):
    inputs[1]["endpoint_slices"][0]["metadata"]["ownerReferences"][0]["uid"] = "previous-service"
    with pytest.raises(ContractError, match="does not bind"):
        inspect(inputs)


def test_unready_endpoints_published_by_service_cannot_count_as_controller_ready(inputs):
    inputs[1]["service"]["spec"]["publishNotReadyAddresses"] = True
    assert inspect(inputs)["status"] == "ENDPOINT_READINESS_OVERRIDDEN"


def test_missing_ready_endpoints_and_secret_omission(inputs):
    _, snapshot = inputs
    snapshot["endpoint_slices"][0]["endpoints"].pop(0)
    snapshot["deployments"][0]["metadata"]["annotations"] = {"secret": "synthetic-secret-content"}
    report = inspect(inputs)
    assert report["status"] == "NO_READY_ENDPOINT"
    assert "synthetic-secret-content" not in json.dumps(report)
