"""Sample comparisons remain bound to one workload and do not certify an SLO."""

from datetime import datetime
import json
from pathlib import Path

import pytest

from sova.application.platform_observability import compare_placement_observations
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


EXAMPLES = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = EXAMPLES / "order-summary-forecast.json"
OBSERVATIONS = EXAMPLES / "order-summary-observations.json"
AS_OF = "2026-12-04T01:03:00+09:00"


@pytest.fixture
def inputs():
    return json.loads(SCENARIO.read_text()), json.loads(OBSERVATIONS.read_text())


def compare(inputs):
    scenario, observation = inputs
    return compare_placement_observations(
        scenario, observation, expect_digest=observation["scenario_digest"],
        now=datetime.fromisoformat(AS_OF),
    )


def test_cli_computes_route_regressions_without_issuing_qualification(capsys):
    digest = json.loads(OBSERVATIONS.read_text())["scenario_digest"]
    assert main([
        "platform-observe", str(SCENARIO), str(OBSERVATIONS),
        "--expect-digest", digest, "--as-of", AS_OF,
    ]) == 0
    result = json.loads(capsys.readouterr().out)
    orders, health = result["routes"]
    assert result["status"] == orders["status"] == "OBSERVED_REGRESSION"
    assert orders["added_p95_ms"] == 70
    assert orders["error_increase_bps"] == 5000
    assert health["status"] == "NO_OBSERVED_REGRESSION"
    assert result["authorizes_execution"] is result["live_verified"] is False


def test_loss_or_missing_route_proof_stays_incomplete(inputs):
    _, sample = inputs
    sample["target"]["dropped_count"] = None
    report = compare(inputs)
    assert report["status"] == "OBSERVATION_INCOMPLETE"
    assert all(row["incomplete_sides"] == ["target"] for row in report["routes"])
    sample["target"]["dropped_count"] = 0
    sample["source"]["spans"].pop()
    report = compare(inputs)
    assert report["status"] == "OBSERVED_REGRESSION"
    assert report["routes"][1]["incomplete_sides"] == ["source"]


def test_untrusted_span_attributes_neither_choose_scope_nor_leak_into_report(inputs):
    _, sample = inputs
    sample["source"]["spans"][0]["attributes"].update({
        "authorization": "sensitive-test-token",
        "db.statement": "sensitive-test-statement",
        "sova.tenant.id": "other-tenant",
    })
    report = compare(inputs)
    assert report["source"]["scope"]["tenant_id"] == sample["tenant"]
    serialized = json.dumps(report)
    assert "sensitive-test" not in serialized and "other-tenant" not in serialized


@pytest.mark.parametrize(
    ("key", "value", "reason"),
    [
        ("environment", "other", "environment or workload"),
        ("workload_digest", "0" * 64, "environment or workload"),
        ("valid_until", AS_OF, "Bounded observation window"),
        ("start", "2026-12-04T01:00:59+09:00", "durations must be equal"),
    ],
)
def test_scope_time_and_workload_mismatches_are_rejected(inputs, key, value, reason):
    inputs[1]["target"][key] = value
    with pytest.raises(ContractError, match=reason):
        compare(inputs)
