"""Retained copies count against the same pool until stabilization completes."""

import json
from pathlib import Path

import pytest

from sova.application.platform_capacity import compare_transition_capacity
from sova.application.platform_forecast import forecast_platform
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


EXAMPLES = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = EXAMPLES / "order-summary-forecast.json"
ASSUMPTIONS = EXAMPLES / "order-summary-transition-capacity.json"
ZERO = {"cpu_millicores": 0, "memory_mib": 0, "storage_gib": 0}


@pytest.fixture
def inputs():
    return json.loads(SCENARIO.read_text()), json.loads(ASSUMPTIONS.read_text())


def compare(document, assumptions):
    assumptions["scenario_digest"] = forecast_platform(document)["scenario_digest"]
    return compare_transition_capacity(document, assumptions, expect_digest=assumptions["scenario_digest"])


def pools(report, stage):
    return {(row["environment"], row["dimension"]): row for row in report["stages"][stage]["pools"]}


def test_migration_cannot_assume_the_same_capacity_as_steady_state(inputs, capsys):
    _, assumptions = inputs
    assert main([
        "platform-capacity", str(SCENARIO), str(ASSUMPTIONS), "--expect-digest", assumptions["scenario_digest"],
    ]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "CAPACITY_SHORTFALL"
    assert report["placement_status"] == "ASSUMPTIONS_MET"
    assert [entry["status"] for entry in report["stages"]] == [
        "WITHIN_ESTIMATED_BUDGET", "CAPACITY_SHORTFALL", "WITHIN_ESTIMATED_BUDGET", "WITHIN_ESTIMATED_BUDGET",
    ]
    rke2 = pools(report, 1)["rke2-kr-scenario", "storage_gib"]
    assert (rke2["known_demand"], rke2["available"]) == (740, 700)
    assert report["live_verified"] is report["authorizes_execution"] is False


def test_retained_copy_in_same_environment_consumes_capacity_and_reused_units_do_not(inputs):
    document, assumptions = inputs
    baseline = next(row for row in document["candidates"] if row["id"] == "aws-baseline")
    offer = next(row for row in document["offers"] if row["id"] == document["source"]["api"])
    document["offers"].append(dict(offer, id="aws-api-replacement"))
    baseline["placement"]["api"] = "aws-api-replacement"
    assumptions.update(candidate_id="aws-baseline", forward_overhead={"aws-kr-scenario": ZERO},
                       recovery_overhead={"aws-kr-scenario": ZERO})
    result = compare(document, assumptions)
    assert result["moved_members"] == ["api"]
    cpu = "aws-kr-scenario", "cpu_millicores"
    assert pools(result, 1)[cpu]["known_demand"] == pools(result, 0)[cpu]["known_demand"] + 2000
    assert pools(result, 3)[cpu]["known_demand"] == pools(result, 0)[cpu]["known_demand"]


def test_missing_recovery_overhead_is_unknown_and_forward_remains_separate(inputs):
    document, assumptions = inputs
    assumptions["forward_overhead"]["rke2-kr-scenario"]["storage_gib"] = 0
    del assumptions["recovery_overhead"]["rke2-kr-scenario"]
    result = compare(document, assumptions)
    assert result["status"] == "NEEDS_ESTIMATE"
    assert result["stages"][1]["status"] == "WITHIN_ESTIMATED_BUDGET"
    assert result["stages"][2]["status"] == "NEEDS_ESTIMATE"
    missing = pools(result, 2)["rke2-kr-scenario", "storage_gib"]["missing_demand"]
    assert missing == ["overhead:rke2-kr-scenario"]


def test_known_overage_remains_blocking_with_missing_demand(inputs):
    document, assumptions = inputs
    next(row for row in document["resources"] if row["id"] == "edge")["demand"]["storage_gib"] = None
    result = compare(document, assumptions)
    assert result["status"] == "CAPACITY_SHORTFALL"
    assert "target:edge" in pools(result, 1)["rke2-kr-scenario", "storage_gib"]["missing_demand"]


def test_rejects_stale_scope_and_unrelated_environment(inputs):
    document, assumptions = inputs
    with pytest.raises(ContractError, match="different placement scenario"):
        compare_transition_capacity(document, assumptions, expect_digest="0" * 64)
    assumptions["recovery_overhead"]["azure-kr-scenario"] = ZERO
    with pytest.raises(ContractError, match="selected environments"):
        compare(document, assumptions)
