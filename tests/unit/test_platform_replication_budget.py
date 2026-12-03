"""The cutover estimate cannot silently turn CDC backlog or unknown data into zero."""

import json
from pathlib import Path

import pytest

from sova.application.platform_replication_budget import compare_replication_budget
from sova.application.service_contracts import example_service_contract
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


EXAMPLES = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = EXAMPLES / "order-summary-forecast.json"
ASSUMPTIONS = EXAMPLES / "order-summary-replication-budget.json"


@pytest.fixture
def inputs():
    return json.loads(SCENARIO.read_text()), json.loads(ASSUMPTIONS.read_text())


def compare(document, assumptions):
    return compare_replication_budget(document, assumptions, expect_digest=assumptions["scenario_digest"])


def test_cli_independently_evaluates_both_directions(inputs, capsys):
    _, assumptions = inputs
    assert main(["platform-replication-budget", str(SCENARIO), str(ASSUMPTIONS),
                 "--expect-digest", assumptions["scenario_digest"]]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["source"]["environment"] == "aws-kr-scenario"
    assert result["target"]["environment"] == "rke2-kr-scenario"
    assert result["status"] == "CDC_CANNOT_KEEP_UP"
    assert result["directions"]["recovery"]["catchup_ms"] is None
    assert result["directions"]["forward"]["status"] == "WITHIN_ESTIMATES"
    estimates = {row["metric"]: row["estimate"] for row in result["directions"]["forward"]["checks"]}
    assert estimates == {"prepare_ms": 6_396_000, "write_pause_ms": 13_200, "retained_change_bytes": 5_368_709_120}
    assert result["live_verified"] is result["rpo_verified"] is result["authorizes_execution"] is False


def test_missing_forward_rate_cannot_borrow_recovery_rate(inputs):
    document, assumptions = inputs
    assumptions["forward"]["apply_bytes_per_second_min"] = None
    assumptions["recovery"]["apply_bytes_per_second_min"] *= 2
    result = compare(document, assumptions)
    assert result["status"] == "NEEDS_ESTIMATE"
    assert result["directions"]["forward"]["missing"] == ["apply_bytes_per_second_min"]
    assert result["directions"]["recovery"]["status"] == "WITHIN_ESTIMATES"


def test_retention_and_write_pause_block_after_catchup_even_with_positive_net_rate(inputs):
    document, assumptions = inputs
    assumptions["recovery"]["apply_bytes_per_second_min"] *= 2
    assumptions["forward"]["retained_change_bytes_budget"] = 1024
    assumptions["forward"]["write_pause_ms_budget"] = 13_199
    result = compare(document, assumptions)
    assert result["status"] == "ABOVE_BUDGET"
    assert [row["status"] for row in result["directions"]["forward"]["checks"]] == [
        "WITHIN_BUDGET", "ABOVE_BUDGET", "ABOVE_BUDGET",
    ]


def test_upper_bounds_round_up_and_excessive_ranges_never_pass(inputs):
    document, assumptions = inputs
    assumptions["forward"].update(snapshot_bytes=1, snapshot_bytes_per_second_min=3,
                                  write_bytes_per_second_max=2, apply_bytes_per_second_min=1001,
                                  fenced_backlog_bytes_max=1, fixed_pause_ms_max=0)
    forward = compare(document, assumptions)["directions"]["forward"]
    assert forward["copy_ms"] == 334
    assert forward["snapshot_backlog_bytes"] == 1
    assert forward["checks"][1]["estimate"] == 1
    assumptions["forward"]["snapshot_bytes"] = 10**15
    assert compare(document, assumptions)["directions"]["forward"]["status"] == "OUTSIDE_MODEL_RANGE"


def test_rejects_wrong_placement_hash_unchanged_db_and_boolean_rates(inputs):
    document, assumptions = inputs
    with pytest.raises(ContractError, match="different placement scenario"):
        compare_replication_budget(document, assumptions, expect_digest="0" * 64)
    assumptions["candidate_id"] = "aws-baseline"
    with pytest.raises(ContractError, match="different offering"):
        compare(document, assumptions)
    assumptions["candidate_id"] = "onprem-rke2"
    assumptions["forward"]["snapshot_bytes_per_second_min"] = True
    with pytest.raises(ContractError, match="budget value"):
        compare(document, assumptions)


def test_local_estimates_cannot_override_a_bound_service_write_pause_limit(inputs):
    document, assumptions = inputs
    contract = example_service_contract().document
    arguments = {"expect_digest": assumptions["scenario_digest"], "contract_document": contract}
    with pytest.raises(ContractError, match="provided together"):
        compare_replication_budget(document, assumptions, **arguments)
    arguments["expected_tenant"] = "org-example"
    with pytest.raises(ContractError, match="different applications"):
        compare_replication_budget(document, assumptions, **arguments)
    contract["metadata"]["id"] = document["application"]
    with pytest.raises(ContractError, match="tenant scope mismatch"):
        compare_replication_budget(document, assumptions, **dict(arguments, expected_tenant="another-org"))

    result = compare_replication_budget(document, assumptions, **arguments)
    pause = next(row for row in result["directions"]["forward"]["checks"] if row["metric"] == "write_pause_ms")
    assert pause == {"metric": "write_pause_ms", "estimate": 13_200, "budget": 5_000, "status": "ABOVE_BUDGET"}
    assert result["service_contract"]["max_write_admission_pause_ms"] == 5_000
