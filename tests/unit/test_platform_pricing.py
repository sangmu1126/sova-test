"""Observed cost inputs must cover the chosen environment and horizon."""

from datetime import datetime
import json
from pathlib import Path

import pytest

from sova.application.platform_pricing import compare_placement_prices
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


DIRECTORY = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = DIRECTORY / "order-summary-forecast.json"
QUOTATION = DIRECTORY / "order-summary-quotations.json"
AS_OF = "2026-12-04T01:03:00+09:00"


@pytest.fixture
def inputs():
    return json.loads(SCENARIO.read_text()), json.loads(QUOTATION.read_text())


def price(inputs):
    scenario, quotation = inputs
    return compare_placement_prices(
        scenario, quotation, expect_digest=quotation["scenario_digest"], now=datetime.fromisoformat(AS_OF),
    )


def test_cli_does_not_rank_when_one_eligible_hybrid_environment_has_no_quote(capsys):
    digest = json.loads(QUOTATION.read_text())["scenario_digest"]
    assert main([
        "platform-price", str(SCENARIO), str(QUOTATION),
        "--expect-digest", digest, "--as-of", AS_OF,
    ]) == 0
    result = json.loads(capsys.readouterr().out)
    rows = {row["id"]: row for row in result["candidates"]}
    hybrid = rows["hybrid-aws-gcp"]
    assert hybrid["cost"]["total_minor"] is None and len(hybrid["missing"]) == 7
    assert {row["environment"] for row in hybrid["missing"]} == {"gcp-kr-scenario"}
    assert rows["onprem-rke2"]["cost"]["components_minor"]["operations"] == [64800, 66000]
    assert result["cost_comparison"]["status"] == "COST_INPUT_MISSING"
    assert result["cost_comparison"]["lowest"] is None
    assert result["live_verified"] is result["authorizes_execution"] is False


def test_rank_is_restricted_to_comparable_quoted_candidates(inputs):
    _, quotation = inputs
    quotation["candidates"].pop()
    report = price(inputs)
    assert report["cost_comparison"]["scope"] == "QUOTED_ELIGIBLE_CANDIDATES_ONLY"
    assert report["cost_comparison"]["lowest"] == "gcp-managed"
    assert "azure-managed" in report["unquoted_candidates"]
    rows = {row["id"]: row for row in report["candidates"]}
    assert rows["gcp-managed"]["cost"]["components_minor"]["transition"] == [5900, 6500]
    assert rows["aws-baseline"]["cost"]["components_minor"]["transition"] == [0, 0]


def test_fractional_rates_are_rounded_outwards_and_only_after_aggregation(inputs):
    _, quotation = inputs
    first = quotation["candidates"][0]
    estimate = first["environments"]["aws-kr-scenario"]
    estimate["compute"] = [
        dict(estimate["compute"][0], id=f"fractional-{index}",
             quantity=["1", "1"], unit_price_minor=["0.05", "0.051"])
        for index in range(2)
    ]
    first["transition"]["egress"][0].update(quantity=["1", "1"], unit_price_minor=["0.02", "0.03"])
    result = price(inputs)["candidates"][0]["cost"]["components_minor"]
    assert result["compute"] == [1, 2]
    assert result["transition"] == [0, 1]


@pytest.mark.parametrize("case", ["stale", "scope", "duplicate", "currency", "horizon"])
def test_rejects_unmatched_scope_or_unusable_price_sources(inputs, case):
    _, quotation = inputs
    first = quotation["candidates"][0]
    environment = first["environments"]["aws-kr-scenario"]
    if case == "stale":
        environment["compute"][0]["valid_until"] = AS_OF
    elif case == "scope":
        first["environments"]["rke2-kr-scenario"] = {}
    elif case == "duplicate":
        environment["compute"][0]["id"] = environment["data"][0]["id"]
    elif case == "currency":
        quotation["currency"] = "JPY"
    else:
        quotation["horizon_months"] = 1
    with pytest.raises(ContractError):
        price(inputs)
