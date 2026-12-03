"""Only explicit offers and paths can inform a bounded placement search."""

import json
from pathlib import Path

import pytest

from sova.application.platform_forecast import forecast_platform
from sova.application.platform_search import search_placements
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


DIRECTORY = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = DIRECTORY / "order-summary-forecast.json"
OPTIONS = DIRECTORY / "order-summary-search.json"


@pytest.fixture
def inputs():
    return json.loads(SCENARIO.read_text()), json.loads(OPTIONS.read_text())


def search(inputs, *, budget=160):
    scenario, options = inputs
    return search_placements(
        scenario, options, expect_digest=options["scenario_digest"], budget=budget, keep=12
    )


def test_search_does_not_discard_unknowns_or_claim_coverage_after_budget(inputs):
    partial = search(inputs, budget=3)
    assert partial["status"] == "SEARCH_INCOMPLETE"
    assert partial["counts"]["ASSUMPTIONS_MET"] > 0
    assert partial["examined"] == 3
    assert partial["total_combinations"] == "150"
    complete = search(inputs)
    assert complete["status"] == "ASSUMPTION_MATCHES_FOUND"
    assert complete["counts"] == {"ASSUMPTIONS_MET": 4, "NEEDS_EVIDENCE": 121, "INCOMPATIBLE": 25}
    assert complete["exhaustive"] is True
    assert complete["live_verified"] is complete["authorizes_execution"] is False
    assert all(
        value is None
        for row in complete["examples"]
        for value in row["candidate"]["cost"].values()
    )


def test_missing_path_stays_unknown_even_when_endpoint_offers_are_known(inputs):
    _, options = inputs
    for group in options["groups"]:
        group["choices"] = [
            row for row in group["choices"] if row["id"] == "onprem-rke2"
        ]
    rke2_paths = [
        row for row in options["paths"] if row["path"]["from_offer"].startswith("rke2-")
        and row["path"]["to_offer"].startswith("rke2-")
    ]
    options["paths"] = [row for row in rke2_paths if row["relation"] != "api-db"]
    result = search(inputs)
    assert result["status"] == "NEEDS_EVIDENCE"
    assert result["examined"] == 1
    assert result["examples"][0]["candidate"]["placement"]["database"] == "rke2-database"
    assert any(
        row["subject"] == "api-db" and row["code"] == "dependency-path"
        for row in result["examples"][0]["needs_evidence"]
    )


def test_search_rejects_overlapping_groups_and_conflicting_path_records(inputs):
    _, options = inputs
    options["paths"].append(options["paths"][0])
    with pytest.raises(ContractError, match="Duplicate path"):
        search(inputs)
    options["paths"].pop()
    options["groups"][1]["members"].append(options["groups"][0]["members"][0])
    with pytest.raises(ContractError, match="partition"):
        search(inputs)


def test_interoperable_cli_exports_only_explicit_selection_and_changes_scenario_digest(inputs, capsys):
    scenario, options = inputs
    initial = search(inputs)
    exact = initial["examples"][0]
    assert exact["existing_candidate_id"] is not None
    new = next(row for row in initial["examples"] if row["existing_candidate_id"] is None)
    selected = new["candidate"]
    args = [
        "platform-search", str(SCENARIO), str(OPTIONS), "--budget", "160",
        "--expect-digest", options["scenario_digest"], "--select",
    ]
    assert main([*args, "arbitrary-candidate"]) == 2
    assert main([*args, exact["candidate"]["id"]]) == 0
    assert json.loads(capsys.readouterr().out) == scenario
    assert main([*args, selected["id"]]) == 0
    proposed = json.loads(capsys.readouterr().out)
    assert proposed["candidates"] == [*scenario["candidates"], selected]
    forecast = forecast_platform(proposed)
    accepted = next(row for row in forecast["candidates"] if row["id"] == selected["id"])
    assert accepted["status"] == new["status"]
    assert accepted["cost"]["total_minor"] is None
    assert forecast["scenario_digest"] != options["scenario_digest"]
