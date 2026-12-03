"""Placement assumptions can narrow a review without granting authority."""

import json
from pathlib import Path

import pytest

from sova.application.platform_forecast import forecast_platform
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


EXAMPLE = (
    Path(__file__).resolve().parents[2]
    / "examples/platform/order-summary-forecast.json"
)


@pytest.fixture
def scenario():
    return json.loads(EXAMPLE.read_text())


def by_id(rows):
    return {row["id"]: row for row in rows}


def test_cli_compares_cost_only_for_compatible_placements(capsys):
    assert main(["platform-forecast", str(EXAMPLE)]) == 0
    report = json.loads(capsys.readouterr().out)
    candidates = by_id(report["candidates"])
    cheap = candidates["low-cost-ai-outside-policy"]
    assert (
        cheap["cost"]["total_minor"][1]
        < candidates["gcp-managed"]["cost"]["total_minor"][0]
    )
    assert cheap["status"] == "INCOMPATIBLE"
    assert {"location:processing", "location:retention", "path-locations"} <= {
        c["code"] for c in cheap["incompatible"]
    }
    assert report["cost_comparison"]["lowest"] == "gcp-managed"
    assert cheap["id"] not in report["cost_comparison"]["eligible"]
    assert report["live_verified"] is report["authorizes_execution"] is False
    assert len(report["verification_requirements"]) == 6


def test_forecast_html_escapes_scenario_text(scenario, tmp_path, capsys):
    scenario["application"] = "<script>alert(1)</script>"
    path = tmp_path / "scenario.json"
    path.write_text(json.dumps(scenario))
    assert main(["platform-forecast", str(path), "--format", "html"]) == 0
    html = capsys.readouterr().out
    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "Content-Security-Policy" in html
    assert "<details open>" in html


def test_hybrid_uses_explicit_cross_environment_path_and_preserves_source_dependencies(
    scenario,
):
    candidates = by_id(forecast_platform(scenario)["candidates"])
    hybrid = candidates["hybrid-aws-gcp"]
    assert "database" in hybrid["resources_retained_in_source_environment"]
    assert by_id(hybrid["dependencies"])["api-ai"]["cross_environment"]
    assert hybrid["status"] == "ASSUMPTIONS_MET"
    assert all(state == "ASSUMPTIONS_MET" for state in hybrid["areas"].values())

    unknown = candidates["hybrid-unverified-link"]
    assert unknown["status"] == "NEEDS_EVIDENCE"
    assert any(
        row["subject"] == "api-db" and row["code"] == "dependency-path"
        for row in unknown["unknown"]
    )


def test_backup_location_cannot_be_inferred_from_primary(scenario):
    del by_id(scenario["offers"])["gcp-database"]["locations"]["backup"]
    candidate = by_id(forecast_platform(scenario)["candidates"])["gcp-managed"]
    assert candidate["status"] == "NEEDS_EVIDENCE"
    assert any(
        row["subject"] == "database" and row["code"] == "location:backup"
        for row in candidate["unknown"]
    )


def test_azure_and_onprem_compare_the_same_service_contract(scenario):
    report = forecast_platform(scenario)
    candidates = by_id(report["candidates"])
    azure = candidates["azure-managed"]
    rke2 = candidates["onprem-rke2"]
    vm = candidates["onprem"]
    assert azure["status"] == rke2["status"] == "ASSUMPTIONS_MET"
    assert vm["status"] == "NEEDS_EVIDENCE"
    for row, provider in ((azure, "azure"), (rke2, "on_prem"), (vm, "on_prem")):
        assert set(by_id(row["resources"])) == set(by_id(scenario["resources"]))
        assert {resource["provider"] for resource in row["resources"]} == {provider}
    assert by_id(vm["resources"])["api"]["backend"] != by_id(rke2["resources"])["api"]["backend"]
    assert {row["environment"] for row in rke2["capacity"]} == {"rke2-kr-scenario"}


def test_azure_global_processing_and_hybrid_network_proof_affect_eligibility(scenario):
    report = forecast_platform(scenario)
    candidates = by_id(report["candidates"])
    global_ai = candidates["azure-global-ai-outside-policy"]
    assert global_ai["status"] == "INCOMPATIBLE"
    assert [(row["subject"], row["code"]) for row in global_ai["incompatible"]] == [
        ("ai", "location:processing"),
    ]
    hybrid = candidates["hybrid-azure-onprem"]
    assert hybrid["status"] == "NEEDS_EVIDENCE"
    assert {
        row["id"] for row in hybrid["dependencies"] if row["cross_environment"]
    } == {"api-db", "worker-db", "api-objects", "api-ai", "worker-ai-optional"}
    assert {
        row["subject"] for row in hybrid["unknown"] if row["code"] == "dependency-path"
    } == {"api-db", "worker-db", "api-objects", "api-ai"}
    assert not {global_ai["id"], hybrid["id"]} & set(report["cost_comparison"]["eligible"])


def test_switching_an_offering_invalidates_old_path_assumptions(scenario):
    hybrid = by_id(scenario["candidates"])["hybrid-aws-gcp"]
    hybrid["placement"]["database"] = "gcp-database"
    report = by_id(forecast_platform(scenario)["candidates"])[hybrid["id"]]
    assert report["status"] == "NEEDS_EVIDENCE"
    assert by_id(report["dependencies"])["api-db"]["path_binding"] == "stale"
    assert {"authenticated-tls", "path-locations", "dependency-path"} <= {
        c["code"] for c in report["unknown"] if c["subject"] == "api-db"
    }


def test_a_missing_budget_is_not_zero_and_prevents_ranking(scenario):
    by_id(scenario["candidates"])["gcp-managed"]["cost"]["operations"] = None
    report = forecast_platform(scenario)
    candidate = by_id(report["candidates"])["gcp-managed"]
    assert candidate["cost"]["total_minor"] is None
    assert candidate["status"] == "ASSUMPTIONS_MET"
    assert report["cost_comparison"]["status"] == "COST_INPUT_MISSING"
    assert report["cost_comparison"]["lowest"] is None


def test_overlapping_cost_ranges_do_not_have_a_unique_winner(scenario):
    by_id(scenario["candidates"])["gcp-managed"]["cost"]["compute"] = [26000, 44000]
    comparison = forecast_platform(scenario)["cost_comparison"]
    assert comparison["status"] == "RANGES_OVERLAP"
    assert comparison["lowest"] is None


def test_omitted_required_resource_or_duplicate_dependency_is_refused(scenario):
    candidate = by_id(scenario["candidates"])["gcp-managed"]
    omitted = candidate["placement"].pop("secrets")
    with pytest.raises(ContractError, match="exactly one placement"):
        forecast_platform(scenario)
    candidate["placement"]["secrets"] = omitted
    scenario["relations"].append(dict(scenario["relations"][0], id="duplicate"))
    with pytest.raises(ContractError, match="duplicate forecast dependency"):
        forecast_platform(scenario)


def test_omitted_area_is_reported_as_not_modeled(scenario):
    del by_id(scenario["resources"])["sandbox"]["requirements"]["isolated-patch-run"]
    del by_id(scenario["resources"])["sandbox"]["requirements"]["restricted-egress"]
    candidate = by_id(forecast_platform(scenario)["candidates"])["gcp-managed"]
    assert candidate["areas"]["sandbox"] == "NOT_MODELED"


def test_combined_resource_sizing_can_disqualify_an_inexpensive_candidate(scenario):
    pool = scenario["capacities"]["gcp-kr-scenario"]
    pool["cpu_millicores"] = 3000
    report = forecast_platform(scenario)
    row = by_id(report["candidates"])["gcp-managed"]
    assert row["status"] == "INCOMPATIBLE"
    cpu = next(c for c in row["capacity"] if c["dimension"] == "cpu_millicores")
    assert cpu["known_demand"] > 3000
    assert cpu["assumption"] == "unsupported"
    assert row["id"] not in report["cost_comparison"]["eligible"]


def test_missing_demand_is_neither_zero_nor_a_capacity_pass(scenario):
    by_id(scenario["resources"])["api"]["demand"]["memory_mib"] = None
    row = by_id(forecast_platform(scenario)["candidates"])["gcp-managed"]
    memory = next(c for c in row["capacity"] if c["dimension"] == "memory_mib")
    assert row["status"] == "NEEDS_EVIDENCE"
    assert memory["missing_demand"] == ["api"]
    assert memory["known_demand"] > 0
    assert memory["assumption"] == "unknown"
