"""The local readback cannot make stale or missing facts authoritative."""

import json
from pathlib import Path

import pytest

from sova.application.platform_forecast_review import review_forecast
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


EXAMPLES = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = EXAMPLES / "order-summary-forecast.json"
READBACK = EXAMPLES / "order-summary-readback.json"


@pytest.fixture
def data():
    return json.loads(SCENARIO.read_text()), json.loads(READBACK.read_text())


def by_id(rows):
    return {row["id"]: row for row in rows}


def review(data):
    document, readback = data
    return review_forecast(
        document,
        readback,
        candidate_id="gcp-managed",
        expect_digest=readback["scenario_digest"],
    )


def test_review_cli_reports_policy_drift_missing_backups_and_stale_uids(capsys):
    digest = json.loads(READBACK.read_text())["scenario_digest"]
    assert (
        main(
            [
                "platform-review",
                str(SCENARIO),
                str(READBACK),
                "--candidate",
                "gcp-managed",
                "--expect-digest",
                digest,
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["input_assumption_status"] == "ASSUMPTIONS_MET"
    assert result["status"] == "POLICY_BLOCKED"
    assert result["live_verified"] is result["authorizes_execution"] is False
    assert {
        ("resource:ai", "requires:location:retention", "REQUIREMENT_VIOLATED"),
        ("resource:database", "location:backup", "MISSING"),
        ("path:api-db", "endpoint_uids", "DIFFERS"),
    } <= {(row["subject"], row["field"], row["status"]) for row in result["issues"]}


def test_corrected_snapshot_can_be_compared_without_issuing_qualification(data):
    _, readback = data
    resources = by_id(readback["resources"])
    resources["ai"]["locations"]["retention"] = ["KR"]
    resources["database"]["locations"]["backup"] = ["KR"]
    by_id(readback["paths"])["api-db"]["to_uid"] = resources["database"]["uid"]
    report = review(data)
    assert report["status"] == "MATCH_WITHIN_INPUT"
    assert all(not row["required"] for row in report["issues"])
    assert report["live_verified"] is False


def test_azure_onprem_readback_keeps_backup_and_cross_site_evidence_separate():
    scenario = json.loads(SCENARIO.read_text())
    readback = json.loads((EXAMPLES / "azure-onprem-readback.json").read_text())
    result = review_forecast(
        scenario,
        readback,
        candidate_id="hybrid-azure-onprem",
        expect_digest=readback["scenario_digest"],
    )
    assert result["input_assumption_status"] == "NEEDS_EVIDENCE"
    assert result["status"] == "DRIFT"
    assert result["live_verified"] is result["authorizes_execution"] is False
    assert {
        ("resource:database", "location:backup", "MISSING"),
        ("path:api-db", "endpoint_uids", "DIFFERS"),
        ("path:api-ai", "feature:authenticated-tls", "MISSING"),
    } <= {(row["subject"], row["field"], row["status"]) for row in result["issues"]}


def test_readback_for_previous_forecast_or_another_candidate_is_refused(data):
    scenario, readback = data
    scenario["cost_basis"] = "New usage assumption"
    with pytest.raises(ContractError, match="exact scenario"):
        review(data)
    baseline = json.loads(SCENARIO.read_text())
    readback["candidate_id"] = "onprem"
    with pytest.raises(ContractError, match="exact scenario"):
        review((baseline, readback))


def test_unexpected_resources_do_not_expand_the_review_scope(data):
    _, readback = data
    readback["resources"].append(
        dict(readback["resources"][0], id="unexpected", uid="extra")
    )
    with pytest.raises(ContractError, match="outside the forecast"):
        review(data)


def test_review_html_is_a_self_contained_report(capsys):
    digest = json.loads(READBACK.read_text())["scenario_digest"]
    assert (
        main(
            [
                "platform-review",
                str(SCENARIO),
                str(READBACK),
                "--candidate",
                "gcp-managed",
                "--expect-digest",
                digest,
                "--format",
                "html",
            ]
        )
        == 0
    )
    html = capsys.readouterr().out
    assert "정책 위반" in html
    assert "requires:location:retention" in html
    assert "endpoint_uids" in html
    assert "<script" not in html and "<link" not in html
