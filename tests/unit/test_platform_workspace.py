"""Bind the operator's offline rehearsal to its exact placement and review."""

import json
from pathlib import Path

from sova.application.platform_workspace import build_workspace
from sova.interfaces.cli import main


EXAMPLES = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = EXAMPLES / "order-summary-forecast.json"


def test_workspace_cli_replays_only_supported_placement_shapes(capsys):
    assert main(["platform-workspace", str(SCENARIO)]) == 0
    workspace = json.loads(capsys.readouterr().out)
    assert workspace["live_verified"] is workspace["authorizes_execution"] is False
    runs = {row["candidate_id"]: row for row in workspace["rehearsals"]}
    assert "BASELINE_HAS_NO_HANDOFF" in runs["aws-baseline"]["reasons"]
    assert "SINGLE_DIRECTION_PROFILE_REQUIRED" in runs["hybrid-aws-gcp"]["reasons"]
    assert "PLACEMENT_REQUIREMENTS_UNRESOLVED" in runs["hybrid-azure-onprem"]["reasons"]
    rke2 = runs["onprem-rke2"]
    assert rke2["scope"]["environments"]["target"] == "rke2-kr-scenario"
    assert rke2["scope"]["placement"]["database"] == "rke2-database"
    assert rke2["scope"]["scenario_digest"] == workspace["forecast"]["scenario_digest"]
    assert rke2["draft_digest"] != runs["azure-managed"]["draft_digest"]
    scenarios = rke2["scenarios"]
    assert scenarios["success"]["simulated_state"] == "HANDOFF_COMPLETE"
    assert scenarios["activation-unknown"]["simulated_state"] == "SAFE_HOLD"
    failback = scenarios["post-activation-breach"]
    assert failback["simulated_state"] == "FAILBACK_REQUIRED"
    assert "COMPILE_FAILBACK_PLAN" in failback["recovery_candidates"]
    for result in scenarios.values():
        assert result["live_verified"] is result["authorizes_execution"] is False
        assert result["draft_digest"] == rke2["draft_digest"]


def test_negative_readback_changes_eligibility_only_for_the_bound_candidate():
    scenario = json.loads(SCENARIO.read_text())
    readback = json.loads((EXAMPLES / "order-summary-readback.json").read_text())
    workspace = build_workspace(scenario, readback=readback)
    runs = {row["candidate_id"]: row for row in workspace["rehearsals"]}
    assert workspace["review"]["status"] == "POLICY_BLOCKED"
    assert runs["gcp-managed"]["reasons"] == ["READBACK_REVIEW_UNRESOLVED"]
    assert runs["onprem-rke2"]["status"] == "AVAILABLE"

    readback["resources"][0]["locations"]["retention"] = ["KR"]
    readback["resources"][2]["locations"]["backup"] = ["KR"]
    readback["paths"][1]["to_uid"] = readback["resources"][2]["uid"]
    workspace = build_workspace(scenario, readback=readback)
    runs = {row["candidate_id"]: row for row in workspace["rehearsals"]}
    assert workspace["review"]["status"] == "MATCH_WITHIN_INPUT"
    assert runs["gcp-managed"]["scope"]["readback_digest"] == workspace["review"]["readback_digest"]
    assert runs["gcp-managed"]["draft_digest"] != {
        row["candidate_id"]: row for row in build_workspace(scenario)["rehearsals"]
    }["gcp-managed"]["draft_digest"]


def test_failback_stops_before_reopening_original_writer_if_new_order_is_missing():
    scenario = json.loads(SCENARIO.read_text())
    workspace = build_workspace(scenario)
    draft = next(row for row in workspace["rehearsals"] if row["candidate_id"] == "onprem-rke2")
    forward = draft["scenarios"]["post-activation-breach"]
    recovery = draft["return_rehearsal"]
    assert recovery["scope"]["predecessor"] == {
        "forward_compiled_digest": forward["draft_digest"], "forward_epoch": 2,
    }
    assert recovery["draft_digest"] != forward["draft_digest"]
    assert recovery["scope"]["environments"] == {
        "source": "rke2-kr-scenario", "target": "aws-kr-scenario",
    }
    assert recovery["scope"]["placement"]["database"] == "aws-database"
    preserved, missing = (recovery["scenarios"][case] for case in (
        "orders-preserved", "new-order-missing",
    ))
    assert preserved["trace"][0]["epoch"] > forward["trace"][-1]["epoch"]
    assert preserved["trace"][-1]["epoch"] == 4
    assert preserved["simulated_state"] == "HANDOFF_COMPLETE"
    assert preserved["recorded_owner_environment"] == "aws-kr-scenario"
    assert preserved["order_comparison"]["counts"]["confirmed_requests"] == 1
    assert missing["simulated_state"] == "SAFE_HOLD"
    assert missing["activation_possible"] is False
    assert missing["recorded_owner_environment"] == "rke2-kr-scenario"
    assert missing["trace"][-1]["kind"] == "verify_final_state"
    assert missing["order_comparison"]["requests"][0]["violations"] == [
        "ACKNOWLEDGED_RESULT_MISSING",
    ]
    assert all(not result["authorizes_execution"] for result in recovery["scenarios"].values())
