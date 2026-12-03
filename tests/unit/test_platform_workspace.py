"""Bind the operator's offline rehearsal to its exact placement and review."""

import json
from datetime import datetime
from pathlib import Path

from sova.application.platform_workspace import build_workspace
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main
import pytest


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


def test_observation_regression_blocks_only_its_candidate_and_clean_input_binds_draft():
    scenario = json.loads(SCENARIO.read_text())
    observation = json.loads((EXAMPLES / "order-summary-observations.json").read_text())
    now = datetime.fromisoformat("2026-12-04T01:03:00+09:00")

    def get_drafts(workspace):
        return {row["candidate_id"]: row for row in workspace["rehearsals"]}

    original = get_drafts(build_workspace(scenario))
    blocked = build_workspace(scenario, observation=observation, observed_now=now)
    assert get_drafts(blocked)["onprem-rke2"]["reasons"] == ["OBSERVED_REGRESSION"]
    assert get_drafts(blocked)["gcp-managed"] == original["gcp-managed"]

    observation["policy"]["max_added_p95_ms"] = 70
    observation["policy"]["max_error_increase_bps"] = 5000
    reviewed = build_workspace(scenario, observation=observation, observed_now=now)
    assert reviewed["observability"]["status"] == "NO_OBSERVED_REGRESSION"
    draft = get_drafts(reviewed)["onprem-rke2"]
    assert draft["scope"]["observation_digest"] == reviewed["observability"]["observation_digest"]
    assert draft["draft_digest"] != original["onprem-rke2"]["draft_digest"]


def test_failed_workload_observations_exclude_priced_candidates_without_hiding_quote():
    scenario = json.loads(SCENARIO.read_text())
    observation = json.loads((EXAMPLES / "order-summary-observations.json").read_text())
    quotation = json.loads((EXAMPLES / "order-summary-quotations.json").read_text())
    arguments = {
        "observation": observation, "quotation": quotation,
        "observed_now": datetime.fromisoformat("2026-12-04T01:03:00+09:00"),
    }
    prices = build_workspace(scenario, **arguments)["pricing"]
    assert prices["withheld_candidates"] == ["onprem-rke2"]
    assert "onprem-rke2" not in prices["cost_comparison"]["eligible"]
    assert next(row for row in prices["candidates"] if row["id"] == "onprem-rke2")["cost"]["total_minor"] is not None
    quotation["workload_digest"] = "0" * 64
    with pytest.raises(ContractError, match="Quoted and observed workloads differ"):
        build_workspace(scenario, **arguments)


def test_transition_capacity_blocks_only_the_bound_candidate_and_is_bound_to_rehearsal():
    scenario = json.loads(SCENARIO.read_text())
    assumptions = json.loads((EXAMPLES / "order-summary-transition-capacity.json").read_text())
    quotation = json.loads((EXAMPLES / "order-summary-quotations.json").read_text())
    now = datetime.fromisoformat("2026-12-04T01:03:00+09:00")
    workspace = build_workspace(scenario, capacity=assumptions, quotation=quotation, observed_now=now)
    drafts = {row["candidate_id"]: row for row in workspace["rehearsals"]}
    assert drafts["onprem-rke2"]["reasons"] == ["TRANSITION_CAPACITY_CAPACITY_SHORTFALL"]
    assert drafts["azure-managed"]["status"] == "AVAILABLE"
    assert workspace["pricing"]["withheld_candidates"] == ["onprem-rke2"]
    assumptions["forward_overhead"]["rke2-kr-scenario"]["storage_gib"] = 100
    workspace = build_workspace(scenario, capacity=assumptions, quotation=quotation, observed_now=now)
    draft = next(row for row in workspace["rehearsals"] if row["candidate_id"] == "onprem-rke2")
    assert draft["status"] == "AVAILABLE"
    assert draft["scope"]["capacity_assumptions_digest"] == workspace["capacity"]["assumptions_digest"]
    assert workspace["pricing"]["withheld_candidates"] == []


def test_workspace_attaches_recomputed_replication_and_image_results(capsys):
    assert main([
        "platform-workspace", str(SCENARIO),
        "--replication", str(EXAMPLES / "order-summary-replication-budget.json"),
        "--image-binding", str(EXAMPLES / "order-api-image-binding.json"),
        "--image-index", str(EXAMPLES / "order-api-oci-index.json"),
    ]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["replication"]["directions"]["recovery"]["status"] == "CDC_CANNOT_KEEP_UP"
    assert report["image"]["status"] == "DESCRIPTORS_PRESENT"
    assert report["replication"]["candidate_id"] == report["image"]["candidate_id"] == "onprem-rke2"
    assert not report["replication"]["rpo_verified"] and not report["image"]["signature_verified"]
    assert not report["authorizes_execution"]
    # The copy rehearsal uses a different strategy from the CDC estimate.
    assert next(row for row in report["rehearsals"] if row["candidate_id"] == "onprem-rke2")["status"] == "AVAILABLE"


def test_workspace_rejects_image_binding_without_matching_index_bytes():
    scenario = json.loads(SCENARIO.read_text())
    binding = json.loads((EXAMPLES / "order-api-image-binding.json").read_text())
    raw = (EXAMPLES / "order-api-oci-index.json").read_bytes()
    with pytest.raises(ContractError, match="provided together"):
        build_workspace(scenario, image_binding=binding)
    with pytest.raises(ContractError, match="bytes differ"):
        build_workspace(scenario, image_binding=binding, image_index=raw + b"\n")
