"""Exercise the offline CLI against the canonical example shipped with Sova."""

import json
from pathlib import Path

import pytest

from sova.interfaces.cli import main


EXAMPLE = (
    Path(__file__).resolve().parents[2]
    / "examples/contracts/offline-rehearsal-plan.json"
)
DIGEST = "de481e89701255628bc9e52a2f4759d1cc6dfef9f38d52832ff944419f090e67"


@pytest.mark.parametrize(
    "scenario,state,last_step",
    [
        ("success", "HANDOFF_COMPLETE", "stabilize"),
        ("activation-unknown", "SAFE_HOLD", "activate_target"),
        ("post-activation-breach", "FAILBACK_REQUIRED", "stabilize"),
    ],
)
def test_offline_walkthrough(scenario, state, last_step, capsys):
    assert (
        main(
            [
                "plan-rehearse",
                str(EXAMPLE),
                "--expect-digest",
                DIGEST,
                "--scenario",
                scenario,
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    trace = result["trace"]
    assert result["compiled_digest"] == DIGEST
    assert result["mode"] == "offline_rehearsal"
    assert result["live_verified"] is result["authorizes_execution"] is False
    assert result["simulated_state"] == trace[-1]["after"] == state
    assert trace[0]["before"] == "SOURCE_ACTIVE"
    assert trace[-1]["kind"] == last_step
    planned = json.loads(EXAMPLE.read_text())["operations"]
    assert [event["operation_id"] for event in trace] == [
        operation["operation_id"] for operation in planned[: len(trace)]
    ]
    if scenario != "success":
        assert not trace[-1]["assumed_evidence_ids"]
        assert result["activation_possible"]
        assert result["remaining_operations"] > 0
        assert "ABORT_BEFORE_ACTIVATION" not in result["recovery_candidates"]
    if scenario == "post-activation-breach":
        assert "COMPILE_FAILBACK_PLAN" in result["recovery_candidates"]


def test_rehearsal_refuses_another_plans_digest(capsys):
    assert main(["plan-rehearse", str(EXAMPLE), "--expect-digest", "0" * 64]) == 2
    assert not capsys.readouterr().out
