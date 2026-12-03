"""Mixed-environment evidence stays scoped to its origin and capture time."""

from datetime import datetime
import json
from pathlib import Path

import pytest

from sova.application.platform_capture import assemble_capture
from sova.application.platform_workspace import build_workspace
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


DIRECTORY = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = DIRECTORY / "order-summary-forecast.json"
FRAGMENTS = [DIRECTORY / f"hybrid-capture-{name}.json" for name in ("azure", "rke2")]
AS_OF = "2026-12-04T01:02:00+09:00"


@pytest.fixture
def capture():
    return json.loads(SCENARIO.read_text()), [json.loads(path.read_text()) for path in FRAGMENTS]


def assemble(capture):
    scenario, fragments = capture
    return assemble_capture(
        scenario, fragments, candidate_id="hybrid-azure-onprem",
        expect_digest=json.loads(FRAGMENTS[0].read_text())["scenario_digest"],
        reviewed_at=datetime.fromisoformat(AS_OF), max_age_seconds=300,
    )


def test_assembly_reads_oldest_timestamp_and_bound_fragments(capture, capsys):
    scenario, fragments = capture
    result = assemble(capture)
    assert assemble((scenario, fragments[::-1])) == result
    assert result["missing_environments"] == []
    assert result["readback"]["observed_at"] == "2026-12-03T16:00:00+00:00"
    assert result["review"]["status"] == "DRIFT"
    assert result["authorizes_execution"] is result["live_verified"] is False
    assert [row["resource_count"] for row in result["captures"]] == [7, 3]
    assert main([
        "platform-capture", str(SCENARIO), *(str(path) for path in FRAGMENTS),
        "--candidate", "hybrid-azure-onprem", "--expect-digest", fragments[0]["scenario_digest"],
        "--as-of", AS_OF, "--format", "readback",
    ]) == 0
    workspace = build_workspace(scenario, readback=json.loads(capsys.readouterr().out))
    assert workspace["review"]["status"] == "DRIFT"
    row = next(row for row in workspace["rehearsals"] if row["candidate_id"] == "hybrid-azure-onprem")
    assert row["status"] == "BLOCKED"


def test_missing_environment_stays_missing_instead_of_inheriting_forecast(capture):
    scenario, fragments = capture
    result = assemble((scenario, fragments[:1]))
    assert result["missing_environments"] == ["rke2-kr-scenario"]
    assert result["review"]["status"] == "INCOMPLETE"
    assert all(row["environment"] == "azure-kr-scenario" for row in result["readback"]["resources"])


def test_cli_carries_fragment_provenance_into_exact_workspace_review(capture, capsys):
    _, fragments = capture
    assert main([
        "platform-capture", str(SCENARIO), str(FRAGMENTS[0]),
        "--candidate", "hybrid-azure-onprem", "--expect-digest", fragments[0]["scenario_digest"],
        "--as-of", AS_OF, "--format", "workspace", "--observation",
        str(DIRECTORY / "order-summary-observations.json"), "--intake",
        str(DIRECTORY / "order-summary-intake.json"),
    ]) == 0
    workspace = json.loads(capsys.readouterr().out)
    provenance = workspace["capture"]
    assert provenance["readback_digest"] == workspace["review"]["readback_digest"]
    assert provenance["candidate_id"] == workspace["review"]["candidate_id"]
    assert provenance["missing_environments"] == ["rke2-kr-scenario"]
    assert provenance["captures"][0]["environment"] == "azure-kr-scenario"
    assert workspace["observability"]["candidate_id"] == "onprem-rke2"
    assert workspace["observability"]["status"] == "OBSERVED_REGRESSION"
    assert workspace["intake"]["candidate_id"] == "onprem-rke2"
    assert workspace["intake"]["gate_accepted"] is False
    assert workspace["authorizes_execution"] is False


@pytest.mark.parametrize("time", ["2026-12-04T00:56:59+09:00", "2026-12-04T01:02:01+09:00"])
def test_assembly_rejects_expired_or_future_fragment(capture, time):
    _, fragments = capture
    fragments[0]["observed_at"] = time
    with pytest.raises(ContractError, match="outside the observation window"):
        assemble(capture)


def test_resource_and_link_require_the_exact_collection_scope(capture):
    _, (azure, rke2) = capture
    displaced = azure["resources"].pop()
    rke2["resources"].append(displaced)
    with pytest.raises(ContractError, match="outside the environment"):
        assemble(capture)
    azure["resources"].append(rke2["resources"].pop())
    rke2["paths"].append(azure["paths"].pop())
    with pytest.raises(ContractError, match="planned origin"):
        assemble(capture)


def test_assembly_rejects_duplicate_or_cross_plan_fragments(capture):
    scenario, fragments = capture
    with pytest.raises(ContractError, match="Duplicate environment"):
        assemble((scenario, [fragments[0], fragments[0]]))
    fragments[1]["scenario_digest"] = "0" * 64
    with pytest.raises(ContractError, match="differs from the selected plan"):
        assemble(capture)
