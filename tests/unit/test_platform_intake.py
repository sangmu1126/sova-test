"""A placement becomes scoped requirements without passing an operational gate."""

from datetime import datetime
import json
from pathlib import Path

import pytest

from sova.application.platform_intake import build_placement_intake
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


EXAMPLES = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = EXAMPLES / "order-summary-forecast.json"
BINDING = EXAMPLES / "order-summary-intake.json"
AS_OF = "2026-12-04T01:03:00+09:00"


@pytest.fixture
def inputs():
    return json.loads(SCENARIO.read_text()), json.loads(BINDING.read_text())


def intake(inputs, *, as_of=AS_OF):
    scenario, binding = inputs
    return build_placement_intake(
        scenario, binding, expect_digest=binding["scenario_digest"], now=datetime.fromisoformat(as_of),
    )


def test_cli_builds_six_area_obligations_and_accepts_no_unsigned_placeholder_evidence(capsys):
    digest = json.loads(BINDING.read_text())["scenario_digest"]
    assert main([
        "platform-intake", str(SCENARIO), str(BINDING),
        "--expect-digest", digest, "--as-of", AS_OF,
    ]) == 0
    report = json.loads(capsys.readouterr().out)
    unit = report["units"][0]
    assert unit["source_scope"]["environment_id"] == "aws-kr-scenario"
    assert unit["target_scope"]["environment_id"] == "rke2-kr-scenario"
    assert report["gate_accepted"] is report["live_verified"] is report["authorizes_execution"] is False
    assert len(unit["requirements"]) == 6
    requirements = [row for area in unit["requirements"] for row in area["requirements"]]
    assert len(requirements) == 24
    assert all(row["result"] == "unknown" and row["evidence_id"] is None and row["verifier"] for row in requirements)


def test_hybrid_retains_write_boundaries_instead_of_assuming_per_unit_independence(inputs):
    _, binding = inputs
    binding["candidate_id"] = "hybrid-azure-onprem"
    base = binding["units"][0]
    storage_members = ["database", "objects", "ai"]
    binding["units"] = [
        dict(base, id="data", members=storage_members, source_resource="db-origin", target_resource="db-rke2"),
        dict(base, id="app", members=[name for name in base["members"] if name not in storage_members],
             source_resource="app-origin", target_resource="app-azure"),
    ]
    report = intake(inputs)
    assert report["placement_status"] == "NEEDS_EVIDENCE"
    assert report["units"][0]["target_scope"]["environment_id"] == "azure-kr-scenario"
    assert report["units"][1]["target_scope"]["environment_id"] == "rke2-kr-scenario"
    assert report["unsettled_write_boundaries"] == [
        {"dependency": edge, "writer_unit": "app", "storage_unit": "data"}
        for edge in ("api-db", "api-objects", "worker-db")
    ]


def test_scope_and_configuration_changes_change_the_intake_program_digest(inputs):
    original = intake(inputs)["units"][0]["program_digest"]
    inputs[1]["units"][0]["revisions"]["environment"] = "9" * 64
    assert intake(inputs)["units"][0]["program_digest"] != original
    inputs[1]["units"][0]["members"].pop()
    with pytest.raises(ContractError, match="partition"):
        intake(inputs)


def test_cannot_submit_results_in_a_binding_or_reuse_it_after_expiry(inputs):
    with pytest.raises(ContractError, match="expired"):
        intake(inputs, as_of="2026-12-04T02:00:00+09:00")
    inputs[1]["evidence"] = ["PASS"]
    with pytest.raises(ContractError, match="fields do not match"):
        intake(inputs)
