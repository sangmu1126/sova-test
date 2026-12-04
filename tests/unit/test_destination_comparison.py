"""Scope, evidence freshness and recommendation boundaries of the read model."""

from copy import deepcopy
from datetime import UTC, datetime, timedelta
import json

import pytest

from sova.domain.contracts import ContractError
from sova.service.destination_capabilities import (
    COMPARISON_SCOPE,
    CONTROL_IDS,
    OPTIONS,
    OPTION_CHECKS,
    SIDES,
)
from sova.service.operational_reads import OperationalReadModels


@pytest.fixture
def comparison(tmp_path):
    now = datetime(2026, 12, 5, 4, tzinfo=UTC)
    timestamp = now - timedelta(minutes=10)
    unknown = {"status": "unverified", "observed_at": None, "evidence_sha256": None}
    measured = {"status": "verified", "observed_at": timestamp.isoformat(), "evidence_sha256": "a" * 64}
    path = tmp_path / "comparison.json"
    path.touch(mode=0o600)
    pair = {
        "source": {"environment_id": "aws-source", "provider": "aws", "backend": "ecs",
                   "profile_sha256": "b" * 64},
        "target": {"environment_id": "native-vm", "provider": "on_prem", "backend": "linux-vm-oci",
                   "profile_sha256": "c" * 64},
    }
    entry = {"tenant_id": "tenant", "application_id": "orders", "health": None, "cost": None,
             "destination_capabilities": {"file": str(path), "run_id": "trial", "direction": pair,
                                          "assessment_scope": "fixture_runtime"}}
    data = {
        "version": 2, "scope": COMPARISON_SCOPE, "assessment_scope": "fixture_runtime", "tenant_id": "tenant", "application_id": "orders",
        "run_id": "trial", "direction": deepcopy(pair), "observed_at": now.isoformat(),
        "controls": {control: {side: unknown.copy() for side in SIDES} for control in CONTROL_IDS},
        "options": {name: {"profile_sha256": None, "checks": {key: unknown.copy() for key in OPTION_CHECKS}}
                    for name in OPTIONS},
        "cleanup_verified": True,
    }

    def load(report, at=now):
        path.write_text(json.dumps(report))
        models = OperationalReadModels([entry], clock=lambda: at)
        assert "destination_capabilities" not in models.read("foreign", "orders")
        assert "destination_capabilities" not in models.read("tenant", "foreign")
        return models.read("tenant", "orders")["destination_capabilities"]

    return now, data, measured, load, entry


def test_source_and_destination_evidence_are_independent(comparison):
    now, doc, measured, load, _ = comparison
    doc["controls"]["audit-delivery-and-integrity"]["target"] = measured
    doc["controls"]["backup-restore-and-integrity"] = {"source": measured, "target": measured}
    doc["controls"]["tls-peer-verification"] = {
        "source": measured | {"status": "failed"}, "target": measured,
    }
    doc["controls"]["egress-and-management-boundary"]["target"] = measured | {"status": "failed"}
    observed = load(doc)
    assert len(observed["controls"]) == 9
    assert observed["authorizes_execution"] is False
    assert observed["controls"]["audit-delivery-and-integrity"]["comparison"] == "unverified"
    assert observed["controls"]["backup-restore-and-integrity"]["comparison"] == "maintained"
    assert observed["controls"]["tls-peer-verification"]["comparison"] == "improved"
    assert observed["controls"]["egress-and-management-boundary"]["comparison"] == "failed"
    assert load(doc, now + timedelta(minutes=50))["controls"]["tls-peer-verification"]["comparison"] == "unverified"


def test_candidate_checks_own_profile_cost_and_current_protection(comparison):
    now, doc, measured, load, _ = comparison
    candidate = doc["options"]["managed_database"]
    for check in ("functionality", "residency", "recovery", "cost"):
        candidate["checks"][check] = measured
    assert load(doc)["state"] == "unavailable"  # option has no profile
    candidate["profile_sha256"] = "d" * 64
    assert load(doc)["options"]["managed_database"]["state"] == "needs_evidence"
    candidate["checks"]["protection"] = measured | {"status": "failed"}
    assert load(doc)["options"]["managed_database"]["state"] == "blocked"
    candidate["checks"]["protection"] = measured
    assert load(doc)["options"]["managed_database"]["state"] == "reviewable"
    assert load(doc, now + timedelta(minutes=50))["options"]["managed_database"]["state"] == "needs_evidence"


@pytest.mark.parametrize("case", ["missing", "cross_app", "changed_profile", "future", "false_pass", "promote_fixture"])
def test_invalid_comparison_becomes_unavailable(comparison, case):
    now, doc, measured, load, _ = comparison
    if case == "missing":
        del doc["controls"]["audit-delivery-and-integrity"]
    elif case == "cross_app":
        doc["application_id"] = "other"
    elif case == "changed_profile":
        doc["direction"]["target"]["profile_sha256"] = "f" * 64
    elif case == "promote_fixture":
        doc["assessment_scope"] = "registered_runtime"
    elif case == "future":
        doc["controls"]["audit-delivery-and-integrity"]["target"] = (
            measured | {"observed_at": (now + timedelta(seconds=1)).isoformat()}
        )
    else:
        doc["controls"]["audit-delivery-and-integrity"]["target"] = measured | {"evidence_sha256": None}
    assert load(doc) == {"state": "unavailable", "scope": COMPARISON_SCOPE,
                         "reason": "collector_record_invalid_or_unreadable"}


def test_runtime_registration_requires_distinct_profiles(comparison):
    _, _, _, _, entry = comparison
    binding = entry["destination_capabilities"]["direction"]
    binding["target"]["profile_sha256"] = binding["source"]["profile_sha256"]
    with pytest.raises(ContractError, match="Distinct source and target"):
        OperationalReadModels([entry])


def test_partial_evidence_cannot_maintain_control_or_make_candidate_reviewable(comparison):
    _, doc, measured, load, _ = comparison
    partial = measured | {"status": "partial"}
    doc["controls"]["availability-recovery"] = {"source": measured, "target": partial}
    option = doc["options"]["managed_database"]
    option["profile_sha256"] = "d" * 64
    option["checks"] = dict.fromkeys(OPTION_CHECKS, measured) | {"recovery": partial}
    frame = load(doc)
    assert frame["controls"]["availability-recovery"]["target"]["status"] == "partial"
    assert frame["controls"]["availability-recovery"]["comparison"] == "unverified"
    assert frame["options"]["managed_database"]["state"] == "needs_evidence"
