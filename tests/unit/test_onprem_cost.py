from datetime import timedelta
import json

import pytest

from sova.service.operational_reads import OperationalReadModels


@pytest.fixture
def onprem(tmp_path, now):
    record = tmp_path / "onprem.json"
    reads = OperationalReadModels([{
        "tenant_id": "tenant", "application_id": "app", "health": None, "cost": None,
        "onprem_tco": {"file": str(record), "environment_id": "vm"},
    }], clock=lambda: now)
    source = {"source_ref": "cost-book-2026", "source_sha256": "a" * 64}
    doc = {
        "version": 1, "tenant_id": "tenant", "application_id": "app", "environment_id": "vm",
        "currency": "USD", "period_hours": "720", "observed_at": now.isoformat(),
        "valid_until": (now + timedelta(days=7)).isoformat(), "allocation_ref": "fraction-of-host",
        "workload_sha256": "b" * 64, "slo_sha256": "c" * 64,
        "compute": {"hardware_purchase": "1200", "rated_lifetime_hours": "36000",
                    "allocation_share": "0.5", "measured_kwh": "50.25", "electricity_rate": "0.2",
                    **source},
        "recurring": {k: {"amount": "1.25", **source}
                      for k in ("storage", "network", "backup", "operations", "shared")},
    }

    def read():
        record.write_text(json.dumps(doc))
        record.chmod(0o600)
        return reads.read("tenant", "app")["onprem_tco"]

    return doc, read


def test_onprem_cost_keeps_measured_electricity_and_depreciation_separate(onprem):
    _, read = onprem
    actual = read()
    assert actual["state"] == "fresh"
    assert actual["kind"] == "estimated" and not actual["comparison_authorized"]
    assert actual["depreciation"] == "12.000000"
    assert actual["electricity"] == "10.050000"
    assert actual["total"] == "28.300000"
    assert actual["excluding_depreciation"] == "16.300000"


@pytest.mark.parametrize("field,value", [("tenant_id", "other"), ("environment_id", "another-vm"),
                                         ("period_hours", "720e0"), ("recurring", {})])
def test_missing_or_foreign_cost_basis_is_unavailable(onprem, field, value):
    doc, read = onprem
    doc[field] = value
    assert read() == {"state": "unavailable", "reason": "onprem_estimate_invalid_or_unreadable"}


def test_old_estimate_remains_historical_without_a_current_price_assertion(onprem, now):
    doc, read = onprem
    doc["observed_at"] = (now - timedelta(days=1)).isoformat()
    doc["valid_until"] = now.isoformat()
    assert read()["state"] == "historical"
