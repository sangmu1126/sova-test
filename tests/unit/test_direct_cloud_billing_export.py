from datetime import date
from importlib import import_module
from pathlib import Path

import pytest


@pytest.fixture
def collector(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "infra/personal-journey"))
    return import_module("collect_direct_cloud_billing")


def test_bq_query_binds_project_run_dates_and_scan_limit(collector, monkeypatch):
    monkeypatch.setattr(collector, "PROJECT", "personal-trial-project")
    command = collector.gcp_export_command("billing-project.usage.gcp_billing_export_resource_v1_ABC_123",
                                          "trial-run", date(2026, 12, 4), date(2026, 12, 5))
    assert "--maximum_bytes_billed=67108864" in command
    assert "--parameter=project_id:STRING:personal-trial-project" in command
    assert "--parameter=run_id:STRING:trial-run" in command
    assert "--parameter=period_start:DATE:2026-12-04" in command
    assert "label.value = @run_id" in command[-1]
    with pytest.raises(ValueError):
        collector.gcp_export_command("billing-project.usage.export` LIMIT 5 --",
                                     "trial-run", date(2026, 12, 4), date(2026, 12, 5))


def test_only_attributed_nonzero_detailed_usage_is_reported(collector):
    observed = collector.gcp_export_amount([{"amount": "0.012", "currency": "USD", "matched_rows": "2"}])
    assert observed["amount"] == "0.012"
    assert observed["status"] == "provisional"
    for result in ([], [False], [{"currency": "KRW"}], [{"amount": "0", "currency": "USD", "matched_rows": "1"}]):
        row = collector.gcp_export_amount(result)
        assert row["status"] == "unavailable" and row["amount"] is None
