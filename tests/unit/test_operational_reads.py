import csv
from datetime import UTC, datetime, timedelta
import hashlib
from io import StringIO
import json
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sova.domain.contracts import ContractError
from sova.domain.costs import COST_CATEGORIES, TRANSITION_CATEGORIES
from sova.service.direct_cloud_reads import RATE_PROFILES
from sova.service.operational_reads import OperationalReadModels
from sova.service.control_plane import (
    ControlPlane,
    Principal,
    Role,
    Forbidden,
    NotFound,
)
from sova.service.api import create_app

NOW = datetime(2026, 11, 20, tzinfo=UTC)


def fixture(tmp_path):
    path = tmp_path / "health.json"
    data = dict(
        passed=True,
        tenant_id="tenant",
        application_id="orders",
        gateway_source_sha256="a" * 64,
        completed_at=NOW.isoformat(),
        valid_until=(NOW + timedelta(minutes=5)).isoformat(),
        application_server_instrumented=False,
        slo_qualified=False,
        actual_http_receipts=[
            dict(
                side="source",
                status=200,
                duration_ms=12.5,
                verified_application_https=True,
            )
        ],
    )
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    entry = dict(
        tenant_id="tenant",
        application_id="orders",
        health=dict(file=str(path), producer_sha256="a" * 64),
        cost=None,
    )
    return path, data, entry


def test_actual_fields_are_projected_without_paths_or_authority(tmp_path):
    path, data, entry = fixture(tmp_path)
    data["secret"] = "do-not-display"
    path.write_text(json.dumps(data))
    frame = OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")
    assert frame["health"]["state"] == "fresh"
    assert frame["health"]["samples"][0]["status"] == 200
    assert frame["authorizes_execution"] is False
    assert str(tmp_path) not in json.dumps(
        frame
    ) and "do-not-display" not in json.dumps(frame)
    assert (
        OperationalReadModels([entry], clock=lambda: NOW + timedelta(minutes=5)).read(
            "tenant", "orders"
        )["health"]["state"]
        == "historical"
    )
    assert (
        OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "other")["health"]["state"]
        == "unavailable"
    )


@pytest.fixture
def cost_comparison_fixture(tmp_path):
    _path, _health, entry = fixture(tmp_path)
    quote_file = tmp_path / "estimates.json"
    interval = {"observed_at": NOW.isoformat(), "valid_until": (NOW + timedelta(hours=1)).isoformat()}

    def items(categories, price):
        return [{"category": category, "amount": price, "source_ref": "private-cost-source",
                 "source_sha256": "e" * 64} for category in categories]

    raw = {"version": 1, "tenant_id": "tenant", "application_id": "orders", "currency": "USD",
           "period_hours": "10", "workload_sha256": "a" * 64, "slo_sha256": "b" * 64,
           "source": {**interval, "environment_id": "aws", "resource_id": "orders",
                      "allocation_ref": "fixture-share", "items": items(COST_CATEGORIES, "5")},
           "target": {**interval, "environment_id": "local-vm", "resource_id": "orders",
                      "allocation_ref": "fixture-share", "items": items(COST_CATEGORIES, "3")},
           "transition": {**interval, "source_environment_id": "aws", "target_environment_id": "local-vm",
                          "items": items(TRANSITION_CATEGORIES, "2")}}

    def register():
        quote_file.write_text(json.dumps(raw))
        quote_file.chmod(0o600)
        entry["cost_comparison"] = {"file": str(quote_file), "record_sha256": hashlib.sha256(quote_file.read_bytes()).hexdigest(),
                                    "source_environment_id": "aws", "target_environment_id": "local-vm",
                                    "workload_sha256": "a" * 64, "slo_sha256": "b" * 64, "horizon_hours": "20"}
        return entry

    return quote_file, raw, register


def test_cost_comparison_reports_net_estimate_after_transition_and_hides_expired_amount(cost_comparison_fixture):
    _file, _raw, register = cost_comparison_fixture
    entry = register()
    fresh = OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")["cost_comparison"]
    assert fresh["state"] == "fresh" and fresh["authorizes_execution"] is False
    assert (fresh["source_period_total"], fresh["target_period_total"], fresh["one_time_cost"], fresh["net_saving"]) == ("30", "18", "6", "18.0")
    assert "private-cost-source" not in json.dumps(fresh)
    stale = OperationalReadModels([entry], clock=lambda: NOW + timedelta(hours=1)).read("tenant", "orders")["cost_comparison"]
    assert stale["state"] == "historical" and "net_saving" not in stale
    entry["cost_comparison"]["horizon_hours"] = "0.00000001"
    short = OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")["cost_comparison"]
    assert short["horizon_hours"] == "0.00000001"


@pytest.mark.parametrize("problem", ["tampered", "cross-tenant", "wrong-direction", "missing-charge", "wrong-slo"])
def test_cost_comparison_rejects_changed_and_incomparable_inputs(cost_comparison_fixture, problem):
    path, raw, register = cost_comparison_fixture
    entry = register()
    if problem == "tampered":
        path.write_text(path.read_text() + "\n")
    else:
        if problem == "cross-tenant":
            raw["tenant_id"] = "unrelated"
        elif problem == "wrong-direction":
            raw["transition"]["target_environment_id"] = "another-environment"
        elif problem == "missing-charge":
            raw["target"]["items"].pop()
        else:
            raw["slo_sha256"] = "9" * 64
        entry = register()
    data = OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")["cost_comparison"]
    assert data["state"] == "unavailable" and "net_saving" not in data


@pytest.fixture
def focus_billing(tmp_path):
    _path, _health, entry = fixture(tmp_path)

    def source(provider, provider_name, currency, adjustment=None):
        path = tmp_path / f"{provider}.csv"
        row = {"ProviderName": provider_name, "BillingAccountId": "private-account", "SubAccountId": "private-sub-account",
               "BillingPeriodStart": "2026-11-01", "BillingPeriodEnd": "2026-12-01T00:00:00Z",
               "BillingCurrency": currency, "BilledCost": "12.20001", "EffectiveCost": "5.00",
               "Tags": '{"app":"orders","tenant":"tenant"}', "x_ChargeId": "private-charge-one",
               "OtherColumn": "private-bill-line"}
        stream = StringIO(newline="")
        writer = csv.DictWriter(stream, row.keys())
        writer.writeheader()
        writer.writerows([row, row | {"BilledCost": "-2.20001", "EffectiveCost": "1.00", "x_ChargeId": "private-charge-two"},
                         row | {"Tags": '{"tenant":"other","app":"orders"}', "BilledCost": "8000"},
                         row | {"SubAccountId": "other-sub-account", "BilledCost": "9000"},
                         row | {"Tags": "null", "BilledCost": "7000"}])
        if adjustment:
            writer.writerow(row | {"x_ChargeId": "private-charge-extra"} | adjustment)
        path.write_bytes(stream.getvalue().encode())
        path.chmod(0o600)
        return {"provider": provider, "provider_name": provider_name, "environment_id": provider + "-prod",
                "file": str(path), "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "billing_account_id": "private-account", "sub_account_id": "private-sub-account", "currency": currency,
                "period_start": "2026-11-01", "period_end": "2026-12-01", "collected_at": NOW.isoformat(),
                "valid_until": (NOW + timedelta(hours=1)).isoformat(), "tenant_tag": "tenant", "application_tag": "app"}

    return entry, source


def test_focus_exports_keep_currency_charge_basis_and_scope_distinct(focus_billing):
    entry, source = focus_billing
    entry["focus_billing"] = [source("aws", "Amazon Web Services", "USD"),
                              source("gcp", "Google Cloud", "KRW"),
                              source("azure", "Microsoft", "JPY")]
    reader = OperationalReadModels([entry], clock=lambda: NOW)
    result = reader.read("tenant", "orders")["focus_billing"]
    assert not result["complete_invoice"] and not result["comparison_authorized"] and not result["authorizes_execution"]
    assert [(row["provider"], row["currency"], row["billed_cost"], row["effective_cost"], row["matched_rows"])
            for row in result["sources"]] == [("aws", "USD", "10.00000", "6.00", 2),
                                             ("gcp", "KRW", "10.00000", "6.00", 2),
                                             ("azure", "JPY", "10.00000", "6.00", 2)]
    assert "private-" not in json.dumps(result)
    assert "focus_billing" not in reader.read("other", "orders")
    assert "focus_billing" not in reader.read("tenant", "other")


@pytest.mark.parametrize("partition,accepted", [
    ("no-tags", False), ("only-one-tag", False), ("different-tags", False),
    ("same-tag", True), ("adjacent-windows", True), ("different-sub-account", True),
])
def test_overlapping_focus_exports_require_disjoint_environment_attribution(focus_billing, partition, accepted):
    from sova.service.focus_billing import check_focus_billing_registration

    _, source = focus_billing
    primary = source("aws", "Amazon Web Services", "USD")
    secondary = primary | {"environment_id": "aws-other", "file_sha256": "c" * 64}
    if partition in {"same-tag", "only-one-tag", "different-tags", "adjacent-windows"}:
        primary["environment_tag"] = "environment"
    if partition in {"same-tag", "different-tags", "adjacent-windows"}:
        secondary["environment_tag"] = "environment" if partition == "same-tag" else "deployment"
    if partition == "different-sub-account":
        secondary["sub_account_id"] = "another-account"
    if partition == "adjacent-windows":
        primary["charge_window"] = {"start": "2026-11-17T13:00:00Z", "end": "2026-11-18T13:00:00Z"}
        secondary["charge_window"] = {"start": "2026-11-18T13:00:00Z", "end": "2026-11-19T13:00:00Z"}
    if accepted:
        check_focus_billing_registration([primary, secondary])
    else:
        with pytest.raises(ContractError, match="Overlapping FOCUS registrations"):
            check_focus_billing_registration([primary, secondary])


def test_focus_projection_streams_large_exports_but_keeps_scope_and_source_pin(focus_billing, tmp_path):
    from sova.service.focus_billing import compile_focus_projection

    entry, source = focus_billing
    binding = source("gcp", "Google Cloud", "KRW")
    raw_file = Path(binding["file"])
    with raw_file.open(newline="") as raw:
        sample = csv.DictReader(raw)
        fields = sample.fieldnames
        row = next(sample)
    with raw_file.open("a", newline="") as raw:
        writer = csv.DictWriter(raw, fields)
        for index in range(6_000):
            writer.writerow(row | {"x_ChargeId": f"scoped-charge-{index}", "BilledCost": "2.2", "EffectiveCost": "1.5"})
    projected = tmp_path / "projection.json"
    scope = ("tenant", "orders")
    with pytest.raises(ContractError, match="source checksum changed"):
        compile_focus_projection(binding, scope)
    binding["file_sha256"] = hashlib.sha256(raw_file.read_bytes()).hexdigest()
    result = compile_focus_projection(binding, scope)
    assert result["export_sha256"] == binding["file_sha256"]
    assert result["matched_rows"] == 6002
    assert result["billed_cost"] == "13210.00000" and result["effective_cost"] == "9006.00"
    projected.write_text(json.dumps(result))
    projected.chmod(0o600)
    staged = binding | {"format": result["format"], "file": str(projected),
                        "file_sha256": hashlib.sha256(projected.read_bytes()).hexdigest()}
    entry["focus_billing"] = [staged]
    other = entry | {"tenant_id": "another"}
    reader = OperationalReadModels([entry, other], clock=lambda: NOW)
    view = reader.read(*scope)["focus_billing"]["sources"][0]
    assert view["state"] == "observed" and view["matched_rows"] == 6002
    assert "private-" not in json.dumps(view) and "scoped-charge" not in json.dumps(view)
    assert reader.read("another", "orders")["focus_billing"]["sources"][0]["state"] == "unavailable"
    later = (NOW + timedelta(hours=2)).isoformat()
    entry["focus_billing"] = [staged | {"valid_until": later}]
    assert OperationalReadModels([entry], clock=lambda: NOW).read(*scope)["focus_billing"]["sources"][0]["state"] == "unavailable"


def test_focus_projection_publishes_only_a_complete_new_private_file(tmp_path, monkeypatch):
    from sova.service import focus_billing as billing

    target = tmp_path / "projection.json"
    with monkeypatch.context() as failing:
        def fail_before_publish(fd):
            raise OSError("fixture storage interrupted")

        failing.setattr(billing.os, "fsync", fail_before_publish)
        with pytest.raises(OSError, match="fixture storage interrupted"):
            billing.publish_projection(target, b"{}\n")
    assert list(tmp_path.iterdir()) == []

    billing.publish_projection(target, b"{}\n")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        billing.publish_projection(target, b"other")
    assert target.read_bytes() == b"{}\n"
    assert list(tmp_path.iterdir()) == [target]

    link = tmp_path / "linked.json"
    link.symlink_to(target)
    with pytest.raises(FileExistsError):
        billing.publish_projection(link, b"other")
    assert link.is_symlink() and target.read_bytes() == b"{}\n"


@pytest.mark.parametrize("provider,name", [("aws", "Amazon"), ("gcp", "Google Cloud"), ("azure", "Microsoft")])
def test_offline_focus_gzip_preserves_scope_and_the_exact_compressed_pin(focus_billing, tmp_path, provider, name):
    from gzip import compress
    from sova.service.focus_billing import compile_focus_projection

    entry, source = focus_billing
    scope = ("tenant", "orders")
    spec = source(provider, name, "USD")
    plain = compile_focus_projection(spec, scope)
    archive = tmp_path / "billing.csv.gz"
    archive.write_bytes(compress(Path(spec["file"]).read_bytes(), mtime=0))
    archive.chmod(0o600)
    zipped = spec | {"file": str(archive), "format": "focus-csv-gzip-v1",
                    "file_sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
    projection = compile_focus_projection(zipped, scope)
    assert projection == plain | {"export_sha256": zipped["file_sha256"]}
    projected = tmp_path / "safe-totals.json"
    projected.write_text(json.dumps(projection))
    projected.chmod(0o600)
    entry["focus_billing"] = [spec | {"format": "focus-projection-v1", "file": str(projected),
                                    "file_sha256": hashlib.sha256(projected.read_bytes()).hexdigest()}]
    view = OperationalReadModels([entry], clock=lambda: NOW).read(*scope)["focus_billing"]["sources"][0]
    assert view["state"] == "observed" and view["billed_cost"] == plain["billed_cost"]


@pytest.mark.parametrize("fault", ["wrong-pin", "truncated", "bad-checksum", "compressed-limit", "decoded-limit"])
def test_gzip_focus_never_projects_an_incomplete_or_unbounded_source(focus_billing, tmp_path, monkeypatch, fault):
    from gzip import compress
    from sova.service import focus_billing as billing

    _, source = focus_billing
    spec = source("aws", "Amazon", "USD")
    raw = Path(spec["file"]).read_bytes()
    data = compress(raw, mtime=0)
    if fault == "truncated":
        data = data[:-8]
    elif fault == "bad-checksum":
        data = data[:-8] + bytes([data[-8] ^ 1]) + data[-7:]
    elif fault == "compressed-limit":
        monkeypatch.setattr(billing, "_EXPORT_BYTES", len(data) - 1)
    elif fault == "decoded-limit":
        monkeypatch.setattr(billing, "_EXPORT_BYTES", len(raw) - 1)
    archive = tmp_path / "billing.csv.gz"
    archive.write_bytes(data)
    archive.chmod(0o600)
    checksum = "a" * 64 if fault == "wrong-pin" else hashlib.sha256(data).hexdigest()
    spec |= {"file": str(archive), "file_sha256": checksum, "format": "focus-csv-gzip-v1"}
    with pytest.raises(ContractError):
        billing.compile_focus_projection(spec, ("tenant", "orders"))


@pytest.mark.parametrize("fault", [None, "repeated-part", "repeated-charge", "missing-charge",
                                 "header-drift", "wrong-last-pin", "decoded-total", "row-total"])
def test_focus_bundle_validates_every_partition_before_issuing_totals(focus_billing, tmp_path, monkeypatch, fault):
    from gzip import compress
    from io import StringIO

    from sova.service import focus_billing as billing

    _, source = focus_billing
    spec = source("aws", "Amazon", "USD")
    with Path(spec["file"]).open(newline="") as stream:
        reader = csv.DictReader(stream)
        row = next(reader)
        header = reader.fieldnames

    def part(index, charge_id, columns, compressed=False):
        buffer = StringIO(newline="")
        writer = csv.DictWriter(buffer, columns)
        writer.writeheader()
        writer.writerow(row | {"x_ChargeId": charge_id})
        decoded = buffer.getvalue().encode()
        data = compress(decoded, mtime=0) if compressed else decoded
        file = tmp_path / f"part-{index}"
        file.write_bytes(data)
        file.chmod(0o600)
        return ({"file": str(file), "format": "focus-csv-gzip-v1" if compressed else "focus-csv-v1",
                 "file_sha256": hashlib.sha256(data).hexdigest()}, len(decoded))

    first, first_size = part(1, "charge-first", header)
    second, second_size = part(
        2, {"repeated-charge": "charge-first", "missing-charge": ""}.get(fault, "charge-second"),
        list(reversed(header)) if fault == "header-drift" else header, compressed=True,
    )
    if fault == "repeated-part":
        second = first
    elif fault == "wrong-last-pin":
        second["file_sha256"] = "f" * 64
    elif fault == "decoded-total":
        monkeypatch.setattr(billing, "_EXPORT_BYTES", first_size + second_size - 1)
    elif fault == "row-total":
        monkeypatch.setattr(billing, "_EXPORT_ROWS", 1)
    index = tmp_path / "delivery.json"
    index.write_text(json.dumps({"version": 1, "parts": [first, second]}))
    index.chmod(0o600)
    pin = hashlib.sha256(index.read_bytes()).hexdigest()
    spec |= {"file": str(index), "file_sha256": pin, "format": "focus-csv-bundle-v1"}
    if fault:
        with pytest.raises(ContractError):
            billing.compile_focus_projection(spec, ("tenant", "orders"))
    else:
        result = billing.compile_focus_projection(spec, ("tenant", "orders"))
        assert (result["export_sha256"], result["matched_rows"]) == (pin, 2)
        assert (result["billed_cost"], result["effective_cost"]) == ("24.40002", "10.00")


@pytest.mark.parametrize("problem", [None, "overlaps", "missing-interval", "changed-interval"])
def test_focus_charges_use_environment_and_complete_utc_intervals(focus_billing, tmp_path, problem):
    from sova.service.focus_billing import compile_focus_projection

    entry, source = focus_billing
    binding = source("aws", "Amazon Web Services", "USD")
    path = Path(binding["file"])
    with path.open(newline="") as csv_file:
        row = next(csv.DictReader(csv_file))
    start, end = "2026-11-19T13:00:00+00:00", "2026-11-19T14:00:00+00:00"
    row |= {"Tags": '{"app":"orders","tenant":"tenant","environment":"aws-test"}',
            "ChargePeriodStart": start, "ChargePeriodEnd": end}
    wrong_environment = row | {"Tags": '{"app":"orders","tenant":"tenant","environment":"aws-other"}',
                               "BilledCost": "9999"}
    before = row | {"ChargePeriodStart": "2026-11-19T12:00:00Z", "ChargePeriodEnd": start}
    after = row | {"ChargePeriodStart": end, "ChargePeriodEnd": "2026-11-19T15:00:00Z"}
    overlap = row | {"ChargePeriodStart": "2026-11-19T12:00:00Z"}
    with path.open("w", newline="") as csv_file:
        fields = [key for key in row if problem != "missing-interval" or key != "ChargePeriodStart"]
        writer = csv.DictWriter(csv_file, fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows([row, wrong_environment, before, after])
        if problem == "overlaps":
            writer.writerow(overlap)
    binding |= {"environment_id": "aws-test", "environment_tag": "environment",
                "charge_window": {"start": start, "end": end},
                "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    scope = ("tenant", "orders")
    if problem in {"overlaps", "missing-interval"}:
        with pytest.raises(ContractError):
            compile_focus_projection(binding, scope)
        entry["focus_billing"] = [binding]
        view = OperationalReadModels([entry], clock=lambda: NOW).read(*scope)["focus_billing"]["sources"][0]
        assert view["state"] == "unavailable" and "billed_cost" not in view
        return
    projection = compile_focus_projection(binding, scope)
    assert (projection["matched_rows"], projection["billed_cost"], projection["effective_cost"]) == (1, "12.20001", "5.00")
    projected = tmp_path / "scoped-cost.json"
    projected.write_text(json.dumps(projection))
    projected.chmod(0o600)
    binding |= {"format": projection["format"], "file": str(projected),
                "file_sha256": hashlib.sha256(projected.read_bytes()).hexdigest()}
    if problem == "changed-interval":
        binding["charge_window"] = {"start": "2026-11-19T13:01:00+00:00", "end": end}
    entry["focus_billing"] = [binding]
    view = OperationalReadModels([entry], clock=lambda: NOW).read(*scope)["focus_billing"]["sources"][0]
    if problem == "changed-interval":
        assert view["state"] == "unavailable" and "billed_cost" not in view
    else:
        assert (view["state"], view["billed_cost"], view["charge_window"]) == ("observed", "12.20001", binding["charge_window"])


@pytest.mark.parametrize("problem", ["file-changed", "currency", "malformed-tag", "duplicate-tag",
                                      "duplicate-charge", "nan", "expired", "no-match"])
def test_focus_withholds_unverifiable_or_expired_amounts(focus_billing, problem):
    entry, source = focus_billing
    changes = {"currency": {"BillingCurrency": "JPY"}, "malformed-tag": {"Tags": "[{}]"},
               "duplicate-tag": {"Tags": '{"tenant":"other","tenant":"tenant","app":"orders"}'},
               "duplicate-charge": {"x_ChargeId": "private-charge-two"}, "nan": {"BilledCost": "NaN"}}
    binding = source("azure", "Microsoft", "USD", changes.get(problem))
    entry["focus_billing"] = [binding]
    if problem == "file-changed":
        binding["file_sha256"] = "a" * 64
    if problem == "no-match":
        binding["sub_account_id"] = "unregistered-sub-account"
    read_at = NOW + timedelta(hours=1) if problem == "expired" else NOW
    result = OperationalReadModels([entry], clock=lambda: read_at).read("tenant", "orders")["focus_billing"]["sources"][0]
    assert result["state"] == ("expired" if problem == "expired" else "unavailable")
    assert "billed_cost" not in result and "effective_cost" not in result
    if problem != "expired":
        assert result["reason"] == ("no_matching_charge_rows" if problem == "no-match" else "unverified_billing_extract")


def test_malformed_billing_documents_do_not_mask_another_environment(focus_billing, tmp_path):
    entry, source = focus_billing
    malformed = source("aws", "Amazon Web Services", "USD", {"Tags": "[1]"})
    invalid_projection = tmp_path / "bad-projection.json"
    invalid_projection.write_text('[{"malformed": true}]')
    invalid_projection.chmod(0o600)
    azure = source("azure", "Microsoft", "USD") | {
        "format": "focus-projection-v1", "file": str(invalid_projection),
        "file_sha256": hashlib.sha256(invalid_projection.read_bytes()).hexdigest(),
    }
    entry["focus_billing"] = [malformed, azure, source("gcp", "Google Cloud", "USD")]

    sources = OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")["focus_billing"]["sources"]
    assert [result["state"] for result in sources] == ["unavailable", "unavailable", "observed"]
    assert all(result["reason"] == "unverified_billing_extract" for result in sources[:2])
    assert sources[2]["billed_cost"] == "10.00000"


@pytest.mark.parametrize(
    "change",
    [
        {"tenant_id": "other"},
        {"passed": False},
        {"application_id": "other"},
        {"gateway_source_sha256": "b" * 64},
        {"slo_qualified": True},
        {"application_server_instrumented": True},
        {"actual_http_receipts": []},
        {
            "actual_http_receipts": [
                dict(
                    side="source",
                    status=True,
                    duration_ms=1,
                    verified_application_https=True,
                )
            ]
        },
        {
            "actual_http_receipts": [
                dict(
                    side="source",
                    status=200,
                    duration_ms=float("inf"),
                    verified_application_https=True,
                )
            ]
        },
        {"completed_at": (NOW + timedelta(seconds=1)).isoformat()},
        {"valid_until": (NOW + timedelta(minutes=6)).isoformat()},
    ],
)
def test_invalid_measurement_never_becomes_fresh(tmp_path, change):
    path, data, entry = fixture(tmp_path)
    data.update(change)
    path.write_text(json.dumps(data))
    assert (
        OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")[
            "health"
        ]["state"]
        == "unavailable"
    )


@pytest.mark.parametrize(
    "kind", ["missing", "symlink", "public", "malformed", "duplicate"]
)
def test_unreadable_private_file_is_unknown(tmp_path, kind):
    path, data, entry = fixture(tmp_path)
    if kind == "missing":
        path.unlink()
    if kind == "symlink":
        target = tmp_path / "target"
        path.rename(target)
        path.symlink_to(target)
    if kind == "public":
        path.chmod(0o644)
    if kind == "malformed":
        path.write_text("[]")
    if kind == "duplicate":
        path.write_text('{"tenant_id":"tenant","tenant_id":"other"}')
    assert (
        OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")[
            "health"
        ]["state"]
        == "unavailable"
    )


def test_duplicate_operator_binding_refused(tmp_path):
    _, _, entry = fixture(tmp_path)
    with pytest.raises(ContractError):
        OperationalReadModels([entry, entry])


@pytest.mark.parametrize(
    "amount,estimated,available",
    [("0", True, True), ("NaN", False, True), ("1", False, False)],
)
def test_cost_refuses_unverified_zero_nonfinite_or_inconsistent(
    tmp_path, amount, estimated, available
):
    path, _, entry = fixture(tmp_path)
    path.write_text(
        json.dumps(
            dict(
                account_id="265233844540",
                run_id="b0be270e62",
                complete_tco=False,
                comparison_authorized=False,
                available=available,
                amount=amount,
                currency="USD",
                estimated=estimated,
                observed_at=NOW.isoformat(),
                reason=None,
            )
        )
    )
    entry["health"] = None
    entry["cost"] = dict(file=str(path), account_id="265233844540", run_id="b0be270e62")
    assert (
        OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")[
            "cost"
        ]["state"]
        == "unavailable"
    )


def test_authentication_role_app_guard_before_reader():
    calls = []
    plane = ControlPlane(lambda: None, settings=None, clock=lambda: NOW)
    plane._registrations = lambda tenant: SimpleNamespace(
        current=lambda kind, app: object() if app == "orders" else None
    )
    reader = SimpleNamespace(
        read=lambda *scope: calls.append(scope) or {"authorizes_execution": False}
    )
    roleless = Principal("who", "tenant", frozenset())
    with pytest.raises(Forbidden):
        plane.operational_observations(roleless, "orders", reader)
    auditor = Principal("who", "tenant", frozenset({Role.AUDITOR}))
    with pytest.raises(NotFound):
        plane.operational_observations(auditor, "missing", reader)
    assert not calls
    client = TestClient(create_app(plane, lambda _: auditor, operational_reads=reader))
    assert (
        client.get(
            "/v1/tenants/other/applications/orders/operational-observations"
        ).status_code
        == 403
    )
    assert not calls
    assert (
        client.get(
            "/v1/tenants/tenant/applications/orders/operational-observations"
        ).status_code
        == 200
    )
    assert calls == [("tenant", "orders")]


@pytest.mark.parametrize(
    "available,amount,currency,estimated,reason",
    [
        (False, None, None, True, "estimated_zero_not_verified"),
        (True, "0.27", "USD", True, None),
        (True, "0", "USD", False, None),
    ],
)
def test_bounded_billing_keeps_unknown_and_verified_amounts_separate(
    tmp_path, available, amount, currency, estimated, reason
):
    path, _, entry = fixture(tmp_path)
    path.write_text(
        json.dumps(
            dict(
                account_id="265233844540",
                run_id="b0be270e62",
                complete_tco=False,
                comparison_authorized=False,
                available=available,
                amount=amount,
                currency=currency,
                estimated=estimated,
                observed_at=NOW.isoformat(),
                reason=reason,
            )
        )
    )
    entry["health"] = None
    entry["cost"] = dict(file=str(path), account_id="265233844540", run_id="b0be270e62")
    result = OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")[
        "cost"
    ]
    assert result["state"] == "fresh"
    assert (result["available"], result["amount"]) == (available, amount)
    assert result["complete_tco"] is False and result["comparison_authorized"] is False


def direct_cloud(tmp_path):
    _, _, entry = fixture(tmp_path)
    monitoring, pricing = (tmp_path / name for name in ("monitoring.json", "pricing.json"))
    entry["cross_cloud"] = {"run_id": "run-1", "monitoring_file": str(monitoring), "pricing_file": str(pricing)}
    metrics = {
        "version": 1, "tenant_id": "tenant", "application_id": "orders", "run_id": "run-1",
        "observed_at": NOW.isoformat(), "method": "otel_client_sdk", "workload_digest": "a" * 64,
        "unreconciled_attempts": 0, "write_windows_ms": {"forward": 13200},
        "windows": [{"provider": "aws", "kind": "health", "phase": "baseline", "attempts": 12,
                     "responses": 11, "http_5xx": 1, "transport_failures": 1, "response_p95_ms": 31.5}],
    }
    rates = {
        "version": 1, "observed_at": NOW.isoformat(), "kind": "public_vm_hourly_rates", "currency": "USD",
        "rates": [{"provider": "aws", "region": "ap-northeast-2", "machine": "t3.small", "hourly_usd": "0.026",
                   "source_url": "https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/price-changes.html",
                   "source_sha256": "a" * 64}],
    }
    for path, records in ((monitoring, metrics), (pricing, rates)):
        path.write_text(json.dumps(records))
        path.chmod(0o600)
    return entry, monitoring, metrics, pricing, rates


def test_cloud_health_and_compute_pricing_project_independently(tmp_path):
    entry, *_ = direct_cloud(tmp_path)
    reader = OperationalReadModels([entry], clock=lambda: NOW + timedelta(minutes=6))
    projected = reader.read("tenant", "orders")
    frame = projected["cross_cloud"]
    assert frame["monitoring"]["state"] == "historical"
    assert frame["monitoring"]["windows"][0]["transport_failures"] == 1
    assert frame["public_compute"]["state"] == "fresh"
    assert frame["public_compute"]["rates"][0]["compute_730h_usd"] == "18.980"
    assert frame["public_compute"]["missing_providers"] == ["gcp"]
    assert frame["public_compute"]["complete_tco"] is False
    assert projected["authorizes_execution"] is False
    assert str(tmp_path) not in json.dumps(projected)
    assert "cross_cloud" not in reader.read("other", "orders")
    assert "cross_cloud" not in reader.read("tenant", "other")


@pytest.mark.parametrize("invalid", [None, "future_row", "incorrect_bundle_time"])
def test_public_rate_recency_is_bound_to_each_capture(tmp_path, invalid):
    entry, _, _, path, rates = direct_cloud(tmp_path)
    old = NOW - timedelta(days=1)
    region, machine, url = RATE_PROFILES["azure"]
    rates.update(version=2, observed_at=old.isoformat())
    rates["rates"][0]["observed_at"] = NOW.isoformat()
    rates["rates"].append({"provider": "azure", "region": region, "machine": machine,
                          "source_url": url, "hourly_usd": "0.106", "source_sha256": "b" * 64,
                          "observed_at": old.isoformat()})
    if invalid == "future_row":
        rates["rates"][0]["observed_at"] = (NOW + timedelta(microseconds=1)).isoformat()
    if invalid == "incorrect_bundle_time":
        rates["observed_at"] = NOW.isoformat()
    path.write_text(json.dumps(rates))
    result = OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")["cross_cloud"]
    assert result["monitoring"]["state"] == "fresh"
    frame = result["public_compute"]
    if invalid:
        assert frame["state"] == "unavailable" and "rates" not in frame
    else:
        assert frame["state"] == "historical"
        aws, azure = frame["rates"]
        assert aws["freshness"]["state"] == "fresh" and aws["freshness"]["observed_at"] == NOW.isoformat()
        assert azure["freshness"]["state"] == "historical" and azure["freshness"]["valid_until"] == NOW.isoformat()


@pytest.mark.parametrize("invalid", ["foreign_run", "incomplete", "fabricated_counts", "secret", "future"])
def test_bad_cloud_sample_does_not_hide_public_price(tmp_path, invalid):
    entry, path, value, *_ = direct_cloud(tmp_path)
    if invalid == "foreign_run":
        value["run_id"] = "another-run"
    elif invalid == "incomplete":
        value["unreconciled_attempts"] = 1
    elif invalid == "fabricated_counts":
        value["windows"][0]["responses"] = 12
    elif invalid == "secret":
        value["windows"][0]["extra"] = "secret"
    else:
        value["observed_at"] = (NOW + timedelta(seconds=1)).isoformat()
    path.write_text(json.dumps(value))
    frame = OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")["cross_cloud"]
    assert frame["monitoring"]["state"] == "unavailable"
    assert frame["public_compute"]["state"] == "fresh"


@pytest.mark.parametrize("bad", [{"hourly_usd": "0.0"}, {"source_url": "https://bad.invalid"},
                                  {"region": "wrong"}, {"hourly_usd": "NaN"}])
def test_bad_price_leaves_monitoring_available(tmp_path, bad):
    entry, _, _, path, value = direct_cloud(tmp_path)
    value["rates"][0].update(bad)
    path.write_text(json.dumps(value))
    frame = OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")["cross_cloud"]
    assert frame["public_compute"]["state"] == "unavailable"
    assert frame["monitoring"]["state"] == "fresh"


def test_registered_destination_capability_observation_is_scoped_and_expires(tmp_path):
    from sova.service.destination_capabilities import CHECKS

    path = tmp_path / "destination-capability-trial.json"
    body = dict(
        version=1, tenant_id="tenant", application_id="orders", run_id="parity-run",
        observed_at=NOW.isoformat(), scope="synthetic_managed_secret",
        providers={provider: dict.fromkeys(CHECKS, "verified") for provider in ("aws", "gcp")},
        cleanup_verified=True,
    )
    entry = dict(
        tenant_id="tenant", application_id="orders", health=None, cost=None,
        destination_capabilities={"file": str(path), "run_id": "parity-run"},
    )

    def read(**changes):
        path.write_text(json.dumps({**body, **changes}))
        path.chmod(0o600)
        return OperationalReadModels([entry], clock=lambda: NOW).read("tenant", "orders")

    frame = read()["destination_capabilities"]
    assert frame["state"] == "fresh" and frame["cleanup_verified"]
    assert frame["authorizes_execution"] is False
    assert str(path) not in json.dumps(frame)
    models = OperationalReadModels([entry], clock=lambda: NOW + timedelta(hours=1))
    assert models.read("tenant", "orders")["destination_capabilities"]["state"] == "historical"
    assert "destination_capabilities" not in models.read("tenant", "other")
    assert "destination_capabilities" not in models.read("other", "orders")
    for invalid in (
        {"application_id": "other"}, {"run_id": "wrong-trial"},
        {"providers": {"gcp": dict.fromkeys(CHECKS, "verified")}},
        {"providers": {"aws": {}, "gcp": {}}},
        {"cleanup_verified": 1}, {"secret_value": "not-for-display"},
        {"observed_at": (NOW + timedelta(seconds=1)).isoformat()},
    ):
        assert read(**invalid)["destination_capabilities"]["state"] == "unavailable"
    assert read(cleanup_verified=False)["destination_capabilities"]["cleanup_verified"] is False
    with pytest.raises(ContractError):
        OperationalReadModels([{**entry, "destination_capabilities": {"file": "relative.json", "run_id": "parity-run"}}])
