"""Private app-scoped projection of direct-cloud samples and public VM rates."""

from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation
import math
import re

from sova.domain.contracts import ContractError, digest, utc
from sova.domain.costs import CostItem
from sova.service.direct_cloud_status import project_status

PROFILES = {
    "aws": ("ap-northeast-2", "t3.small", "https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/price-changes.html"),
    "gcp": ("asia-northeast3", "e2-small", "https://cloud.google.com/products/compute/pricing/general-purpose#e2-shared-core-machine-types"),
}
RATE_PROFILES = PROFILES | {
    "azure": ("koreacentral", "Standard_D2as_v5", "https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices"),
}
PHASES = ("before", "after_cutover", "after_failback")
HOURS = 730


def _keys(value, fields):
    if type(value) is not dict or set(value) != set(fields.split()):
        raise ContractError("Unexpected direct-cloud observation fields")


def _measure(value, maximum):
    if type(value) not in (float, int) or not math.isfinite(value) or not 0 <= value <= maximum:
        raise ContractError("Invalid observation measurement")
    return value


def _freshness(observed_at, now, ttl):
    observed = utc(datetime.fromisoformat(observed_at))
    if observed > now:
        raise ContractError("Future observation")
    until = observed + ttl
    return {"state": "fresh" if now < until else "historical", "observed_at": observed.isoformat(),
            "valid_until": until.isoformat()}


def _frame(raw, record_digest, now, ttl):
    return {**_freshness(raw["observed_at"], now, ttl), "record_sha256": record_digest}


def _monitoring(raw, scope, run_id):
    _keys(raw, "version tenant_id application_id run_id observed_at method workload_digest unreconciled_attempts windows write_windows_ms")
    if ((raw["tenant_id"], raw["application_id"], raw["run_id"]) != (*scope, run_id)
            or raw["method"] != "otel_client_sdk"
            or type(raw["unreconciled_attempts"]) is not int or raw["unreconciled_attempts"] != 0):
        raise ContractError("Invalid direct-cloud observation binding or incomplete span count")
    digest(raw["workload_digest"])
    windows = raw["windows"]
    if type(windows) is not list or not 1 <= len(windows) <= 8:
        raise ContractError("Expected bounded observation windows")
    seen = set()
    for row in windows:
        _keys(row, "provider kind phase attempts responses http_5xx transport_failures response_p95_ms")
        provider, kind, phase = row["provider"], row["kind"], row["phase"]
        if (provider not in PROFILES or not (
            (kind == "health" and phase == "baseline") or (kind == "orders" and phase in PHASES)
        ) or (provider, kind, phase) in seen):
            raise ContractError("Invalid or duplicate direct-cloud measurement window")
        seen.add((provider, kind, phase))
        attempts, responses, failed, transport = (row[k] for k in ("attempts", "responses", "http_5xx", "transport_failures"))
        if (any(type(n) is not int or not 0 <= n <= 64 for n in (attempts, responses, failed, transport))
                or not attempts or attempts != responses + transport or failed > responses):
            raise ContractError("Sample count reconciliation failed")
        if responses:
            _measure(row["response_p95_ms"], 60_000)
        elif row["response_p95_ms"] is not None:
            raise ContractError("Latency without an HTTP response")
    if sum(row["attempts"] for row in windows) > 64:
        raise ContractError("Total sample bound exceeded")
    pauses = raw["write_windows_ms"]
    if type(pauses) is not dict or not pauses.keys() <= {"forward", "failback"}:
        raise ContractError("Invalid write window")
    return {"method": "otel_client_sdk", "windows": windows,
            "write_windows_ms": {key: _measure(value, 3_600_000) for key, value in pauses.items()}}


def _rates(raw):
    _keys(raw, "version observed_at kind currency rates")
    if (type(raw["version"]) is not int or raw["version"] not in (1, 2)
            or raw["kind"] != "public_vm_hourly_rates" or raw["currency"] != "USD"):
        raise ContractError("Expected USD public compute rates")
    if type(raw["rates"]) is not list or not 1 <= len(raw["rates"]) <= len(RATE_PROFILES):
        raise ContractError("Bounded provider rate list required")
    found, observed = {}, []
    fields = "provider region machine hourly_usd source_url source_sha256"
    if raw["version"] == 2:
        fields += " observed_at"
    for row in raw["rates"]:
        _keys(row, fields)
        provider = row["provider"]
        if provider not in RATE_PROFILES or provider in found or (
            row["region"], row["machine"], row["source_url"]
        ) != RATE_PROFILES[provider]:
            raise ContractError("Unrecognized direct-cloud rate profile")
        price = row["hourly_usd"]
        if type(price) is not str or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,12}", price):
            raise ContractError("Exact decimal USD rate required")
        item = CostItem("compute", Decimal(price), "USD", row["source_url"], row["source_sha256"])
        if not item.amount:
            raise ContractError("A missing public rate is not zero")
        if raw["version"] == 2:
            observed.append(utc(datetime.fromisoformat(row["observed_at"])))
        found[provider] = {**row, "compute_730h_usd": format(item.amount * HOURS, "f")}
    if observed and min(observed) != utc(datetime.fromisoformat(raw["observed_at"])):
        raise ContractError("Public rate bundle must preserve its oldest capture time")
    expected = RATE_PROFILES if "azure" in found else PROFILES
    return {"currency": "USD", "hours": HOURS, "rates": list(found.values()),
            "missing_providers": sorted(expected.keys() - found.keys()), "complete_tco": False}


def _billing(raw, scope, run_id):
    _keys(raw, "version tenant_id application_id run_id observed_at start end_exclusive providers")
    if (raw["tenant_id"], raw["application_id"], raw["run_id"]) != (*scope, run_id):
        raise ContractError("Billing observation scope differs")
    first, last = (date.fromisoformat(raw[name]) for name in ("start", "end_exclusive"))
    if not 1 <= (last - first).days <= 7 or last > utc(datetime.fromisoformat(raw["observed_at"])).date() + timedelta(days=1):
        raise ContractError("Expected a bounded billing interval")

    _keys(raw["providers"], "aws gcp")
    sources = {"aws": "aws_cost_explorer", "gcp": "gcp_bigquery_export"}
    reasons = {
        "aws": {"allocation_tag_not_active", "billing_data_unavailable", "billing_interval_incomplete",
                "estimated_zero_not_verified", "billing_query_unavailable"},
        "gcp": {"no_visible_export_dataset", "export_binding_required", "export_visibility_unavailable",
                "export_no_matching_rows", "export_currency_or_scope_unverified", "estimated_zero_not_verified"},
    }
    rows = {}
    for provider, source in sources.items():
        row = raw["providers"][provider]
        _keys(row, "source status amount currency reason")
        status, amount, currency, reason = (row[key] for key in ("status", "amount", "currency", "reason"))
        if row["source"] != source:
            raise ContractError("Billing source does not match its environment")
        if status == "unavailable":
            if amount is not None or currency is not None or reason not in reasons[provider]:
                raise ContractError("Unavailable billing amount must remain unknown")
        elif status == "provisional" or (provider == "aws" and status == "reported"):
            if (reason is not None or currency != "USD" or type(amount) is not str
                    or not re.fullmatch(r"-?[0-9]{1,19}(?:\.[0-9]{1,18})?", amount)
                    or abs(Decimal(amount)) > Decimal("1e18")
                    or (status == "provisional" and Decimal(amount) == 0)):
                raise ContractError("Invalid attributable billing amount")
        else:
            raise ContractError("Unknown billing availability")
        rows[provider] = row
    return {"start": first.isoformat(), "end_exclusive": last.isoformat(), "providers": rows,
            "complete_tco": False}


def read_cross_cloud(spec, scope, now, load):
    frames = {}
    readers = {
        "monitoring": (spec["monitoring_file"], timedelta(minutes=5),
                       lambda raw: _monitoring(raw, scope, spec["run_id"])),
        "public_compute": (spec["pricing_file"], timedelta(hours=24), _rates),
    }
    if "billing_file" in spec:
        readers["billing"] = (spec["billing_file"], timedelta(hours=24),
                              lambda raw: _billing(raw, scope, spec["run_id"]))
    for kind, (path, ttl, reader) in readers.items():
        frames[kind] = {"state": "unavailable", "reason": "collector_not_configured"}
        if path is not None:
            try:
                raw, record_digest = load(path)
                versions = (1, 2) if kind == "public_compute" else (1,)
                if type(raw["version"]) is not int or raw["version"] not in versions:
                    raise ContractError("Unsupported direct-cloud record")
                body = reader(raw)
                if kind == "public_compute" and raw["version"] == 2:
                    for rate in body["rates"]:
                        rate["freshness"] = _freshness(rate.pop("observed_at"), now, ttl)
                frames[kind] = {**_frame(raw, record_digest, now, ttl), **body}
            except (OSError, ContractError, KeyError, TypeError, ValueError, OverflowError, InvalidOperation):
                frames[kind] = {"state": "unavailable", "reason": "collector_record_invalid_or_unreadable"}

    periodic = spec.get("periodic")
    if periodic is not None:
        try:
            raw, record_digest = load(periodic["file"])
            frames["periodic"] = {**project_status(raw, scope, spec["run_id"], periodic["profile_sha256"], now),
                                  "record_sha256": record_digest}
        except (OSError, ContractError, KeyError, TypeError, ValueError, OverflowError):
            frames["periodic"] = {"state": "unavailable", "reason": "collector_record_invalid_or_unreadable"}
    return frames
