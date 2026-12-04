"""Private app-scoped projection of direct-cloud samples and public VM rates."""

from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
import math
import re

from sova.domain.contracts import ContractError, digest, utc
from sova.domain.costs import CostItem

PROFILES = {
    "aws": ("ap-northeast-2", "t3.small", "https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/price-changes.html"),
    "gcp": ("asia-northeast3", "e2-small", "https://cloud.google.com/products/compute/pricing/general-purpose#e2-shared-core-machine-types"),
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


def _frame(raw, record_digest, now, ttl):
    observed = utc(datetime.fromisoformat(raw["observed_at"]))
    if observed > now:
        raise ContractError("Future observation")
    until = observed + ttl
    return {"state": "fresh" if now < until else "historical", "observed_at": observed.isoformat(),
            "valid_until": until.isoformat(), "record_sha256": record_digest}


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
    if raw["kind"] != "public_vm_hourly_rates" or raw["currency"] != "USD":
        raise ContractError("Expected USD public compute rates")
    if type(raw["rates"]) is not list or len(raw["rates"]) > len(PROFILES):
        raise ContractError("Bounded provider rate list required")
    found = {}
    for row in raw["rates"]:
        _keys(row, "provider region machine hourly_usd source_url source_sha256")
        provider = row["provider"]
        if provider not in PROFILES or provider in found or (
            row["region"], row["machine"], row["source_url"]
        ) != PROFILES[provider]:
            raise ContractError("Unrecognized direct-cloud rate profile")
        price = row["hourly_usd"]
        if type(price) is not str or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,12}", price):
            raise ContractError("Exact decimal USD rate required")
        item = CostItem("compute", Decimal(price), "USD", row["source_url"], row["source_sha256"])
        if not item.amount:
            raise ContractError("A missing public rate is not zero")
        found[provider] = {**row, "compute_730h_usd": format(item.amount * HOURS, "f")}
    return {"currency": "USD", "hours": HOURS, "rates": list(found.values()),
            "missing_providers": sorted(PROFILES.keys() - found.keys()), "complete_tco": False}


def read_cross_cloud(spec, scope, now, load):
    frames = {}
    for kind, path, ttl in (("monitoring", spec["monitoring_file"], timedelta(minutes=5)),
                            ("public_compute", spec["pricing_file"], timedelta(hours=24))):
        if path is None:
            frames[kind] = {"state": "unavailable", "reason": "collector_not_configured"}
            continue
        try:
            raw, record_digest = load(path)
            if type(raw["version"]) is not int or raw["version"] != 1:
                raise ContractError("Unsupported direct-cloud record")
            body = _monitoring(raw, scope, spec["run_id"]) if kind == "monitoring" else _rates(raw)
            frames[kind] = {**_frame(raw, record_digest, now, ttl), **body}
        except (OSError, ContractError, KeyError, TypeError, ValueError, OverflowError, InvalidOperation):
            frames[kind] = {"state": "unavailable", "reason": "collector_record_invalid_or_unreadable"}
    return frames
