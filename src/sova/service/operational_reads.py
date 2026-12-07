"""Read-only operator-bound measurements; never handoff admission evidence.

No request-selected file, URL, AWS account, run or credential. Configuration
and measurements are private operator files. Typed projections are scoped to
one registered application. Expired samples remain historical; malformed or
missing records are UNKNOWN. These records never satisfy execution gates.
"""

from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
import hashlib
import math
from pathlib import Path

from psycopg import Error as PostgresError

from sova.adapters.kubernetes.https import private_text
from sova.adapters.postgres_workload_telemetry import PostgresWorkloadTelemetry
from sova.domain.contracts import ContractError, ResourceScope, digest, identifier, utc
from sova.domain.json_documents import json_document
from sova.service.destination_capabilities import (
    check_capability_registration,
    read_destination_capabilities,
)
from sova.service.direct_cloud_reads import read_cross_cloud
from sova.service.cost_comparison import check_cost_comparison_registration, read_cost_comparison
from sova.service.focus_billing import check_focus_billing_registration, read_focus_billing
from sova.service.onprem_cost import read_onprem_cost
from sova.service.program_observation import check_program_observation_registration
from sova.service.prometheus_samples import check_metrics_backend, read_prometheus_samples


class OperationalReadModels:
    def __init__(self, entries, *, clock=lambda: datetime.now(UTC), connect_telemetry=None):
        if (
            type(entries) is not list
            or not 1 <= len(entries) <= 128
            or not callable(clock)
        ):
            raise ContractError("Bounded operator read-model registrations required")
        self.entries, self.clock = {}, clock
        self.connect_telemetry = connect_telemetry
        self.telemetry = {}
        for row in entries:
            required = {"tenant_id", "application_id", "health", "cost"}
            if type(row) is not dict or set(row) - {"cross_cloud", "destination_capabilities", "onprem_tco",
                                                    "cost_comparison", "workload_health", "migration_program",
                                                    "prometheus_backend", "focus_billing"} != required:
                raise ContractError("Exact read-model registration fields required")
            key = tuple(identifier(row[k], k) for k in ("tenant_id", "application_id"))
            if key in self.entries:
                raise ContractError("Duplicate application read-model registration")
            for kind, fields in (
                ("health", {"file", "producer_sha256"}),
                ("cost", {"file", "account_id", "run_id"}),
            ):
                spec = row[kind]
                if spec is None:
                    continue
                if (
                    type(spec) is not dict
                    or set(spec) != fields
                    or type(spec["file"]) is not str
                    or not Path(spec["file"]).is_absolute()
                ):
                    raise ContractError(
                        "Exact operator-selected observation binding required"
                    )
                if kind == "health":
                    digest(spec["producer_sha256"])
                else:
                    if (
                        type(spec["account_id"]) is not str
                        or len(spec["account_id"]) != 12
                        or not spec["account_id"].isascii()
                        or not spec["account_id"].isdigit()
                    ):
                        raise ContractError("Registered cost account required")
                    identifier(spec["run_id"])
            cross_cloud = row.get("cross_cloud")
            if cross_cloud is not None:
                if type(cross_cloud) is not dict or set(cross_cloud) - {"periodic", "billing_file"} != {
                    "run_id", "monitoring_file", "pricing_file"
                }:
                    raise ContractError("Exact direct-cloud registration required")
                identifier(cross_cloud["run_id"])
                for field in ("monitoring_file", "pricing_file", "billing_file"):
                    path = cross_cloud.get(field)
                    if path is not None and (type(path) is not str or not Path(path).is_absolute()):
                        raise ContractError("Operator-selected direct-cloud path required")
                if "periodic" in cross_cloud:
                    periodic = cross_cloud["periodic"]
                    if (type(periodic) is not dict or set(periodic) != {"file", "profile_sha256"}
                            or type(periodic["file"]) is not str or not Path(periodic["file"]).is_absolute()):
                        raise ContractError("Operator-selected registered periodic observation required")
                    digest(periodic["profile_sha256"])
            capabilities = row.get("destination_capabilities")
            if capabilities is not None:
                check_capability_registration(capabilities)
                if type(capabilities["file"]) is not str or not Path(capabilities["file"]).is_absolute():
                    raise ContractError("Operator-selected capability path required")
            onprem = row.get("onprem_tco")
            if onprem is not None:
                if (type(onprem) is not dict or set(onprem) != {"file", "environment_id"}
                        or type(onprem["file"]) is not str or not Path(onprem["file"]).is_absolute()):
                    raise ContractError("Operator-selected on-prem cost source required")
                identifier(onprem["environment_id"])
            if row.get("cost_comparison") is not None:
                check_cost_comparison_registration(row["cost_comparison"])
            if row.get("focus_billing") is not None:
                check_focus_billing_registration(row["focus_billing"])
            if row.get("workload_health") is not None:
                self.telemetry[key] = self._health_bindings(key, row["workload_health"])
            if row.get("migration_program") is not None:
                check_program_observation_registration(row["migration_program"])
            if row.get("prometheus_backend") is not None:
                if key not in self.telemetry:
                    raise ContractError("Prometheus requires explicitly registered workloads")
                check_metrics_backend(row["prometheus_backend"])
            self.entries[key] = row

    @staticmethod
    def _health_bindings(key, specs):
        if type(specs) is not list or not 1 <= len(specs) <= 16:
            raise ContractError("Bounded workload health bindings required")
        bindings = {}
        for spec in specs:
            if type(spec) is not dict or set(spec) != {"environment_id", "resource_id", "deployment_digest", "valid_until"}:
                raise ContractError("Exact workload health binding required")
            scope = ResourceScope(*key, spec["environment_id"], spec["resource_id"])
            if scope in bindings:
                raise ContractError("Only one current telemetry deployment is allowed per workload")
            if type(spec["valid_until"]) is not str:
                raise ContractError("Workload health binding deadline required")
            deadline = utc(datetime.fromisoformat(spec["valid_until"]))
            digest(spec["deployment_digest"])
            bindings[scope] = (spec["deployment_digest"], deadline)
        return bindings

    def _read_workload_health(self, key, now):
        bindings = self.telemetry[key]
        active = {scope: revision for scope, (revision, cutoff) in bindings.items() if now < cutoff}
        windows = {}
        if active and self.connect_telemetry is not None:
            repository = PostgresWorkloadTelemetry(self.connect_telemetry, tenant_id=key[0])
            try:
                windows = repository.recent_health_many(active, now=now)
            except (PostgresError, OSError, ContractError):
                pass
        report = []
        for scope, (revision, cutoff) in bindings.items():
            row = {"environment_id": scope.environment_id, "resource_id": scope.resource_id,
                   "deployment_digest": revision, "valid_until": cutoff.isoformat(),
                   "status": "unavailable", "window_seconds": 300, "truncated": False, "events": []}
            if now >= cutoff:
                row["status"] = "expired"
            elif scope in windows:
                recent = windows[scope]
                events = recent["events"]
                row.update(window_seconds=recent["window_seconds"], truncated=recent["truncated"], events=events,
                           status=("observed" if events else "empty"))
            report.append(row)
        return {"authorizes_execution": False, "workloads": report}

    @classmethod
    def from_file(cls, path, **kwargs):
        value = json_document(private_text(path, limit=65536), 65536)
        if (
            type(value) is not dict
            or set(value) != {"version", "applications"}
            or type(value["version"]) is not int
            or value["version"] != 1
        ):
            raise ContractError("Read-model configuration version 1 required")
        return cls(value["applications"], **kwargs)

    @staticmethod
    def _load(path):
        raw = private_text(path, limit=1048576)
        return json_document(raw, 1048576), hashlib.sha256(raw.encode()).hexdigest()

    def program_registration(self, tenant, application):
        return self.entries.get((identifier(tenant), identifier(application)), {}).get("migration_program")

    def cost_placement_registration(self, tenant, application):
        estimate = self.entries.get((tenant, application), {}).get("cost_comparison")
        return estimate if estimate is not None and "qualification" in estimate else None

    def workload_health(self, tenant, application, now):
        key = tenant, application
        return self._read_workload_health(key, now) if key in self.telemetry else {}

    def read(self, tenant, application):
        key = (identifier(tenant), identifier(application))
        now = utc(self.clock())
        out = {
            "version": 1,
            "tenant_id": tenant,
            "application_id": application,
            "read_at": now.isoformat(),
            "observational_only": True,
            "authorizes_execution": False,
        }
        entry = self.entries.get(key)
        for kind in ("health", "cost"):
            spec = entry[kind] if entry else None
            if spec is None:
                out[kind] = {
                    "state": "unavailable",
                    "reason": "collector_not_configured",
                }
                continue
            try:
                raw, digest = self._load(spec["file"])
                observed = utc(
                    datetime.fromisoformat(
                        raw["completed_at"] if kind == "health" else raw["observed_at"]
                    )
                )
                until = (
                    utc(datetime.fromisoformat(raw["valid_until"]))
                    if kind == "health"
                    else observed + timedelta(minutes=5)
                )
                if (
                    not observed <= now
                    or not observed < until
                    or until - observed > timedelta(minutes=5)
                ):
                    raise ContractError("Invalid bounded measurement interval")
                frame = {
                    "state": "fresh" if now < until else "historical",
                    "observed_at": observed.isoformat(),
                    "valid_until": until.isoformat(),
                    "record_sha256": digest,
                }
                if kind == "health":
                    if (
                        raw.get("passed") is not True
                        or (
                            raw["tenant_id"],
                            raw["application_id"],
                            raw["gateway_source_sha256"],
                        )
                        != (tenant, application, spec["producer_sha256"])
                        or raw["application_server_instrumented"] is not False
                        or raw["slo_qualified"] is not False
                    ):
                        raise ContractError(
                            "Health measurement scope or provenance differs"
                        )
                    rows = raw["actual_http_receipts"]
                    if type(rows) is not list or not 1 <= len(rows) <= 64:
                        raise ContractError("Bounded health samples required")
                    samples = []
                    for r in rows:
                        duration = r["duration_ms"]
                        status = r["status"]
                        if (
                            r["side"] not in ("source", "target")
                            or type(duration) not in (int, float)
                            or not math.isfinite(duration)
                            or not 0 <= duration <= 60000
                            or type(status) is not int
                            or not 100 <= status <= 599
                            or type(r["verified_application_https"]) is not bool
                        ):
                            raise ContractError("Invalid health sample")
                        samples.append(
                            {
                                "side": r["side"],
                                "status": status,
                                "duration_ms": duration,
                                "verified_application_https": r[
                                    "verified_application_https"
                                ],
                            }
                        )
                    frame.update(
                        samples=samples,
                        measurement_scope="controller_health_gateway",
                        application_server_instrumented=False,
                        slo_qualified=False,
                    )
                else:
                    if (
                        (raw["account_id"], raw["run_id"])
                        != (spec["account_id"], spec["run_id"])
                        or raw["complete_tco"] is not False
                        or raw["comparison_authorized"] is not False
                        or type(raw["available"]) is not bool
                    ):
                        raise ContractError("Cost observation scope differs")
                    if (
                        raw.get("estimated") is not None
                        and type(raw["estimated"]) is not bool
                    ):
                        raise ContractError("Boolean cost estimate flag required")
                    if raw.get("reason") not in (
                        None,
                        "allocation_tag_not_active",
                        "billing_data_unavailable",
                        "billing_interval_incomplete",
                        "estimated_zero_not_verified",
                    ):
                        raise ContractError("Known bounded cost reason required")
                    amount = raw["amount"]
                    if raw["available"]:
                        if (
                            type(amount) is not str
                            or len(amount) > 64
                            or raw["currency"] != "USD"
                        ):
                            raise ContractError(
                                "Bounded attributed USD amount required"
                            )
                        value = Decimal(amount)
                        if (
                            not value.is_finite()
                            or abs(value) > Decimal("1e18")
                            or (value == 0 and raw["estimated"] is not False)
                        ):
                            raise ContractError("Unverified cost amount")
                    elif amount is not None:
                        raise ContractError(
                            "Unavailable cost cannot carry a complete amount"
                        )
                    if not raw["available"] and raw["currency"] is not None:
                        raise ContractError(
                            "Unavailable amount has no attributed currency"
                        )
                    frame.update(
                        available=raw["available"],
                        amount=amount,
                        currency=raw["currency"],
                        estimated=raw.get("estimated"),
                        reason=raw.get("reason"),
                        complete_tco=False,
                        comparison_authorized=False,
                    )
                out[kind] = frame
            except (
                OSError,
                ContractError,
                KeyError,
                TypeError,
                ValueError,
                InvalidOperation,
            ):
                out[kind] = {
                    "state": "unavailable",
                    "reason": "collector_record_invalid_or_unreadable",
                }
        if entry is not None and entry.get("cross_cloud") is not None:
            out["cross_cloud"] = read_cross_cloud(entry["cross_cloud"], key, now, self._load)
        if entry is not None and entry.get("destination_capabilities") is not None:
            out["destination_capabilities"] = read_destination_capabilities(
                entry["destination_capabilities"], key, now, self._load,
            )
        if entry is not None and entry.get("onprem_tco") is not None:
            out["onprem_tco"] = read_onprem_cost(entry["onprem_tco"], key, now, self._load)
        if entry is not None and entry.get("cost_comparison") is not None:
            out["cost_comparison"] = read_cost_comparison(entry["cost_comparison"], key, now, self._load)
        if entry is not None and entry.get("focus_billing") is not None:
            out["focus_billing"] = read_focus_billing(entry["focus_billing"], key, now)
        if key in self.telemetry:
            out["workload_health"] = self._read_workload_health(key, now)
            if entry.get("prometheus_backend") is not None:
                out["prometheus_samples"] = read_prometheus_samples(entry["prometheus_backend"], self.telemetry[key], clock=self.clock)
        return out
