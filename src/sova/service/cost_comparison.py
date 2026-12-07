"""Project a registered, hash-bound estimate set into the read-only cost view."""

from datetime import datetime, timedelta
from decimal import Decimal, DecimalException
from pathlib import Path
import re

from sova_security.adapters.documents import document_hash

from sova.domain.contracts import ContractError, ResourceScope, digest, identifier, utc
from sova.domain.costs import CostEstimate, CostItem, TransitionEstimate, compare_estimates


_DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,8})?")


def _require_fields(value, fields):
    if type(value) is not dict or value.keys() != set(fields.split()):
        raise ContractError("Unexpected cost comparison fields")


def _decimal(value):
    if type(value) is not str or not _DECIMAL.fullmatch(value):
        raise ContractError("Bounded decimal cost input required")
    return Decimal(value)


def check_cost_comparison_registration(spec):
    if type(spec) is not dict:
        raise ContractError("Expected a cost comparison registration")
    _require_fields({k: v for k, v in spec.items() if k != "qualification"},
                    "file record_sha256 source_environment_id target_environment_id workload_sha256 slo_sha256 horizon_hours")
    if type(spec["file"]) is not str or not Path(spec["file"]).is_absolute():
        raise ContractError("Operator-selected cost comparison file required")
    source = identifier(spec["source_environment_id"])
    target = identifier(spec["target_environment_id"])
    if source == target or not 0 < _decimal(spec["horizon_hours"]) <= 8784:
        raise ContractError("Distinct environments and a bounded comparison horizon required")
    for key in ("record_sha256", "workload_sha256", "slo_sha256"):
        digest(spec[key])
    if "qualification" in spec:
        proof = spec["qualification"]
        _require_fields(proof, "program_sha256 run_id")
        digest(proof["program_sha256"])
        identifier(proof["run_id"], "placement run", limit=128)


def placement_review(estimates, spec, contract, readiness_for, *, clock):
    """An economic alternative becomes a review candidate only for a verified handoff."""
    blocked = {"status": "held", "authorizes_execution": False}
    if estimates["state"] != "fresh":
        return blocked | {"reason": "current_estimates_required"}
    if not estimates["economically_beneficial"]:
        return blocked | {"reason": "no_net_saving"}
    if spec["slo_sha256"] != document_hash(contract.document["spec"]["availability"]):
        return blocked | {"reason": "service_objectives_changed"}
    readiness = readiness_for()
    report, subject = readiness.get("report"), readiness.get("handoff_subject")
    if readiness["status"] != "connected" or report is None or subject is None:
        return blocked | {"reason": "qualified_handoff_required"}
    run = report.get("run_verification", {})
    if (run.get("status") != "verified" or run.get("run_id") != spec["qualification"]["run_id"]
            or report["program_digest"] != spec["qualification"]["program_sha256"]):
        return blocked | {"reason": "qualified_handoff_required"}
    if subject != {"workload_sha256": spec["workload_sha256"], "contract_sha256": contract.digest,
                   "source_environment_id": estimates["source_environment_id"],
                   "target_environment_id": estimates["target_environment_id"]}:
        return blocked | {"reason": "workload_or_direction_changed"}
    expires = min(utc(datetime.fromisoformat(value)) for value in (
        estimates["valid_until"], readiness["expires_at"],
    ))
    if not utc(clock()) < expires:
        return blocked | {"reason": "qualified_handoff_required"}
    return {"status": "candidate", "reason": None, "valid_until": expires.isoformat(),
            "target_environment_id": estimates["target_environment_id"], "run_id": run["run_id"],
            "authorizes_execution": False}


def _items(raw, currency):
    if type(raw) is not list or not 1 <= len(raw) <= 6:
        raise ContractError("Bounded cost item list required")
    result = []
    for item in raw:
        _require_fields(item, "category amount source_ref source_sha256")
        result.append(CostItem(item["category"], _decimal(item["amount"]), currency,
                               item["source_ref"], item["source_sha256"]))
    return tuple(result)


def _window(raw, now):
    observed, expires = (utc(datetime.fromisoformat(raw[key])) for key in ("observed_at", "valid_until"))
    if not observed <= now or not timedelta(0) < expires - observed <= timedelta(days=31):
        raise ContractError("Bounded dated cost evidence required")
    return observed, expires


def read_cost_comparison(spec, scope, now, load):
    try:
        raw, fingerprint = load(spec["file"])
        _require_fields(raw, "version tenant_id application_id currency period_hours workload_sha256 slo_sha256 source target transition")
        if (type(raw["version"]) is not int or raw["version"] != 1 or fingerprint != spec["record_sha256"]
                or (raw["tenant_id"], raw["application_id"]) != scope
                or any(raw[key] != spec[key] for key in ("workload_sha256", "slo_sha256"))):
            raise ContractError("Cost input changed or belongs to another registration")
        currency = raw["currency"]
        workload, slo = raw["workload_sha256"], raw["slo_sha256"]
        period = _decimal(raw["period_hours"])

        def quote(side):
            values = raw[side]
            _require_fields(values, "environment_id resource_id observed_at valid_until allocation_ref items")
            if values["environment_id"] != spec[side + "_environment_id"]:
                raise ContractError("Cost evidence applies to another environment")
            return CostEstimate(ResourceScope(*scope, values["environment_id"], values["resource_id"]),
                currency, period, workload, slo, _items(values["items"], currency),
                *_window(values, now), values["allocation_ref"])

        source, target = quote("source"), quote("target")
        values = raw["transition"]
        _require_fields(values, "source_environment_id target_environment_id observed_at valid_until items")
        if (values["source_environment_id"], values["target_environment_id"]) != (source.scope.environment_id, target.scope.environment_id):
            raise ContractError("Transition directions differ from separately estimated environments")
        transition = TransitionEstimate(source.scope, target.scope, currency, workload, slo,
                                        _items(values["items"], currency), *_window(values, now))
        expires = min(q.valid_until for q in (source, target, transition))
        frame = {"state": "fresh" if now < expires else "historical", "kind": "estimated",
                 "source_environment_id": source.scope.environment_id, "target_environment_id": target.scope.environment_id,
                 "valid_until": expires.isoformat(), "record_sha256": fingerprint, "authorizes_execution": False}
        if now >= expires:
            return frame
        report = compare_estimates(source, target, one_time_costs=transition,
                                   horizon_hours=_decimal(spec["horizon_hours"]), now=now)
        numbers = ("source_period_total", "target_period_total", "one_time_cost", "net_saving",
                   "period_hours", "horizon_hours")
        return frame | {key: format(Decimal(report[key]), "f") for key in numbers} | {
            "currency": currency, "economically_beneficial": report["economically_beneficial"],
        }
    except (ContractError, OSError, KeyError, TypeError, ValueError, DecimalException):
        return {"state": "unavailable", "reason": "cost_comparison_invalid_or_unreadable", "authorizes_execution": False}
