"""Project scope-bound on-prem estimates from operator-held source records."""

from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation, localcontext
import hashlib
import re

from sova.domain.contracts import ContractError, ResourceScope, canonical_json, digest
from sova.domain.costs import COST_CATEGORIES, CostEstimate, CostItem, amount

_MONEY = re.compile(r"(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,8})?")
_FIXED = tuple(category for category in COST_CATEGORIES if category != "compute")


def _exact(value, fields):
    if type(value) is not dict or set(value) != set(fields.split()):
        raise ContractError("Exact on-prem cost inputs required")


def _decimal(value):
    if type(value) is not str or not _MONEY.fullmatch(value):
        raise ContractError("Bounded decimal cost input required")
    return amount(Decimal(value), "on-prem cost")


def _item(category, value, currency):
    _exact(value, "amount source_ref source_sha256")
    return CostItem(category, _decimal(value["amount"]), currency, value["source_ref"], value["source_sha256"])


def read_onprem_cost(spec, scope, now, load):
    try:
        raw, record_sha256 = load(spec["file"])
        digest(record_sha256)
        _exact(raw, "version tenant_id application_id environment_id currency period_hours workload_sha256 slo_sha256 observed_at valid_until allocation_ref compute recurring")
        if ((raw["tenant_id"], raw["application_id"], raw["environment_id"]) != (*scope, spec["environment_id"])
                or type(raw["version"]) is not int or raw["version"] != 1):
            raise ContractError("On-prem estimate is for another app, environment or version")
        _exact(raw["recurring"], " ".join(_FIXED))
        _exact(raw["compute"], "hardware_purchase rated_lifetime_hours allocation_share measured_kwh electricity_rate source_ref source_sha256")
        price = raw["compute"]
        hours, service_life, fraction = map(_decimal, (
            raw["period_hours"], price["rated_lifetime_hours"], price["allocation_share"],
        ))
        if not 0 < hours <= service_life or not 0 < fraction <= 1:
            raise ContractError("Period and application hardware allocation are inconsistent")
        currency = raw["currency"]
        with localcontext() as ctx:
            ctx.prec = 38
            depreciation = (_decimal(price["hardware_purchase"]) * hours * fraction / service_life)
            electricity = _decimal(price["measured_kwh"]) * _decimal(price["electricity_rate"])
            depreciation = depreciation.quantize(Decimal("0.000001"))
            electricity = electricity.quantize(Decimal("0.000001"))
        inputs_digest = hashlib.sha256(canonical_json(price, limit=4096).encode()).hexdigest()
        digest(price["source_sha256"])
        compute = CostItem("compute", depreciation + electricity, currency, price["source_ref"], inputs_digest)
        estimate = CostEstimate(
            ResourceScope(*scope, raw["environment_id"], "onprem-tco"), currency, hours,
            raw["workload_sha256"], raw["slo_sha256"],
            (compute, *(_item(k, raw["recurring"][k], currency) for k in _FIXED)),
            datetime.fromisoformat(raw["observed_at"]), datetime.fromisoformat(raw["valid_until"]),
            raw["allocation_ref"],
        )
        if not estimate.observed_at <= now or estimate.valid_until - estimate.observed_at > timedelta(days=31):
            raise ContractError("Invalid dated estimate interval")
        return {"state": "fresh" if now < estimate.valid_until else "historical",
                "environment_id": estimate.scope.environment_id, "kind": "estimated",
                "currency": currency, "period_hours": format(hours, "f"),
                "total": format(estimate.total, "f"),
                "depreciation": format(depreciation, "f"), "electricity": format(electricity, "f"),
                "excluding_depreciation": format(estimate.total - depreciation, "f"),
                "items": [{"category": item.category, "amount": format(item.amount, "f")}
                          for item in estimate.items],
                "observed_at": estimate.observed_at.isoformat(), "valid_until": estimate.valid_until.isoformat(),
                "record_sha256": record_sha256, "comparison_authorized": False}
    except (ContractError, OSError, KeyError, TypeError, ValueError, InvalidOperation):
        return {"state": "unavailable", "reason": "onprem_estimate_invalid_or_unreadable"}
