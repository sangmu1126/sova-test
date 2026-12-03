"""Normalize explicit, comparable cost inputs without querying billing services."""

from datetime import datetime
from decimal import Decimal, ROUND_CEILING, ROUND_FLOOR, localcontext
from hashlib import sha256
import re

from sova.application.platform_forecast import (
    COST_CATEGORIES, MAX_FORECAST_BYTES, _cost, _cost_comparison, _fields, _table, forecast_platform,
)
from sova.domain.contracts import ContractError, canonical_json, digest, identifier, utc
from sova.domain.costs import TRANSITION_CATEGORIES


OPERATING = tuple(sorted(COST_CATEGORIES - {"transition"}))
_FIXED_POINT = re.compile(r"(?:(?:[1-9][0-9]{0,11})|0)(?:\.[0-9]{1,6})?")


def _range(value):
    if not isinstance(value, list) or len(value) != 2 or any(
        not isinstance(item, str) or not _FIXED_POINT.fullmatch(item) for item in value
    ):
        raise ContractError("Explicit nonnegative decimal quantity and price ranges are required")
    lower, upper = (Decimal(item) for item in value)
    if lower > upper:
        raise ContractError("Cost ranges must be ordered")
    return lower, upper


def _time(value):
    if not isinstance(value, str):
        raise ContractError("Price capture needs an aware timestamp")
    return utc(datetime.fromisoformat(value))


def _cost_lines(section, categories, *, months, environment, now, used, sources, missing):
    if not isinstance(section, dict) or not section.keys() <= set(categories):
        raise ContractError("Unexpected cost category")
    totals = {}
    for category in categories:
        if category not in section:
            missing.append({"environment": environment, "category": category})
            continue
        lines = _table(
            section[category],
            "id unit quantity unit_price_minor source_ref source_digest observed_at valid_until",
            "id", minimum=1, maximum=32,
        )
        lower = upper = Decimal(0)
        for line in lines.values():
            line_id = line["id"]
            if line_id in used:
                raise ContractError("Duplicate cost line across the candidate")
            used.add(line_id)
            unit = identifier(line["unit"], "quoted unit", limit=64)
            reference = identifier(line["source_ref"], "cost source", limit=256)
            source_digest = digest(line["source_digest"])
            observed, expires = _time(line["observed_at"]), _time(line["valid_until"])
            if not observed <= now < expires:
                raise ContractError("Cost source is stale or from the future")
            quantity_lo, quantity_hi = _range(line["quantity"])
            price_lo, price_hi = _range(line["unit_price_minor"])
            lower += quantity_lo * price_lo * months
            upper += quantity_hi * price_hi * months
            sources.append({
                "line": line_id, "unit": unit, "environment": environment,
                "category": category, "reference": reference, "digest": source_digest,
                "observed_at": observed.isoformat(), "valid_until": expires.isoformat(),
            })
        totals[category] = (lower, upper)
    return totals


def _rounded(values):
    lower = sum(low for low, _ in values)
    upper = sum(high for _, high in values)
    return [
        int(Decimal(lower).to_integral_value(rounding=ROUND_FLOOR)),
        int(Decimal(upper).to_integral_value(rounding=ROUND_CEILING)),
    ]


def _estimate(row, candidate, *, months, now):
    expected = {node["environment"] for node in candidate["resources"]}
    environments = row["environments"]
    if not isinstance(environments, dict) or not environments.keys() <= expected:
        raise ContractError("Price input covers an environment outside the candidate")
    used, sources, missing = set(), [], []
    monthly_groups = []
    for environment in sorted(expected):
        monthly_groups.append(_cost_lines(
            environments.get(environment, {}), OPERATING, months=months,
            environment=environment, now=now, used=used, missing=missing, sources=sources,
        ))
    transition = _cost_lines(
        row["transition"], TRANSITION_CATEGORIES, months=1, environment=None,
        now=now, used=used, missing=missing, sources=sources,
    )
    totals = {
        category: _rounded([group[category] for group in monthly_groups])
        if all(category in group for group in monthly_groups) else None
        for category in OPERATING
    }
    totals["transition"] = (
        _rounded(list(transition.values())) if len(transition) == len(TRANSITION_CATEGORIES) else None
    )
    return {
        "id": row["id"],
        "status": candidate["status"],
        "cost": _cost(totals),
        "missing": missing,
        "sources": sorted(sources, key=lambda line: line["line"]),
    }


def compare_placement_prices(scenario, quotation, *, expect_digest, now):
    forecast = forecast_platform(scenario)
    raw = canonical_json(quotation, limit=MAX_FORECAST_BYTES)
    _fields(quotation, "version scenario_digest workload_digest slo_digest currency horizon_months candidates")
    if (
        type(quotation["version"]) is not int or quotation["version"] != 1
        or forecast["scenario_digest"] != digest(expect_digest)
        or quotation["scenario_digest"] != expect_digest
        or quotation["currency"] != forecast["currency"]
        or type(quotation["horizon_months"]) is not int
        or quotation["horizon_months"] != forecast["horizon_months"]
    ):
        raise ContractError("Price input must match scenario, currency and time horizon")
    workload = digest(quotation["workload_digest"])
    slo = digest(quotation["slo_digest"])
    now = utc(now)
    candidates = {row["id"]: row for row in forecast["candidates"]}
    quotes = _table(quotation["candidates"], "id environments transition", "id", minimum=1, maximum=16)
    if not quotes.keys() <= candidates.keys():
        raise ContractError("Price input covers an unknown candidate")
    with localcontext() as context:
        context.prec = 60
        rows = [
            _estimate(quote, candidates[name], months=quotation["horizon_months"], now=now)
            for name, quote in sorted(quotes.items())
        ]
    return {
        "schema_version": 1,
        "mode": "unverified_forecast_cost_comparison",
        "scenario_digest": expect_digest,
        "quotation_digest": sha256(raw.encode()).hexdigest(),
        "workload_digest": workload,
        "slo_digest": slo,
        "currency": quotation["currency"],
        "horizon_months": quotation["horizon_months"],
        "compared_at": now.isoformat(),
        "unquoted_candidates": sorted(candidates.keys() - quotes.keys()),
        "candidates": rows,
        "cost_comparison": {
            "scope": "QUOTED_ELIGIBLE_CANDIDATES_ONLY",
            **_cost_comparison(rows),
        },
        "live_verified": False,
        "authorizes_execution": False,
    }


def price_after_review(pricing, *, blocked):
    """Keep prices visible but exclude candidates with an attached failed review."""
    eligible_blocks = {
        row["id"] for row in pricing["candidates"]
        if row["status"] == "ASSUMPTIONS_MET" and row["id"] in blocked
    }
    return {
        **pricing,
        "withheld_candidates": sorted(eligible_blocks),
        "cost_comparison": {
            "scope": "QUOTED_ELIGIBLE_CANDIDATES_ONLY",
            **_cost_comparison([
                row for row in pricing["candidates"] if row["id"] not in eligible_blocks
            ]),
        },
    }
