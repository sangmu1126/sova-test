"""Estimate catch-up and write-pause bounds for one declared replication edge."""

from hashlib import sha256

from sova.application.platform_forecast import MAX_FORECAST_BYTES, _fields, forecast_platform
from sova.domain.contracts import ContractError, canonical_json, identifier
from sova.domain.service_contracts import ServiceContract


INPUTS = (
    "snapshot_bytes",
    "snapshot_bytes_per_second_min",
    "initial_backlog_bytes",
    "write_bytes_per_second_max",
    "apply_bytes_per_second_min",
    "fenced_backlog_bytes_max",
    "fixed_pause_ms_max",
    "prepare_ms_budget",
    "write_pause_ms_budget",
    "retained_change_bytes_budget",
)
MAX_BYTES = 10**15
MAX_MS = 90 * 24 * 60 * 60 * 1000


def _values(inputs):
    _fields(inputs, " ".join(INPUTS))
    for field in INPUTS:
        value = inputs[field]
        maximum = MAX_MS if "_ms_" in field else MAX_BYTES
        minimum = int(field in {"snapshot_bytes_per_second_min", "apply_bytes_per_second_min"})
        if value is not None and (type(value) is not int or not minimum <= value <= maximum):
            raise ContractError("Invalid replication budget value: " + field)


def _divide_up(amount, rate):
    return (amount + rate - 1) // rate


def _compare(metric, amount, budget):
    if amount > budget:
        return {"metric": metric, "estimate": amount, "budget": budget, "status": "ABOVE_BUDGET"}
    return {"metric": metric, "estimate": amount, "budget": budget, "status": "WITHIN_BUDGET"}


def _direction(inputs, *, service_limit):
    _values(inputs)
    missing = [key for key in INPUTS if inputs[key] is None]
    if missing:
        return {"status": "NEEDS_ESTIMATE", "missing": missing, "checks": []}

    copy_ms = _divide_up(1000 * inputs["snapshot_bytes"], inputs["snapshot_bytes_per_second_min"])
    generated = _divide_up(copy_ms * inputs["write_bytes_per_second_max"], 1000)
    lag = inputs["initial_backlog_bytes"] + generated
    allowance = inputs["fenced_backlog_bytes_max"]
    drain = max(lag - allowance, 0)
    net_rate = inputs["apply_bytes_per_second_min"] - inputs["write_bytes_per_second_max"]
    steady_progress = net_rate > 0
    # The threshold is rechecked after all writers drain. Its bound is an
    # explicit input and cannot be inferred solely from the pre-fence model.
    final_apply_ms = _divide_up(1000 * allowance, inputs["apply_bytes_per_second_min"])
    pause_ms = inputs["fixed_pause_ms_max"] + final_apply_ms
    within_range = max(copy_ms, pause_ms) <= MAX_MS and lag <= MAX_BYTES
    if not within_range:
        return {"status": "OUTSIDE_MODEL_RANGE", "missing": [], "checks": []}
    write_budget = inputs["write_pause_ms_budget"]
    if service_limit is not None:
        write_budget = min(write_budget, service_limit)
    checks = [
        _compare("write_pause_ms", pause_ms, write_budget),
        _compare("retained_change_bytes", max(lag, allowance), inputs["retained_change_bytes_budget"]),
    ]
    if not steady_progress:
        return {
            "status": "CDC_CANNOT_KEEP_UP",
            "missing": [],
            "checks": checks,
            "copy_ms": copy_ms,
            "snapshot_backlog_bytes": lag,
            "net_apply_bytes_per_second_min": net_rate,
            "catchup_ms": None,
        }
    catchup_ms = _divide_up(1000 * drain, net_rate)
    if copy_ms + catchup_ms > MAX_MS:
        return {"status": "OUTSIDE_MODEL_RANGE", "missing": [], "checks": checks}
    checks.insert(0, _compare("prepare_ms", copy_ms + catchup_ms, inputs["prepare_ms_budget"]))
    return {
        "status": "ABOVE_BUDGET" if any(row["status"] == "ABOVE_BUDGET" for row in checks) else "WITHIN_ESTIMATES",
        "missing": [],
        "checks": checks,
        "copy_ms": copy_ms,
        "snapshot_backlog_bytes": lag,
        "net_apply_bytes_per_second_min": net_rate,
        "catchup_ms": catchup_ms,
    }


def compare_replication_budget(
    document, assumptions, *, expect_digest, contract_document=None, expected_tenant=None,
):
    forecast = forecast_platform(document)
    _fields(assumptions, "version scenario_digest candidate_id database_id basis forward recovery")
    if type(assumptions["version"]) is not int or assumptions["version"] != 1:
        raise ContractError("Unsupported replication budget version")
    if assumptions["scenario_digest"] != forecast["scenario_digest"] or expect_digest != forecast["scenario_digest"]:
        raise ContractError("Replication budget belongs to a different placement scenario")
    candidate_id = identifier(assumptions["candidate_id"], "candidate ID")
    database_id = identifier(assumptions["database_id"], "database ID")
    basis = identifier(assumptions["basis"], "replication estimate basis", limit=512)
    candidate = next((row for row in forecast["candidates"] if row["id"] == candidate_id), None)
    topology = candidate["resources"] if candidate else []
    edge = next((row for row in topology if row["id"] == database_id and row["kind"] == "database"), None)
    if edge is None or edge["offer_id"] == edge["source_offer_id"]:
        raise ContractError("Replication budget requires a database moving to a different offering")
    if (contract_document is None) != (expected_tenant is None):
        raise ContractError("A service contract and expected tenant must be provided together")
    contract_scope = None
    service_limit = None
    if contract_document is not None:
        contract = ServiceContract.from_document(contract_document)
        scope = contract.inspect(expected_tenant=expected_tenant)
        if scope["service_id"] != forecast["application"]:
            raise ContractError("Service contract and forecast refer to different applications")
        service_limit = contract.document["spec"]["availability"]["max_write_admission_pause_ms"]
        contract_scope = {
            "tenant_id": scope["tenant_id"], "service_id": scope["service_id"],
            "revision": scope["revision"], "contract_digest": scope["contract_digest"],
            "max_write_admission_pause_ms": service_limit,
        }
    directions = {
        name: _direction(assumptions[name], service_limit=service_limit) for name in ("forward", "recovery")
    }
    states = {row["status"] for row in directions.values()}
    status = next(
        member for member in ("CDC_CANNOT_KEEP_UP", "ABOVE_BUDGET", "OUTSIDE_MODEL_RANGE", "NEEDS_ESTIMATE", "WITHIN_ESTIMATES")
        if member in states
    )
    return {
        "schema_version": 1,
        "mode": "estimated_replication_and_write_pause_budget",
        "scenario_digest": forecast["scenario_digest"],
        "candidate_id": candidate_id,
        "database_id": database_id,
        "placement_status": candidate["status"],
        "basis": basis,
        "service_contract": contract_scope,
        "source": {"environment": edge["source_environment"], "offer": edge["source_offer_id"]},
        "target": {"environment": edge["environment"], "offer": edge["offer_id"]},
        "assumptions_digest": sha256(canonical_json(assumptions, limit=MAX_FORECAST_BYTES).encode()).hexdigest(),
        "status": status,
        "directions": directions,
        "rpo_verified": False,
        "live_verified": False,
        "authorizes_execution": False,
    }
