"""Evaluate operator-declared placements before any resources are registered."""

from hashlib import sha256

from sova.domain.contracts import ContractError, canonical_json, identifier
from sova.domain.environments import FeatureSupport, Provider
from sova.domain.migration_program import MigrationArea, six_area_catalog
from sova.domain.system_graph import RelationKind, ResourceKind


MAX_FORECAST_BYTES = 262144
CAPACITY_DIMENSIONS = frozenset({"cpu_millicores", "memory_mib", "storage_gib"})
LOCATION_SCOPES = frozenset(
    {
        "runtime",
        "primary",
        "backup",
        "processing",
        "retention",
        "logs",
        "keys",
        "artifacts",
    }
)
COST_CATEGORIES = frozenset(
    {
        "compute",
        "data",
        "network",
        "security",
        "ai",
        "observability",
        "operations",
        "transition",
    }
)


def _fields(value, fields, *, optional=""):
    required = set(fields.split())
    if not isinstance(value, dict) or not required <= value.keys() <= required | set(
        optional.split()
    ):
        raise ContractError("Forecast fields do not match schema")


def _table(value, fields, key, *, minimum=0, maximum=64, optional=""):
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise ContractError("Forecast record count outside bounds")
    records = {}
    for row in value:
        _fields(row, fields, optional=optional)
        name = identifier(row[key], key, limit=128)
        if name in records:
            raise ContractError("Duplicate forecast record")
        records[name] = row
    return records


def _locations(value, *, allow_empty):
    if value is None:
        return
    if not isinstance(value, list) or not int(not allow_empty) <= len(value) <= 24:
        raise ContractError("Invalid forecast locations")
    if len({identifier(item, "location", limit=128) for item in value}) != len(value):
        raise ContractError("Duplicate forecast location")


def _location_scopes(value, *, allow_empty):
    if not isinstance(value, dict) or not value.keys() <= LOCATION_SCOPES:
        raise ContractError("Unknown resource location scope")
    for locations in value.values():
        _locations(locations, allow_empty=allow_empty)


def _capabilities(value, enum):
    if not isinstance(value, dict) or len(value) > 24:
        raise ContractError("Invalid capabilities")
    for name, state in value.items():
        identifier(name, "capability", limit=128)
        enum(state)


def _capacity_values(value):
    if not isinstance(value, dict) or not value.keys() <= CAPACITY_DIMENSIONS:
        raise ContractError("Invalid resource capacity dimensions")
    for amount in value.values():
        if amount is not None and (
            type(amount) is not int or not 0 <= amount <= 10**12
        ):
            raise ContractError("Capacity requires a bounded nonnegative integer")


def _evaluate_capacity(resources, topology, capacities):
    dimensions = {
        dimension for node in resources.values() for dimension in node.get("demand", {})
    }
    dimensions.update(
        dimension for values in capacities.values() for dimension in values
    )
    workloads_by_environment = {}
    for node in topology:
        workloads_by_environment.setdefault(node["environment"], []).append(node["id"])
    rows = []
    for environment, workloads in sorted(workloads_by_environment.items()):
        available = capacities.get(environment, {})
        for dimension in sorted(dimensions):
            limit = available.get(dimension)
            demand = {
                name: resources[name].get("demand", {}).get(dimension)
                for name in workloads
            }
            missing = [name for name, amount in demand.items() if amount is None]
            known = sum(amount for amount in demand.values() if amount is not None)
            if limit is not None and known > limit:
                state = FeatureSupport.UNSUPPORTED
            elif missing or limit is None:
                state = FeatureSupport.UNKNOWN
            else:
                state = FeatureSupport.SUPPORTED
            rows.append(
                {
                    "environment": environment,
                    "dimension": dimension,
                    "known_demand": known,
                    "available": limit,
                    "missing_demand": missing,
                    "assumption": state.value,
                }
            )
    return rows


def _validate_mapping(value, keys, destinations):
    if not isinstance(value, dict) or value.keys() != keys:
        raise ContractError("Every workload must have exactly one placement")
    if any(identifier(offer) not in destinations for offer in value.values()):
        raise ContractError("Placement uses an unknown offering")


def _validate_path(path, offers):
    _fields(path, "from_offer to_offer support locations features")
    if any(identifier(path[key]) not in offers for key in ("from_offer", "to_offer")):
        raise ContractError("Dependency path uses an unknown offering")
    FeatureSupport(path["support"])
    _locations(path["locations"], allow_empty=False)
    _capabilities(path["features"], FeatureSupport)


def _cost(value):
    if not isinstance(value, dict) or value.keys() != COST_CATEGORIES:
        raise ContractError("All cost categories require a range or an explicit null")
    for amount in value.values():
        if amount is not None and (
            not isinstance(amount, list)
            or len(amount) != 2
            or any(type(n) is not int or n < 0 or n > 10**14 for n in amount)
            or amount[0] > amount[1]
        ):
            raise ContractError("Cost ranges require ordered integer minor units")
    missing = sorted(name for name, amount in value.items() if amount is None)
    return {
        "components_minor": dict(value),
        "missing": missing,
        "total_minor": None
        if missing
        else [sum(amount[n] for amount in value.values()) for n in range(2)],
    }


def _check_locations(allowed, actual):
    if allowed == []:
        return FeatureSupport.SUPPORTED
    if allowed is None or actual is None:
        return FeatureSupport.UNKNOWN
    return (
        FeatureSupport.SUPPORTED
        if set(actual) <= set(allowed)
        else FeatureSupport.UNSUPPORTED
    )


def _assumption_status(checks):
    required = [check for check in checks if check["required"]]
    if not required:
        return "NOT_MODELED"
    if any(check["assumption"] == "unsupported" for check in required):
        return "INCOMPATIBLE"
    if any(check["assumption"] == "unknown" for check in required):
        return "NEEDS_EVIDENCE"
    return "ASSUMPTIONS_MET"


def _evaluate(resources, offers, relations, source, candidate, cost, capacities):
    checks = []
    topology = []
    source_environments = {offers[offer]["environment"] for offer in source.values()}
    source_providers = {offers[offer]["provider"] for offer in source.values()}

    def record(area, code, subject, state, *, required=True):
        checks.append(
            {
                "area": str(area),
                "code": code,
                "subject": subject,
                "assumption": str(state),
                "required": required,
            }
        )

    placement = candidate["placement"]
    for name, workload in sorted(resources.items()):
        offer = offers[placement[name]]
        original = offers[source[name]]
        topology.append(
            {
                "id": name,
                "kind": workload["kind"],
                "offer_id": placement[name],
                "environment": offer["environment"],
                "provider": offer["provider"],
                "backend": offer["backend"],
                "source_offer_id": source[name],
                "source_environment": original["environment"],
                "source_provider": original["provider"],
                "locations": offer["locations"],
            }
        )
        record(
            MigrationArea.DESTINATION,
            "resource-kind",
            name,
            FeatureSupport.SUPPORTED
            if offer["kind"] == workload["kind"]
            else FeatureSupport.UNSUPPORTED,
        )
        for scope, allowed in sorted(workload["allowed_locations"].items()):
            record(
                MigrationArea.AI_RESIDENCY,
                f"location:{scope}",
                name,
                _check_locations(allowed, offer["locations"].get(scope)),
            )
        for capability, area in sorted(workload["requirements"].items()):
            record(
                area,
                capability,
                name,
                offer["features"].get(capability, FeatureSupport.UNKNOWN),
            )

    links = []
    for name, relation in sorted(relations.items()):
        path = candidate["paths"].get(name)
        expected = (placement[relation["from"]], placement[relation["to"]])
        binding = (
            "missing"
            if path is None
            else "matched"
            if (path["from_offer"], path["to_offer"]) == expected
            else "stale"
        )
        if binding != "matched":
            path = None
        source_env = offers[placement[relation["from"]]]["environment"]
        target_env = offers[placement[relation["to"]]]["environment"]
        state = FeatureSupport.UNKNOWN if path is None else path["support"]
        locations = None if path is None else path["locations"]
        record(
            MigrationArea.MIGRATION,
            "dependency-path",
            name,
            state,
            required=relation["required"],
        )
        record(
            MigrationArea.AI_RESIDENCY,
            "path-locations",
            name,
            _check_locations(relation["allowed_locations"], locations),
            required=relation["required"],
        )
        for capability, area in sorted(relation["requirements"].items()):
            features = path["features"] if path is not None else {}
            record(
                area,
                capability,
                name,
                features.get(capability, FeatureSupport.UNKNOWN),
                required=relation["required"],
            )
        links.append(
            {
                "id": name,
                "from": relation["from"],
                "to": relation["to"],
                "kind": relation["kind"],
                "required": relation["required"],
                "cross_environment": source_env != target_env,
                "path_binding": binding,
                "support": str(state),
                "locations": locations,
            }
        )

    capacity = _evaluate_capacity(resources, topology, capacities)
    for row in capacity:
        record(
            MigrationArea.DESTINATION,
            f"capacity:{row['dimension']}",
            row["environment"],
            row["assumption"],
        )
    unsupported = [
        c for c in checks if c["required"] and c["assumption"] == "unsupported"
    ]
    unknown = [c for c in checks if c["required"] and c["assumption"] == "unknown"]
    return {
        "id": candidate["id"],
        "status": _assumption_status(checks),
        "resources": topology,
        "dependencies": links,
        "resources_retained_in_source_environment": [
            node["id"]
            for node in topology
            if node["environment"] in source_environments
        ],
        "source_providers_still_used": sorted(
            {
                node["provider"]
                for node in topology
                if node["provider"] in source_providers
            }
        ),
        "incompatible": unsupported,
        "unknown": unknown,
        "checks": checks,
        "capacity": capacity,
        "areas": {
            area.value: _assumption_status(c for c in checks if c["area"] == area)
            for area in MigrationArea
        },
        "cost": cost,
    }


def _cost_comparison(candidates):
    feasible = [c for c in candidates if c["status"] == "ASSUMPTIONS_MET"]
    eligible = [c["id"] for c in feasible]
    if not feasible:
        return {"status": "NO_ASSUMPTION_MATCH", "eligible": eligible, "lowest": None}
    if any(c["cost"]["total_minor"] is None for c in feasible):
        return {"status": "COST_INPUT_MISSING", "eligible": eligible, "lowest": None}
    if len(feasible) == 1:
        return {
            "status": "ONLY_ONE_ASSUMPTION_MATCH",
            "eligible": eligible,
            "lowest": None,
        }
    cheapest = min(feasible, key=lambda c: c["cost"]["total_minor"][0])
    upper = cheapest["cost"]["total_minor"][1]
    if all(upper < c["cost"]["total_minor"][0] for c in feasible if c is not cheapest):
        return {
            "status": "LOWEST_ACROSS_RANGES",
            "eligible": eligible,
            "lowest": cheapest["id"],
        }
    return {"status": "RANGES_OVERLAP", "eligible": eligible, "lowest": None}


def forecast_platform(document):
    canonical = canonical_json(document, limit=MAX_FORECAST_BYTES)
    _fields(
        document,
        "version application currency horizon_months cost_basis resources relations offers source candidates",
        optional="capacities",
    )
    if type(document["version"]) is not int or document["version"] != 1:
        raise ContractError("Unsupported forecast version")
    identifier(document["application"], "application")
    currency = identifier(document["currency"], "currency", limit=3)
    if (
        len(currency) != 3
        or not currency.isascii()
        or not currency.isalpha()
        or currency != currency.upper()
    ):
        raise ContractError("An uppercase three-letter currency code is required")
    if (
        type(document["horizon_months"]) is not int
        or not 1 <= document["horizon_months"] <= 60
    ):
        raise ContractError("Forecast horizon must be 1 to 60 months")
    identifier(document["cost_basis"], "cost basis", limit=512)

    resources = _table(
        document["resources"],
        "id kind allowed_locations requirements",
        "id",
        minimum=1,
        optional="demand",
    )
    for node in resources.values():
        ResourceKind(node["kind"])
        _location_scopes(node["allowed_locations"], allow_empty=True)
        _capabilities(node["requirements"], MigrationArea)
        _capacity_values(node.get("demand", {}))

    relations = _table(
        document["relations"],
        "id from to kind required allowed_locations requirements",
        "id",
        maximum=256,
    )
    tuples = set()
    for edge in relations.values():
        key = (
            identifier(edge["from"]),
            identifier(edge["to"]),
            RelationKind(edge["kind"]),
        )
        if (
            key[0] not in resources
            or key[1] not in resources
            or key[0] == key[1]
            or key in tuples
        ):
            raise ContractError("Invalid or duplicate forecast dependency")
        tuples.add(key)
        if type(edge["required"]) is not bool:
            raise ContractError("Required dependency must be boolean")
        _locations(edge["allowed_locations"], allow_empty=True)
        _capabilities(edge["requirements"], MigrationArea)

    offers = _table(
        document["offers"],
        "id environment provider kind backend locations features",
        "id",
        minimum=1,
        maximum=256,
    )
    providers = {}
    for offer in offers.values():
        environment = identifier(offer["environment"], "environment", limit=128)
        provider = Provider(offer["provider"])
        if providers.setdefault(environment, provider) != provider:
            raise ContractError("An environment cannot have multiple providers")
        ResourceKind(offer["kind"])
        identifier(offer["backend"], "backend", limit=128)
        _location_scopes(offer["locations"], allow_empty=False)
        _capabilities(offer["features"], FeatureSupport)

    source = document["source"]
    _validate_mapping(source, resources.keys(), offers)
    if any(
        resources[name]["kind"] != offers[offer]["kind"]
        for name, offer in source.items()
    ):
        raise ContractError("Source placement has the wrong resource kind")
    capacities = document.get("capacities", {})
    if not isinstance(capacities, dict) or not capacities.keys() <= providers.keys():
        raise ContractError("Capacity uses an unknown environment")
    for pool in capacities.values():
        _capacity_values(pool)

    candidates = _table(
        document["candidates"], "id placement paths cost", "id", minimum=1, maximum=16
    )
    results = []
    for candidate in sorted(candidates.values(), key=lambda item: item["id"]):
        _validate_mapping(candidate["placement"], resources.keys(), offers)
        paths = candidate["paths"]
        if not isinstance(paths, dict) or not paths.keys() <= relations.keys():
            raise ContractError("Unknown dependency in placement paths")
        for path in paths.values():
            _validate_path(path, offers)
        results.append(
            _evaluate(
                resources,
                offers,
                relations,
                source,
                candidate,
                _cost(candidate["cost"]),
                capacities,
            )
        )

    return {
        "schema_version": 1,
        "mode": "resource_forecast",
        "scenario_digest": sha256(canonical.encode()).hexdigest(),
        "application": document["application"],
        "cost_basis": document["cost_basis"],
        "currency": currency,
        "horizon_months": document["horizon_months"],
        "candidates": results,
        "cost_comparison": _cost_comparison(results),
        "verification_requirements": six_area_catalog(),
        "live_verified": False,
        "authorizes_execution": False,
    }
