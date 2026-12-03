"""Search operator-listed placement groups without assuming connectivity or price."""

from collections import Counter, defaultdict
from hashlib import sha256
from itertools import islice, product
from math import prod

from sova.application.platform_forecast import (
    COST_CATEGORIES,
    MAX_FORECAST_BYTES,
    _cost,
    _evaluate,
    _fields,
    _table,
    _validate_mapping,
    _validate_path,
    forecast_platform,
)
from sova.domain.contracts import ContractError, canonical_json, digest, identifier


def _choices(document, resources, offers):
    groups = _table(document, "id members choices", "id", minimum=1, maximum=32)
    remaining = set(resources)
    ordered = []
    for _, group in sorted(groups.items()):
        members = group["members"]
        if not isinstance(members, list) or not members:
            raise ContractError("Every placement group needs resource members")
        members_set = {identifier(member) for member in members}
        if len(members_set) != len(members) or not members_set <= remaining:
            raise ContractError("Placement groups must partition the workload")
        remaining -= members_set
        choices = _table(group["choices"], "id placement", "id", minimum=1, maximum=16)
        placements = []
        seen = set()
        for _, choice in sorted(choices.items()):
            placement = choice["placement"]
            _validate_mapping(placement, members_set, offers)
            names = tuple(sorted(placement.items()))
            if names in seen:
                raise ContractError("Duplicate option in the placement group")
            seen.add(names)
            placements.append(placement)
        ordered.append(placements)
    if remaining:
        raise ContractError("Placement groups must partition the workload")
    return ordered


def _catalog(document, relations, possible_offers, offers):
    if not isinstance(document, list) or len(document) > 512:
        raise ContractError("Bounded path catalog required")
    catalog = {}
    for row in document:
        _fields(row, "relation path")
        identifier(row["relation"], "relation")
        relation = relations.get(row["relation"])
        if relation is None:
            raise ContractError("Path catalog references an unknown relation")
        path = row["path"]
        _validate_path(path, offers)
        endpoints = path["from_offer"], path["to_offer"]
        if endpoints[0] not in possible_offers[relation["from"]] or (
            endpoints[1] not in possible_offers[relation["to"]]
        ):
            raise ContractError("Catalog path endpoints do not match the relation's options")
        key = (row["relation"], *endpoints)
        if key in catalog:
            raise ContractError("Duplicate path catalog entry")
        catalog[key] = path
    return catalog


def search_placements(scenario, search, *, expect_digest, budget, keep):
    """Evaluate up to budget combinations and disclose incomplete exploration."""
    if type(budget) is not int or not 1 <= budget <= 512:
        raise ContractError("Search budget must be between 1 and 512 combinations")
    if type(keep) is not int or not 1 <= keep <= 16:
        raise ContractError("Search may return between 1 and 16 candidate examples")

    forecast = forecast_platform(scenario)
    canonical = canonical_json(search, limit=MAX_FORECAST_BYTES)
    _fields(search, "version scenario_digest groups paths")
    if (
        type(search["version"]) is not int
        or search["version"] != 1
        or search["scenario_digest"] != forecast["scenario_digest"]
        or search["scenario_digest"] != digest(expect_digest)
    ):
        raise ContractError("Search must bind the exact forecast scenario")
    resources = {row["id"]: row for row in scenario["resources"]}
    offers = {row["id"]: row for row in scenario["offers"]}
    relations = {row["id"]: row for row in scenario["relations"]}
    source = scenario["source"]
    capacities = scenario.get("capacities", {})
    # Search proposals carry no price. A reviewed cost input is a separate choice.
    cost_inputs = dict.fromkeys(sorted(COST_CATEGORIES))
    cost = _cost(cost_inputs)
    options = _choices(search["groups"], resources, offers)
    possible_offers = defaultdict(set)
    for group in options:
        for placement in group:
            for resource, offer in placement.items():
                possible_offers[resource].add(offer)
    catalog = _catalog(search["paths"], relations, possible_offers, offers)
    total = prod(len(group) for group in options)
    counts = Counter()
    examples = defaultdict(list)
    search_digest = sha256(canonical.encode()).hexdigest()
    registered = {}
    for candidate in sorted(scenario["candidates"], key=lambda row: row["id"]):
        placement_key = canonical_json({
            "placement": candidate["placement"], "paths": candidate["paths"],
        }, limit=MAX_FORECAST_BYTES)
        registered.setdefault(placement_key, candidate["id"])
    for combination in islice(product(*options), budget):
        placement = {name: offer for option in combination for name, offer in option.items()}
        paths = {}
        for relation_id, relation in relations.items():
            path = catalog.get((relation_id, placement[relation["from"]], placement[relation["to"]]))
            if path is not None:
                paths[relation_id] = path
        candidate_digest = sha256(canonical_json({
            "search_digest": search_digest, "placement": placement,
        }).encode()).hexdigest()
        generated = {
            "id": f"search-{candidate_digest[:24]}", "placement": placement,
            "paths": paths, "cost": cost_inputs,
        }
        row = _evaluate(resources, offers, relations, source, generated, cost, capacities)
        decision = row["status"]
        counts[decision] += 1
        placement_key = canonical_json({"placement": placement, "paths": paths},
                                       limit=MAX_FORECAST_BYTES)
        examples[decision].append({
            "candidate": generated,
            "existing_candidate_id": registered.get(placement_key),
            "status": decision,
            "incompatible": row["incompatible"],
            "needs_evidence": row["unknown"],
        })
        # Within each status, show the combinations with the fewest gaps.
        examples[decision].sort(key=lambda example: (
            len(example["incompatible"]), len(example["needs_evidence"]),
            example["candidate"]["id"],
        ))
        del examples[decision][keep:]

    examined = sum(counts.values())
    exhaustive = examined == total
    status = (
        "SEARCH_INCOMPLETE" if not exhaustive
        else "ASSUMPTION_MATCHES_FOUND" if counts["ASSUMPTIONS_MET"]
        else "NEEDS_EVIDENCE" if counts["NEEDS_EVIDENCE"]
        else "NO_COMPATIBLE_PLACEMENT"
    )
    return {
        "schema_version": 1,
        "mode": "resource_placement_search",
        "scenario_digest": expect_digest,
        "search_digest": search_digest,
        # A search space of 16**32 exceeds JSON interoperable integer precision.
        "total_combinations": str(total),
        "examined": examined,
        "exhaustive": exhaustive,
        "status": status,
        "counts": {name: counts[name] for name in (
            "ASSUMPTIONS_MET", "NEEDS_EVIDENCE", "INCOMPATIBLE",
        )},
        "examples": [
            row
            for name in ("ASSUMPTIONS_MET", "NEEDS_EVIDENCE", "INCOMPATIBLE")
            for row in examples[name]
        ][:keep],
        "live_verified": False,
        "authorizes_execution": False,
    }


def add_search_candidate(scenario, result, candidate_id):
    """Carry an explicitly selected hypothesis into a new forecast revision."""
    selected = next(
        (row for row in result["examples"] if row["candidate"]["id"] == candidate_id),
        None,
    )
    if selected is None:
        raise ContractError("Select an example returned by the bounded search")
    if selected["existing_candidate_id"] is not None:
        return scenario
    proposed = {**scenario, "candidates": [*scenario["candidates"], selected["candidate"]]}
    forecast_platform(proposed)
    return proposed
