"""Compare a forecast with separately supplied, unverified readback data."""

from datetime import datetime
from hashlib import sha256

from sova.application.platform_forecast import (
    MAX_FORECAST_BYTES,
    _capabilities,
    _check_locations,
    _fields,
    _location_scopes,
    _locations,
    _table,
    forecast_platform,
)
from sova.domain.contracts import ContractError, canonical_json, digest, identifier, utc
from sova.domain.environments import FeatureSupport, Provider
from sova.domain.system_graph import ResourceKind


def _compare_values(issues, subject, expected, observed, *, required):
    for field, assumption in sorted(expected.items()):
        value = observed.get(field)
        support_field = field == "support" or field.startswith("feature:")
        assumption_unknown = assumption is None or (
            support_field and assumption == FeatureSupport.UNKNOWN
        )
        value_unknown = value is None or (
            support_field and value == FeatureSupport.UNKNOWN
        )
        if assumption_unknown:
            status = "MISSING" if value_unknown else "NEW_INFORMATION"
        elif value_unknown:
            status = "MISSING"
        elif value != assumption:
            status = "DIFFERS"
        else:
            continue
        issues.append(
            {
                "subject": subject,
                "field": field,
                "status": status,
                "expected": assumption,
                "supplied": value,
                "required": required,
            }
        )


def _sorted_locations(values):
    return None if values is None else sorted(values)


def _facts(row):
    return {
        **{
            f"location:{name}": _sorted_locations(locations)
            for name, locations in row["locations"].items()
        },
        **{f"feature:{name}": state for name, state in row["features"].items()},
    }


def _record_requirement(issues, subject, field, expected, supplied, state, *, required):
    if state == FeatureSupport.UNSUPPORTED:
        issues.append(
            {
                "subject": subject,
                "field": field,
                "status": "REQUIREMENT_VIOLATED",
                "expected": expected,
                "supplied": supplied,
                "required": required,
            }
        )


def _readback_rows(document):
    resources = _table(
        document["resources"],
        "id uid environment provider kind backend locations features",
        "id",
        maximum=64,
    )
    identities = set()
    for row in resources.values():
        identifier(row["uid"], "observed UID", limit=256)
        identifier(row["environment"], "environment", limit=128)
        identifier(row["backend"], "backend", limit=128)
        Provider(row["provider"])
        ResourceKind(row["kind"])
        _location_scopes(row["locations"], allow_empty=False)
        _capabilities(row["features"], FeatureSupport)
        identity = (row["environment"], row["uid"])
        if identity in identities:
            raise ContractError("Ambiguous observed resource identity")
        identities.add(identity)

    paths = _table(
        document["paths"],
        "id from_uid to_uid support locations features",
        "id",
        maximum=256,
    )
    for row in paths.values():
        identifier(row["from_uid"], "observed source UID")
        identifier(row["to_uid"], "observed target UID")
        FeatureSupport(row["support"])
        _locations(row["locations"], allow_empty=False)
        _capabilities(row["features"], FeatureSupport)
    return resources, paths


def review_forecast(document, readback, *, candidate_id, expect_digest):
    forecast = forecast_platform(document)
    readback_json = canonical_json(readback, limit=MAX_FORECAST_BYTES)
    _fields(
        readback, "version candidate_id scenario_digest observed_at resources paths"
    )
    if (
        type(readback["version"]) is not int
        or readback["version"] != 1
        or forecast["scenario_digest"] != digest(expect_digest)
        or (readback["candidate_id"], readback["scenario_digest"])
        != (candidate_id, expect_digest)
    ):
        raise ContractError("Readback must bind the exact scenario and candidate")
    timestamp = readback["observed_at"]
    if not isinstance(timestamp, str):
        raise ContractError("An aware readback time is required")
    observed_at = utc(datetime.fromisoformat(timestamp)).isoformat()
    selected = next(
        (c for c in document["candidates"] if c["id"] == candidate_id), None
    )
    if selected is None:
        raise ContractError("Unknown forecast candidate")
    assumption_status = next(
        c["status"] for c in forecast["candidates"] if c["id"] == candidate_id
    )
    observed, observed_paths = _readback_rows(readback)
    workload = {row["id"]: row for row in document["resources"]}
    relations = {row["id"]: row for row in document["relations"]}
    offers = {row["id"]: row for row in document["offers"]}
    if observed.keys() - workload.keys() or observed_paths.keys() - relations.keys():
        raise ContractError("Readback contains records outside the forecast scope")

    issues = []
    matched_resources = set()
    identity_fields = ("environment", "provider", "kind", "backend")
    for node_id, offer_id in sorted(selected["placement"].items()):
        assumption = offers[offer_id]
        observed_row = observed.get(node_id)
        subject = f"resource:{node_id}"
        if observed_row is None:
            _compare_values(issues, subject, {"resource": "present"}, {}, required=True)
            continue
        expected_identity = {key: assumption[key] for key in identity_fields}
        supplied_facts = _facts(observed_row)
        expected_facts = _facts(assumption)
        for scope, allowed in workload[node_id]["allowed_locations"].items():
            if allowed != []:
                expected_facts.setdefault(f"location:{scope}", None)
            locations = _sorted_locations(observed_row["locations"].get(scope))
            _record_requirement(
                issues,
                subject,
                f"requires:location:{scope}",
                _sorted_locations(allowed),
                locations,
                _check_locations(allowed, locations),
                required=True,
            )
        for feature in workload[node_id]["requirements"]:
            expected_facts.setdefault(f"feature:{feature}", FeatureSupport.UNKNOWN)
            state = observed_row["features"].get(feature, FeatureSupport.UNKNOWN)
            _record_requirement(
                issues,
                subject,
                f"requires:feature:{feature}",
                FeatureSupport.SUPPORTED,
                state,
                state,
                required=True,
            )
        _compare_values(
            issues,
            subject,
            expected_identity,
            {key: observed_row[key] for key in identity_fields},
            required=True,
        )
        if all(observed_row[key] == value for key, value in expected_identity.items()):
            matched_resources.add(node_id)
        for field in supplied_facts.keys() - expected_facts.keys():
            expected_facts[field] = None
        _compare_values(issues, subject, expected_facts, supplied_facts, required=True)

    for name, relation in sorted(relations.items()):
        subject = f"path:{name}"
        required = relation["required"]
        endpoints = (relation["from"], relation["to"])
        row = observed_paths.get(name)
        if row is None or not matched_resources.issuperset(endpoints):
            _compare_values(issues, subject, {"path": "present"}, {}, required=required)
            continue
        expected_uids = tuple(observed[node]["uid"] for node in endpoints)
        if (row["from_uid"], row["to_uid"]) != expected_uids:
            _compare_values(
                issues,
                subject,
                {"endpoint_uids": list(expected_uids)},
                {"endpoint_uids": [row["from_uid"], row["to_uid"]]},
                required=required,
            )
            continue
        assumption = selected["paths"].get(name, {})
        expected_offers = tuple(selected["placement"][node] for node in endpoints)
        if (
            assumption.get("from_offer"),
            assumption.get("to_offer"),
        ) != expected_offers:
            assumption = {}
        expected = {
            "support": assumption.get("support"),
            "locations": _sorted_locations(assumption.get("locations")),
            **{
                f"feature:{key}": value
                for key, value in assumption.get("features", {}).items()
            },
        }
        for feature in relation["requirements"]:
            expected.setdefault(f"feature:{feature}", FeatureSupport.UNKNOWN)
        facts = {
            "support": row["support"],
            "locations": _sorted_locations(row["locations"]),
            **{f"feature:{key}": value for key, value in row["features"].items()},
        }
        _record_requirement(
            issues,
            subject,
            "requires:path",
            FeatureSupport.SUPPORTED,
            row["support"],
            row["support"],
            required=required,
        )
        _record_requirement(
            issues,
            subject,
            "requires:locations",
            _sorted_locations(relation["allowed_locations"]),
            facts["locations"],
            _check_locations(relation["allowed_locations"], row["locations"]),
            required=required,
        )
        for feature in relation["requirements"]:
            state = row["features"].get(feature, FeatureSupport.UNKNOWN)
            _record_requirement(
                issues,
                subject,
                f"requires:feature:{feature}",
                FeatureSupport.SUPPORTED,
                state,
                state,
                required=required,
            )
        _compare_values(issues, subject, expected, facts, required=required)

    required_issues = {row["status"] for row in issues if row["required"]}
    status = (
        "POLICY_BLOCKED"
        if "REQUIREMENT_VIOLATED" in required_issues
        else "DRIFT"
        if "DIFFERS" in required_issues
        else "INCOMPLETE"
        if "MISSING" in required_issues
        else "REVIEW_REQUIRED"
        if "NEW_INFORMATION" in required_issues
        else "INCOMPLETE"
        if assumption_status == "NEEDS_EVIDENCE"
        else "REVIEW_REQUIRED"
        if assumption_status == "INCOMPATIBLE"
        else "MATCH_WITHIN_INPUT"
    )
    return {
        "version": 1,
        "mode": "unverified_forecast_readback",
        "status": status,
        "scenario_digest": expect_digest,
        "readback_digest": sha256(readback_json.encode()).hexdigest(),
        "candidate_id": candidate_id,
        "input_assumption_status": assumption_status,
        "observed_at": observed_at,
        "issues": issues,
        "live_verified": False,
        "authorizes_execution": False,
    }
