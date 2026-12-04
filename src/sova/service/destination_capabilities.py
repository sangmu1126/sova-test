"""Operator-bound capability observations. Admission uses protection parity attestations."""

from datetime import datetime, timedelta

from sova.domain.contracts import ContractError, digest, identifier, utc
from sova.domain.environments import Provider
from sova.domain.protection_profiles import production_protection_profile

CHECKS = ("current_value", "sibling_denied", "rotation_readback", "old_version_denied")
PROVIDERS = ("aws", "gcp")
STATUSES = {"verified", "failed", "unverified"}
COMPARISON_STATUSES = STATUSES | {"partial"}
COMPARISON_SCOPE = "destination_control_comparison"
ASSESSMENT_SCOPES = ("fixture_runtime", "registered_runtime")
SIDES = ("source", "target")
PROTECTION_IDS = tuple(o.objective_id for o in production_protection_profile().objectives)
CONTROL_IDS = (*PROTECTION_IDS, "observability-delivery", "availability-recovery")
OPTIONS = ("managed_database", "managed_object_storage", "local_inference")
OPTION_CHECKS = ("functionality", "residency", "protection", "recovery", "cost")
_UNKNOWN = {"status": "unverified", "observed_at": None, "evidence_sha256": None}
UNAVAILABLE = {
    "state": "unavailable",
    "reason": "collector_record_invalid_or_unreadable",
}


def _exact(data, fields):
    return type(data) is dict and data.keys() == set(fields)


def check_capability_registration(spec):
    if _exact(spec, ("file", "run_id")):
        identifier(spec["run_id"])
        return
    if not _exact(spec, ("file", "run_id", "direction", "assessment_scope")):
        raise ContractError("Exact capability report registration required")
    identifier(spec["run_id"])
    if spec["assessment_scope"] not in ASSESSMENT_SCOPES:
        raise ContractError("Known destination assessment scope required")
    pair = spec["direction"]
    if not _exact(pair, SIDES):
        raise ContractError("Exact source and target registrations required")
    for side in SIDES:
        endpoint = pair[side]
        if not _exact(endpoint, ("environment_id", "provider", "backend", "profile_sha256")):
            raise ContractError("Exact destination profile binding required")
        if type(endpoint["provider"]) is not str or endpoint["provider"] not in set(Provider):
            raise ContractError("Known destination provider required")
        identifier(endpoint["environment_id"])
        identifier(endpoint["backend"])
        digest(endpoint["profile_sha256"])
    if (pair["source"]["environment_id"] == pair["target"]["environment_id"]
            or pair["source"]["profile_sha256"] == pair["target"]["profile_sha256"]):
        raise ContractError("Distinct source and target registrations required")


def _observation(raw, report_time, now):
    if not _exact(raw, _UNKNOWN) or type(raw["status"]) is not str or raw["status"] not in COMPARISON_STATUSES:
        raise ContractError("Invalid destination observation")
    if raw["status"] == "unverified":
        if raw != _UNKNOWN:
            raise ContractError("Unverified result cannot carry a verified observation")
        return raw | {"state": "unverified"}
    digest(raw["evidence_sha256"])
    seen = utc(datetime.fromisoformat(raw["observed_at"]))
    if seen > report_time or seen > now:
        raise ContractError("Future destination evidence")
    valid_until = seen + timedelta(hours=1)
    return raw | {"state": "fresh" if now < valid_until else "historical",
                  "valid_until": valid_until.isoformat()}


def _comparison(row):
    source, target = (row[key] for key in SIDES)
    if target["state"] == "fresh" and target["status"] == "failed":
        return "failed"
    if (source["state"] != "fresh" or source["status"] not in {"verified", "failed"}
            or target["state"] != "fresh" or target["status"] != "verified"):
        return "unverified"
    return "improved" if source["status"] == "failed" else "maintained"


def _read_comparison(raw, record_digest, spec, scope, now):
    if (not _exact(raw, ("version", "scope", "tenant_id", "application_id", "run_id",
                         "observed_at", "direction", "controls", "options", "cleanup_verified",
                         "assessment_scope"))
            or type(raw["version"]) is not int or raw["version"] != 2
            or raw["scope"] != COMPARISON_SCOPE or raw["assessment_scope"] != spec["assessment_scope"]
            or (raw["tenant_id"], raw["application_id"], raw["run_id"]) != (*scope, spec["run_id"])
            or raw["direction"] != spec["direction"] or type(raw["cleanup_verified"]) is not bool
            or not _exact(raw["controls"], CONTROL_IDS) or not _exact(raw["options"], OPTIONS)):
        raise ContractError("Unexpected destination comparison or scope binding")
    timestamp = utc(datetime.fromisoformat(raw["observed_at"]))
    if timestamp > now:
        raise ContractError("Future destination comparison")
    controls = {}
    for control in CONTROL_IDS:
        provided = raw["controls"][control]
        if not _exact(provided, SIDES):
            raise ContractError("Both destination control observations required")
        sides = {side: _observation(provided[side], timestamp, now) for side in SIDES}
        controls[control] = sides | {"comparison": _comparison(sides)}
    options = {}
    for name in OPTIONS:
        candidate = raw["options"][name]
        if not _exact(candidate, ("profile_sha256", "checks")) or not _exact(candidate["checks"], OPTION_CHECKS):
            raise ContractError("Exact destination option checklist required")
        checks = {key: _observation(candidate["checks"][key], timestamp, now) for key in OPTION_CHECKS}
        profile = candidate["profile_sha256"]
        if profile is not None:
            digest(profile)
        elif any(check["state"] != "unverified" for check in checks.values()):
            raise ContractError("Observed option requires a bound candidate profile")
        state = "needs_evidence"
        if any(check["state"] == "fresh" and check["status"] == "failed" for check in checks.values()):
            state = "blocked"
        elif all(check["state"] == "fresh" and check["status"] == "verified" for check in checks.values()):
            state = "reviewable"
        options[name] = {"state": state, "checks": checks, "profile_sha256": profile}
    return {
        "scope": COMPARISON_SCOPE, "state": "fresh" if now < timestamp + timedelta(hours=1) else "historical",
        "observed_at": timestamp.isoformat(), "valid_until": (timestamp + timedelta(hours=1)).isoformat(),
        "record_sha256": record_digest, "assessment_scope": raw["assessment_scope"],
        "direction": raw["direction"], "controls": controls, "options": options,
        "cleanup_verified": raw["cleanup_verified"], "authorizes_execution": False,
    }


def read_destination_capabilities(spec, scope, now, load):
    try:
        raw, record_digest = load(spec["file"])
        if "direction" in spec:
            return _read_comparison(raw, record_digest, spec, scope, now)
        fields = {
            "version",
            "tenant_id",
            "application_id",
            "run_id",
            "observed_at",
            "scope",
            "providers",
            "cleanup_verified",
        }
        if (
            type(raw) is not dict
            or raw.keys() != fields
            or type(raw["version"]) is not int
            or raw["version"] != 1
            or raw["scope"] != "synthetic_managed_secret"
            or (raw["tenant_id"], raw["application_id"], raw["run_id"])
            != (*scope, spec["run_id"])
            or type(raw["cleanup_verified"]) is not bool
        ):
            raise ContractError("Unexpected capability record or binding")
        timestamp = utc(datetime.fromisoformat(raw["observed_at"]))
        if timestamp > now:
            raise ContractError("Future capability record")
        providers = raw["providers"]
        if type(providers) is not dict or providers.keys() != set(PROVIDERS):
            raise ContractError("Both managed secret providers required")
        for checks in providers.values():
            if (
                type(checks) is not dict
                or checks.keys() != set(CHECKS)
                or any(
                    type(value) is not str or value not in STATUSES
                    for value in checks.values()
                )
            ):
                raise ContractError("Unexpected capability check or result")
        valid_until = timestamp + timedelta(hours=1)
        return {
            "state": "fresh" if now < valid_until else "historical",
            "observed_at": timestamp.isoformat(),
            "valid_until": valid_until.isoformat(),
            "record_sha256": record_digest,
            "scope": raw["scope"],
            "cleanup_verified": raw["cleanup_verified"],
            "providers": providers,
            "authorizes_execution": False,
        }
    except (OSError, ValueError, TypeError, KeyError, ContractError):
        return UNAVAILABLE | ({"scope": COMPARISON_SCOPE} if "direction" in spec else {})
