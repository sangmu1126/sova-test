"""Operator-bound capability observations. Admission uses protection parity attestations."""

from datetime import datetime, timedelta

from sova.domain.contracts import ContractError, utc

CHECKS = ("current_value", "sibling_denied", "rotation_readback", "old_version_denied")
PROVIDERS = ("aws", "gcp")
STATUSES = {"verified", "failed", "unverified"}
UNAVAILABLE = {
    "state": "unavailable",
    "reason": "collector_record_invalid_or_unreadable",
}


def read_destination_capabilities(spec, scope, now, load):
    try:
        raw, record_digest = load(spec["file"])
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
        return dict(UNAVAILABLE)
