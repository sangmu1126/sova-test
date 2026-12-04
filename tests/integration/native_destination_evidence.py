"""Evidence writer for the opt-in native Linux trial; only measured rows are populated."""

from dataclasses import replace
from datetime import UTC, datetime
import hashlib
import os
from pathlib import Path

from sova.domain.contracts import canonical_json
from sova.service.destination_capabilities import (
    COMPARISON_SCOPE, CONTROL_IDS, OPTIONS, OPTION_CHECKS, SIDES,
)
from sova.service.operational_reads import OperationalReadModels


def _private(path, body):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as out:
        out.write(canonical_json(body, limit=65536) + "\n")


def write_report(directory, *, tenant, app, target, observations):
    """The local source served real orders during the same cutover trial."""
    directory = Path(directory).absolute()
    directory.mkdir(mode=0o700, exist_ok=False)
    source = replace(target, profile_id=target.profile_id + "-source")
    direction = {
        name: {"environment_id": p.profile_id, "provider": p.provider,
               "backend": p.compute_backend, "profile_sha256": p.fingerprint}
        for name, p in (("source", source), ("target", target))
    }
    at = datetime.now(UTC)
    unknown = {"status": "unverified", "observed_at": None, "evidence_sha256": None}
    controls = {key: {side: unknown.copy() for side in SIDES} for key in CONTROL_IDS}
    for key, facts in observations.items():
        # A single process restart is evidence for only one failure mode.
        status = "partial" if key == "availability-recovery" else "verified"
        payload = {"tenant_id": tenant, "application_id": app, "direction": direction,
                   "control": key, "subject": "target", "observed_at": at.isoformat(),
                   "status": status, "facts": facts}
        evidence_path = directory / (key + ".json")
        _private(evidence_path, payload)
        controls[key]["target"] = {
            "status": status, "observed_at": at.isoformat(),
            "evidence_sha256": hashlib.sha256(evidence_path.read_bytes()).hexdigest(),
        }
    report = directory / "comparison.json"
    registration = {
        "tenant_id": tenant, "application_id": app, "health": None, "cost": None,
        "destination_capabilities": {
            "file": str(report), "run_id": target.profile_id, "direction": direction,
            "assessment_scope": "fixture_runtime",
        },
    }
    _private(report, {
        "version": 2, "scope": COMPARISON_SCOPE, "assessment_scope": "fixture_runtime",
        "tenant_id": tenant, "application_id": app, "run_id": target.profile_id,
        "observed_at": at.isoformat(), "direction": direction, "controls": controls,
        "options": {name: {"profile_sha256": None, "checks": {key: unknown.copy() for key in OPTION_CHECKS}}
                    for name in OPTIONS},
        "cleanup_verified": True,
    })
    _private(directory / "read-model.json", {"version": 1, "applications": [registration]})
    frame = OperationalReadModels([registration], clock=lambda: at).read(tenant, app)
    actual = frame["destination_capabilities"]
    assert actual["authorizes_execution"] is False
    assert all(actual["controls"][key]["target"]["status"] == controls[key]["target"]["status"]
               for key in observations)
