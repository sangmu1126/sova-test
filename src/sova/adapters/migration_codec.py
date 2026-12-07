"""Strict, bounded reconstruction of immutable six-area programs."""

from datetime import datetime

from sova.adapters.plan_codec import fields
from sova.domain.contracts import ContractError, ResourceScope, canonical_json, digest
from sova.domain.evidence import Gate, RevisionSet, VerificationObligation
from sova.domain.migration_program import (
    MigrationArea,
    MigrationProgram,
    ProgramRequirement,
)


def decode_migration_program(value):
    version = value.get("schema_version") if type(value) is dict else None
    if type(version) is not int or version not in (1, 2, 3):
        raise ContractError("Unsupported stored program schema")
    common = ("schema_version", "source_scope", "target_scope", "revisions", "issued_at",
              "valid_until", "requirements")
    if version >= 2:
        common += ("run_digest",)
    if version == 3:
        common += ("verifier_issuers", "service_contract_digest")
    fields(value, common)
    canonical_json(value, limit=131072)
    if version >= 2:
        digest(value["run_digest"])
    if version == 3:
        digest(value["service_contract_digest"])
    issuers = value.get("verifier_issuers", {})
    if version == 3 and (type(issuers) is not dict or not 1 <= len(issuers) <= 64):
        raise ContractError("Bounded stored verifier channels required")
    requirements = value["requirements"]
    if type(requirements) is not list or not 1 <= len(requirements) <= 256:
        raise ContractError("Bounded stored program requirements required")
    scopes = ("tenant_id", "application_id", "environment_id", "resource_id")
    fields(value["source_scope"], scopes)
    fields(value["target_scope"], scopes)
    fields(value["revisions"], ("source", "configuration", "policy", "environment"))
    rows = []
    try:
        for r in requirements:
            fields(
                r, ("area", "id", "scope", "gate", "verifier", "required", "objective")
            )
            fields(r["scope"], scopes)
            if type(r["gate"]) is not int:
                raise ContractError("Stored program gate must be an integer")
            rows.append(
                ProgramRequirement(
                    MigrationArea(r["area"]),
                    VerificationObligation(
                        r["id"],
                        ResourceScope(**r["scope"]),
                        Gate(r["gate"]),
                        r["verifier"],
                        r["required"],
                    ),
                    r["objective"],
                )
            )
        return MigrationProgram(
            ResourceScope(**value["source_scope"]),
            ResourceScope(**value["target_scope"]),
            RevisionSet(**value["revisions"]),
            datetime.fromisoformat(value["issued_at"]),
            datetime.fromisoformat(value["valid_until"]),
            tuple(rows),
            run_digest=value.get("run_digest"),
            verifier_issuers=tuple(sorted(issuers.items())),
            service_contract_digest=value.get("service_contract_digest"),
        )
    except (ValueError, TypeError, KeyError) as exc:
        raise ContractError("Invalid stored migration program") from exc
