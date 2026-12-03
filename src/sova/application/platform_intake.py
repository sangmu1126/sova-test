"""Prepare exact six-area evidence requirements for a proposed placement."""

from datetime import datetime
from hashlib import sha256

from sova.application.platform_forecast import MAX_FORECAST_BYTES, _fields, _table, forecast_platform
from sova.domain.contracts import ContractError, ResourceScope, canonical_json, digest, identifier, utc
from sova.domain.evidence import Gate, RevisionSet
from sova.domain.migration_program import six_area_program
from sova_security.contracts.authority import require_accept


def _time(value):
    if not isinstance(value, str):
        raise ContractError("Intake needs aware timestamps")
    return utc(datetime.fromisoformat(value))


def build_placement_intake(scenario, binding, *, expect_digest, now):
    forecast = forecast_platform(scenario)
    canonical = canonical_json(binding, limit=MAX_FORECAST_BYTES)
    _fields(binding, "version scenario_digest candidate_id tenant issued_at valid_until units")
    if (
        type(binding["version"]) is not int or binding["version"] != 1
        or forecast["scenario_digest"] != digest(expect_digest)
        or binding["scenario_digest"] != expect_digest
    ):
        raise ContractError("Intake must bind the exact forecast scenario")
    selected = next(
        (row for row in forecast["candidates"] if row["id"] == binding["candidate_id"]), None
    )
    if selected is None:
        raise ContractError("Unknown intake candidate")
    identifier(binding["tenant"], "tenant")
    issued_at, valid_until = _time(binding["issued_at"]), _time(binding["valid_until"])
    moving = {
        row["id"]: row for row in selected["resources"] if row["offer_id"] != row["source_offer_id"]
    }
    definitions = _table(
        binding["units"], "id members source_resource target_resource revisions", "id",
        minimum=1, maximum=32,
    )
    units, owners, scopes = [], {}, set()
    for name, unit in sorted(definitions.items()):
        members = unit["members"]
        if not isinstance(members, list) or not members:
            raise ContractError("Intake unit needs moving workload members")
        names = {identifier(member) for member in members}
        if len(names) != len(members) or not names <= moving.keys() or names & owners.keys():
            raise ContractError("Intake units must partition all moving workloads")
        directions = {
            (moving[member]["source_environment"], moving[member]["environment"])
            for member in names
        }
        if len(directions) != 1:
            raise ContractError("Each intake unit needs exactly one direction")
        source, target = next(iter(directions))
        a = ResourceScope(binding["tenant"], forecast["application"], source, unit["source_resource"])
        b = ResourceScope(binding["tenant"], forecast["application"], target, unit["target_resource"])
        if a in scopes or b in scopes:
            raise ContractError("Intake units cannot reuse another unit's registration scope")
        scopes.update((a, b))
        revisions = unit["revisions"]
        _fields(revisions, "source configuration policy environment")
        program = six_area_program(
            a, b, RevisionSet(**revisions), issued_at=issued_at, valid_until=valid_until,
        )
        # Local inputs cannot authenticate evidence and cannot satisfy any obligation.
        verification = program.assess((), Gate.POSTFLIGHT, now=now)
        document = program.document
        units.append({
            "id": name,
            "members": sorted(names),
            "source_scope": document["source_scope"],
            "target_scope": document["target_scope"],
            "revisions": dict(revisions),
            "program_digest": verification["program_digest"],
            "requirements": _requirements(verification["areas"], document["requirements"]),
        })
        owners.update(dict.fromkeys(names, name))
    if owners.keys() != moving.keys():
        raise ContractError("Intake units must partition all moving workloads")
    cross_unit_writes = [
        {
            "dependency": link["id"], "writer_unit": owners.get(link["from"]),
            "storage_unit": owners.get(link["to"]),
        }
        for link in scenario["relations"]
        if link["required"] and link["kind"] == "writes"
        and owners.get(link["from"]) != owners.get(link["to"])
    ]
    return {
        "schema_version": 1,
        "mode": "placement_intake_draft",
        "status": "NEEDS_EVIDENCE",
        "scenario_digest": expect_digest,
        "binding_digest": sha256(canonical.encode()).hexdigest(),
        "candidate_id": selected["id"],
        "placement_status": selected["status"],
        "issued_at": issued_at.isoformat(),
        "valid_until": valid_until.isoformat(),
        "units": units,
        "unsettled_write_boundaries": sorted(cross_unit_writes, key=lambda row: row["dependency"]),
        "gate_accepted": False,
        "live_verified": False,
        "authorizes_execution": False,
    }


def _requirements(areas, requirements):
    verifier_by_id = {row["id"]: row["verifier"] for row in requirements}
    return [
        {
            **area,
            "requirements": [
                {**row, "verifier": verifier_by_id[row["id"]]}
                for row in area["requirements"]
            ],
        }
        for area in areas
    ]


class PlacementIntakeApprovalCheck:
    """Check one intake unit against the host's registered phase, evidence and approval."""

    def __init__(self, *, phases, authorize, authenticate_intake, evidence_provider, clock):
        self.phases = phases
        self.authorize = authorize
        self.authenticate_intake = authenticate_intake
        self.evidence_provider = evidence_provider
        self.clock = clock

    def check(self, actor, scenario, binding, *, scenario_digest, unit_id, plan_id, approval_id):
        intake = build_placement_intake(
            scenario, binding, expect_digest=scenario_digest, now=self.clock(),
        )
        unit = placement_intake_unit(intake, unit_id)
        source = ResourceScope(**unit["source_scope"])
        target = ResourceScope(**unit["target_scope"])
        for scope in (source, target):
            require_accept(self.authorize, actor, scope, "migration:assess")
        require_accept(
            self.authenticate_intake, target, plan_id, unit_id, intake["binding_digest"],
        )
        evidence = self.evidence_provider(target, unit["program_digest"])
        if type(evidence) is not tuple or len(evidence) > 4096:
            raise ContractError("Immutable evidence snapshot required")
        checked = self.phases.check_plan(
            target.application_id, plan_id, approval_id,
            evidence=evidence, expected_program_digest=unit["program_digest"],
        )
        return {
            "unit_id": unit_id,
            "binding_digest": intake["binding_digest"],
            "program_digest": unit["program_digest"],
            "checked_gate": checked.gate.gate.name,
            "gate_accepted": checked.gate.accepted,
            "unsettled_write_boundaries": intake["unsettled_write_boundaries"],
            "authorizes_execution": False,
        }


def placement_intake_unit(intake, unit_id):
    identifier(unit_id, "placement intake unit")
    for unit in intake["units"]:
        if unit["id"] == unit_id:
            return unit
    raise ContractError("Unknown placement intake unit")
