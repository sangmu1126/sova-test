"""C0-C11 plan compilation for PLANNED_SINGLE_AUTHORITY. Never authorizes.

The compiler re-derives every input decision itself instead of trusting result
dictionaries: contract registration (C0), the evidence-bound boundary (C1-C2)
and the directional qualification (C3) are evaluated here with the caller's
authenticator and trusted clock. It then checks the contract constraints it can
decide (C4), expands a strategy template into a typed handoff DAG (C5-C7),
binds verification obligations and recovery boundaries (C8), checks internal
consistency (C10), and freezes a digest over the semantic inputs (C11).

Constraints that need measurements (target security controls, residency,
write-pause budget, restore test) become execution-gate obligations; they are
never assumed satisfied. Lowering to environment commands (C9) and approval
(C12) are separate. A COMPILED plan is not an execution right.
"""

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import re

from sova.domain.capability_catalog import (
    CapabilityManifest,
    EnvironmentProfile,
    EvidenceGrade,
    StrategyQualification,
    assess_strategy,
)
from sova.domain.contracts import ContractError, canonical_json, utc
from sova.domain.environments import LINUX_VM_OCI, VM_READINESS, Provider
from sova.domain.evidence import Gate, RevisionSet
from sova.domain.identity_contract import evaluate_identity
from sova.domain.migration_program import (CLIENT_COMPLETION_VERIFIER, MigrationProgram, MigrationProgramReference,
                                           program_run_digest)
from sova.domain.migration_units import DependencySnapshot, analyze_boundary
from sova.domain.service_contracts import MigrationProfile, ServiceContract
from sova.domain.system_graph import ResourceKind


COMPILER_VERSION = "sova-plan-compiler.v4"  # v4: category-bound placement obligations
# Target controls whose test needs the business data on the target (ADR-0003).
DATA_BOUND_CONTROLS = frozenset({"tested_restore"})
MAX_PLAN_BYTES = 262144
PRE, POST = "pre_activation", "post_activation_intent"


@dataclass(frozen=True, slots=True)
class TemplateStep:
    step_id: str
    phase: str  # §15.2 handoff state reached when the step's ensures hold
    operation: str | None  # adapter operation; None is a platform-owned step
    requires: tuple[str, ...]
    ensures: tuple[str, ...]
    boundary: str


def _step(step_id, phase, operation, requires, ensures, boundary=PRE):
    return TemplateStep(step_id, phase, operation, requires, ensures, boundary)


_STAGE = _step(
    "stage_target", "TARGET_PREPARED", "stage_target",
    ("approved_preparation_scope", "residency_verified"),
    ("target_prepared", "target_business_writes_disabled"),
)
_PAUSE = _step(
    "pause_admission", "QUIESCING", "pause_admission",
    ("approval_matches_plan_revision", "cutover_budget_current",
     "external_effects_reconcilable"),
    ("new_admission_paused", "inflight_work_classified"),
)
_FENCE = _step(
    "fence_source_writes", "SOURCE_FENCED", "fence_writes",
    ("new_admission_paused",),
    ("source_fence_verified_and_latched",),
)
_VERIFY = _step(
    "verify_final_state", "FINAL_STATE_VERIFIED", "verify_content",
    ("source_fence_verified_and_latched", "final_changes_applied"),
    ("business_consistency_verified",),
)
_INTENT = _step(
    "record_activation_intent", "TARGET_ACTIVATION_INTENT", None,
    ("business_consistency_verified", "destination_access_controls_verified",
     "approval_matches_plan_revision"),
    ("activation_intent_durable",),
    POST,
)
_ACTIVATE = _step(
    "activate_target", "TARGET_ACTIVE_OBSERVED", "activate_writer",
    ("activation_intent_durable", "source_fence_verified_and_latched"),
    ("destination_business_writes_enabled_for_current_epoch",
     "source_business_writes_remain_fenced"),
    POST,
)
_ROUTE = _step(
    "commit_route", "ROUTE_CONFIRMED", "commit_route",
    ("destination_business_writes_enabled_for_current_epoch",),
    ("authenticated_route_confirmed", "stale_route_writes_rejected"),
    POST,
)
_STABILIZE = _step(
    "stabilize", "STABILIZING", None,
    ("authenticated_route_confirmed",),
    ("contract_measurements_recorded",),
    POST,
)

# §19.3 Clean failback: a separately approved handoff back to the original
# source. The source here is the current authority (the forward target); the
# return target keeps its forward-plan identity and is verified, not staged.
_RETURN = _step(
    "verify_return_target", "TARGET_PREPARED", "verify_return_target",
    ("approved_failback_scope", "forward_handoff_failback_required"),
    ("return_target_identity_verified", "target_business_writes_disabled"),
)
FAILBACK_STRATEGY = "failback-resync"

TEMPLATES = {
    # §16.1 Offline Copy: the copy happens inside the fenced window.
    "offline-copy": (
        _STAGE, _PAUSE, _FENCE,
        _step("copy_content", "SOURCE_FENCED", "copy_content",
              ("source_fence_verified_and_latched",), ("final_changes_applied",)),
        _VERIFY, _INTENT, _ACTIVATE, _ROUTE, _STABILIZE,
    ),
    # §16.1 Snapshot + CDC: bulk copy before quiesce, final changes after fence.
    "snapshot-cdc": (
        _STAGE,
        _step("start_sync", "SYNCING", "start_sync",
              ("target_prepared",), ("replication_scope_and_start_point_recorded",)),
        _step("check_cutover_ready", "CUTOVER_READY", None,
              ("replication_scope_and_start_point_recorded",),
              ("cutover_budget_current",)),
        _PAUSE, _FENCE,
        _step("apply_final_changes", "SOURCE_FENCED", "apply_final_changes",
              ("source_fence_verified_and_latched",), ("final_changes_applied",)),
        _VERIFY, _INTENT, _ACTIVATE, _ROUTE, _STABILIZE,
    ),
    # Writes accepted by the forward target since activation flow back through
    # the sync and are proven by the final comparison, never assumed (AT-30).
    FAILBACK_STRATEGY: (
        _RETURN,
        _step("start_sync", "SYNCING", "start_sync",
              ("return_target_identity_verified",),
              ("replication_scope_and_start_point_recorded",)),
        _step("check_cutover_ready", "CUTOVER_READY", None,
              ("replication_scope_and_start_point_recorded",),
              ("cutover_budget_current",)),
        _PAUSE, _FENCE,
        _step("apply_final_changes", "SOURCE_FENCED", "apply_final_changes",
              ("source_fence_verified_and_latched",), ("final_changes_applied",)),
        _VERIFY, _INTENT, _ACTIVATE, _ROUTE, _STABILIZE,
    ),
}


def required_operations(strategy_id):
    template = TEMPLATES.get(strategy_id)
    if template is None:
        return None
    return tuple(sorted({s.operation for s in template if s.operation}))


@dataclass(frozen=True, slots=True)
class PlanRevision:
    """Frozen, canonical plan IR. Its digest excludes evaluation time."""

    canonical: str

    @property
    def digest(self):
        return hashlib.sha256(self.canonical.encode()).hexdigest()


def plan_step_ids(template, unit_digest):
    """Stable scoped step IDs available before a migration program is attested."""
    prefix = unit_digest[:16]
    return {step.step_id: f"{prefix}.{i:02d}.{step.step_id}" for i, step in enumerate(template)}


def _blocker(stage, code, **detail):
    return {"stage": stage, "code": code, **detail}


def _reconcilable(effect):
    return (
        effect["idempotency"] == "required"
        and effect["result_lookup"] == "required"
        and effect["on_unknown"] == "hold"
    )


def _obligations(spec, steps, *, identity_unit=False):
    """``identity_unit``: the unit is an account set, not business data; its
    content is checked by the identity mapping obligations instead."""
    at = {s.step_id: s for s in steps}

    def ob(obligation_id, kind, step_id, **extra):
        if step_id not in at:
            raise ContractError("Compiler consistency violation")
        return {"id": obligation_id, "kind": kind, "required_at": step_id, **extra}

    result = [
        ob("fence.source_writes_denied", "independent_write_denial_probe",
           "fence_source_writes", covers="all_registered_writer_paths"),
        ob("authority.single_writer_after_activation", "authority_readback",
           "activate_target"),
        ob("route.stale_writes_rejected", "stale_route_probe", "commit_route"),
    ]
    placement = "stage_target" if "stage_target" in at else "verify_return_target"
    for category, zones in sorted(spec["residency"].items()):
        if zones:
            result.append(ob(f"residency.{category}", "placement_evidence",
                             placement, category=category, allowed_zones=sorted(zones)))
    if "verify_return_target" in at:
        result.append(ob("failback.return_target_identity", "return_target_check",
                         "verify_return_target",
                         checks=["same_resource_uids", "still_fenced",
                                 "not_restored_from_snapshot"]))
    for name in () if identity_unit else sorted(spec["data"]["protected_sets"]):
        result.append(ob(f"data.{name}", "final_content_comparison",
                         "verify_final_state",
                         comparison_contract=spec["data"]["comparison_contract_ref"]))
    invariants = () if identity_unit else spec["business"]["invariants"]
    for invariant in sorted(invariants, key=lambda i: i["id"]):
        result.append(ob(f"business.{invariant['id']}", "business_invariant",
                         "verify_final_state"))
    # FR-10 and §15.3 (ADR-0003): the target's own controls belong to its
    # preparation (TARGET_PREPARED), and the cutover re-checks that every
    # required condition is still valid. So they are measured at the last step
    # before writes pause, and the activation intent requires that same
    # evidence to be current there (unexpired, no change to the target since),
    # without measuring it again inside the window where writes are paused.
    # A control whose test needs the moved data (a restore drill) moves out of
    # the window only where the data reaches the target before the pause
    # (a sync step); a drill on an empty target would prove nothing.
    order = [s.step_id for s in steps]
    pause = order.index("pause_admission") if "pause_admission" in order else 0
    before_pause = order[pause - 1] if pause > 0 else "record_activation_intent"
    data_before_pause = "start_sync" in order[:pause]
    for control in sorted(spec["security"]["required_controls"]):
        at_step = (before_pause if control not in DATA_BOUND_CONTROLS or data_before_pause
                   else "record_activation_intent")
        result.append(ob(f"security.{control}", "target_control_test", at_step,
                         **({"still_valid_at": "record_activation_intent"}
                            if at_step != "record_activation_intent" else {})))
    effects = () if identity_unit else spec["business"]["external_effects"]
    for effect in sorted(effects, key=lambda e: e["id"]):
        result.append(ob(f"effect.{effect['id']}", "external_result_lookup",
                         "pause_admission"))
    availability = spec["availability"]
    result.append(ob("availability.write_admission_pause", "measured_budget",
                     "stabilize",
                     budget_ms=availability["max_write_admission_pause_ms"]))
    result.append(ob("availability.client_completion_wait", "measured_budget",
                     "stabilize",
                     budget_ms=availability["max_client_completion_wait_ms"]))
    if spec["operations"]["restore_test_required"]:
        result.append(ob("operations.restore_test", "restore_drill", "stabilize"))
    return sorted(result, key=lambda o: o["id"])


_DATA_KINDS = {ResourceKind.DATABASE, ResourceKind.STORAGE, ResourceKind.QUEUE}


def _sets(step, members, resources, *, identity_unit=False):
    """Symbolic read/write sets over the unit's members (§12.5 conflict input).
    In an account unit the identity provider holds what moves; its route is
    the application's issuer setting, not the service's data route."""
    kinds = _DATA_KINDS | ({ResourceKind.IDENTITY} if identity_unit else set())
    data = sorted(m for m in members if resources[m] in kinds)
    route = "route/identity" if identity_unit else "route/unit"
    authority = ["authority/unit"]
    source_data = [f"source/{m}" for m in data]
    target_data = [f"target/{m}" for m in data]
    target_all = [f"target/{m}" for m in members]
    table = {
        "stage_target": ([], target_all),
        "verify_return_target": (target_all, []),
        "start_sync": (source_data, target_data),
        "check_cutover_ready": (authority + source_data + target_data, []),
        "pause_admission": (authority, [f"source/{m}/admission" for m in members]),
        "fence_source_writes": (authority, [f"source/{m}/write-policy" for m in data]),
        "copy_content": (source_data, target_data),
        "apply_final_changes": (source_data, target_data),
        "verify_final_state": (source_data + target_data, []),
        "record_activation_intent": (authority, authority),
        "activate_target": (authority, authority + [f"{t}/write-policy" for t in target_data]),
        "commit_route": (authority, [route]),
        "stabilize": (authority + target_all, []),
    }
    reads, writes = table[step.step_id]
    return sorted(reads), sorted(writes)


def compile_revision(
    contract,
    snapshot,
    *,
    requested_nodes,
    expected_tenant,
    source,
    target,
    manifest,
    qualification,
    rows,
    authenticate,
    clock,
    required_grade=EvidenceGrade.LIVE,
    failback=None,
    migration_program=None,
    program_reference=None,
):
    """C0-C11 for one unit. ``failback`` comes only from ``compile_failback``."""
    if not isinstance(contract, ServiceContract) or not isinstance(
        snapshot, DependencySnapshot
    ):
        raise ContractError("Typed contract and dependency snapshot required")
    if not all(isinstance(p, EnvironmentProfile) for p in (source, target)):
        raise ContractError("Typed environment profiles required")
    if not isinstance(manifest, CapabilityManifest) or not callable(clock):
        raise ContractError("Typed manifest and trusted clock required")
    contract.inspect(expected_tenant=expected_tenant)
    started = utc(clock())
    spec = contract.document["spec"]
    blockers = []
    unsupported = remediation = False

    # C0: an unregistered contract is only a normalized document.
    registered = False
    if callable(authenticate):
        try:
            registered = authenticate(contract) is True
        except Exception:
            registered = False
    if not registered:
        blockers.append(_blocker("C0", "CONTRACT_REGISTRATION_REQUIRED"))

    if contract.profile != MigrationProfile.SINGLE_AUTHORITY:
        unsupported = True
        blockers.append(_blocker("C3", "PROFILE_NOT_COMPILED",
                                 profile=str(contract.profile)))

    # C1-C2: evidence-bound boundary, recomputed here.
    boundary = analyze_boundary(
        contract, snapshot, requested_nodes=requested_nodes,
        expected_tenant=expected_tenant, authenticate=authenticate, clock=clock,
    )
    if boundary["status"] == "MERGE_REQUIRED" and not boundary["blockers"]:
        remediation = True
        blockers.append(_blocker("C2", "BOUNDARY_MERGE_REQUIRED",
                                 additional_members=boundary["additional_members"],
                                 reasons=boundary["coupling_reasons"]))
    for code in boundary["blockers"]:
        blockers.append(_blocker("C2", code))

    # C4 (Part II): identity extension, evaluated here so C3 does not hold it.
    identity = evaluate_identity(contract)
    evaluated = frozenset({"identity"}) if identity is not None else frozenset()
    for code, impact in identity.blockers if identity else ():
        if impact == "UNSUPPORTED":
            unsupported = True
        else:
            remediation = True
        blockers.append(_blocker("C4", code, extension="identity"))

    # ADR-0002: an account set is its own handoff unit, ordered before the data.
    kinds = {r.node_id: r.kind for r in snapshot.graph.resources}
    members = tuple(boundary.get("members") or ())
    identity_unit = bool(members) and all(
        kinds[m] == ResourceKind.IDENTITY for m in members)
    migrating = identity is not None and identity.strategy == "MIGRATE_IDENTITY"
    prerequisite = None
    if identity_unit:
        if not migrating:
            unsupported = True
            blockers.append(_blocker("C4", "IDENTITY_UNIT_REQUIRES_MIGRATE_IDENTITY"))
        if failback is not None:
            # No reverse account migration exists: accounts created at the
            # target after the handoff could not return (ADR-0002, question 3).
            unsupported = True
            blockers.append(_blocker("C3", "IDENTITY_UNIT_FAILBACK_UNSUPPORTED"))
    elif migrating:
        idps = tuple(sorted(n for n, k in kinds.items()
                            if k == ResourceKind.IDENTITY and n not in members))
        if idps:
            accounts = analyze_boundary(
                contract, snapshot, requested_nodes=idps, expected_tenant=expected_tenant,
                authenticate=authenticate, clock=clock)
            if accounts["status"] != "PARTITIONABLE" or any(
                    kinds[m] != ResourceKind.IDENTITY for m in accounts["members"]):
                remediation = True
                blockers.append(_blocker("C2", "IDENTITY_UNIT_BOUNDARY_UNRESOLVED",
                                         identity_nodes=list(idps)))
            else:
                prerequisite = {"members": accounts["members"],
                                "unit_digest": accounts["unit_digest"]}

    # C3: directional capability for exactly this template's operations.
    operations = required_operations(manifest.strategy_id)
    assessment = None
    if operations is None:
        unsupported = True
        blockers.append(_blocker("C3", "STRATEGY_TEMPLATE_UNKNOWN",
                                 strategy=manifest.strategy_id))
    else:
        missing = sorted(set(operations) - set(manifest.operations))
        if missing:
            unsupported = True
            blockers.append(_blocker("C3", "CAPABILITY_OPERATION_UNSUPPORTED",
                                     missing_operations=missing))
        assessment = assess_strategy(
            contract, expected_tenant=expected_tenant, source=source, target=target,
            manifest=manifest, qualification=qualification,
            required_operations=operations, rows=rows, authenticate=authenticate,
            clock=clock, required_grade=required_grade, evaluated_extensions=evaluated,
        )
        if assessment["status"] == "UNSUPPORTED":
            unsupported = True
        if assessment["status"] != "QUALIFIED_CANDIDATE" and not missing:
            blockers.append(_blocker("C3", assessment["reason"]))

    if target.compute_backend == LINUX_VM_OCI and (
        target.provider != Provider.ON_PREM
        or re.fullmatch(r"sha256:[0-9a-f]{64}", dict(target.versions).get("oci-image", "")) is None
    ):
        blockers.append(_blocker("C4", "LINUX_VM_TARGET_IMAGE_BINDING_REQUIRED"))

    # C4: decidable constraints. Unreconcilable external effects cannot be
    # executed unattended (§14.3, §17.4); they need a remediation first.
    for effect in spec["business"]["external_effects"]:
        if not _reconcilable(effect):
            remediation = True
            blockers.append(_blocker("C4", "EXTERNAL_EFFECT_NOT_RECONCILABLE",
                                     effect=effect["id"]))

    # Failback (§19.3): only as the separate plan for a forward handoff that
    # requires it, in exactly the reverse direction, over the same unit.
    if (manifest.strategy_id == FAILBACK_STRATEGY) != (failback is not None):
        unsupported = True
        blockers.append(_blocker("C3", "FAILBACK_REQUIRES_FORWARD_HANDOFF"
                                 if failback is None else "FAILBACK_STRATEGY_REQUIRED"))
    elif failback is not None:
        forward_envs = failback["forward_environments"]
        if (source.profile_id, target.profile_id) != (forward_envs["target"],
                                                      forward_envs["source"]):
            unsupported = True
            blockers.append(_blocker("C3", "FAILBACK_DIRECTION_MISMATCH"))
        if sorted(boundary.get("members") or ()) != sorted(failback["return_resources"]):
            remediation = True
            blockers.append(_blocker("C2", "FAILBACK_UNIT_MISMATCH"))

    finished = utc(clock())
    if finished < started:
        blockers.append(_blocker("C11", "CLOCK_REGRESSION"))
    inputs = {
        "contract_digest": contract.fingerprint,
        "snapshot_id": snapshot.snapshot_id,
        "snapshot_digest": snapshot.fingerprint,
        # Changes observed after this instant are not reflected in the plan (INV-08).
        "snapshot_observed_at": utc(snapshot.graph.observed_at).isoformat(),
        "unit_digest": boundary["unit_digest"],
        "manifest_digest": manifest.fingerprint,
        "qualification_digest": qualification.fingerprint
        if isinstance(qualification, StrategyQualification) else None,
        "source_profile_digest": source.fingerprint,
        "target_profile_digest": target.fingerprint,
    }
    required = spec["security"].get("program_gate_required") and failback is None
    if required or program_reference is not None:
        step_ids = plan_step_ids(TEMPLATES.get(manifest.strategy_id, ()), boundary["unit_digest"]) if boundary["unit_digest"] else {}
        expected_run_operations = (step_ids.get("commit_route"), step_ids.get("stabilize"))
        expected_revisions = (RevisionSet(*(inputs[name] for name in (
            "contract_digest", "manifest_digest", "qualification_digest", "snapshot_digest",
        ))) if inputs["qualification_digest"] is not None else None)
        if (not isinstance(migration_program, MigrationProgram)
                or not isinstance(program_reference, MigrationProgramReference)
                or migration_program.fingerprint != program_reference.program_sha256
                or migration_program.run_digest != program_run_digest(program_reference.run)
                or (program_reference.cutover_operation_id, program_reference.postcheck_operation_id) != expected_run_operations
                or migration_program.service_contract_digest != contract.fingerprint
                or migration_program.revisions != expected_revisions
                or (migration_program.source_scope.tenant_id, migration_program.source_scope.application_id)
                    != (contract.tenant_id, contract.service_id)
                or (migration_program.source_scope.environment_id, migration_program.target_scope.environment_id)
                    != (source.profile_id, target.profile_id)
                or not migration_program.issued_at <= finished < migration_program.valid_until
                or not any(req.obligation.verifier_version == CLIENT_COMPLETION_VERIFIER and req.obligation.due_gate == Gate.POSTFLIGHT
                           for req in migration_program.requirements)):
            blockers.append(_blocker("C4", "QUALIFICATION_PROGRAM_REQUIRED",
                                     cutover_operation_id=expected_run_operations[0],
                                     postcheck_operation_id=expected_run_operations[1]))
        else:
            inputs["program_gate"] = program_reference.document | {"valid_until": migration_program.valid_until.isoformat()}
    if "protection_policies" in spec["security"]:
        policy = next((entry["policy_sha256"] for entry in spec["security"]["protection_policies"]
                       if (entry["source_environment"], entry["target_environment"])
                       == (source.profile_id, target.profile_id)), None)
        if policy is None:
            blockers.append(_blocker("C4", "DIRECTIONAL_PROTECTION_POLICY_REQUIRED"))
        else:
            inputs["protection_policy_digest"] = policy
    if unsupported:
        status = "UNSUPPORTED"
    elif remediation:
        status = "REQUIRES_REMEDIATION"
    elif blockers:
        status = "NEEDS_EVIDENCE"
    else:
        status = "COMPILED"
    plan = None
    if status == "COMPILED":
        plan = _freeze(contract, snapshot, boundary, manifest, qualification,
                       source, target, inputs, spec, identity, failback,
                       identity_unit=identity_unit, prerequisite=prerequisite)
    return plan, {
        "schema_version": 1,
        "compiler_version": COMPILER_VERSION,
        "status": status,
        "blockers": sorted(blockers, key=lambda b: (b["stage"], b["code"])),
        "inputs": inputs,
        "plan_digest": plan.digest if plan else None,
        "plan": json.loads(plan.canonical) if plan else None,
        "approval_available": plan is not None,
        "executable": False,
        "authorizes_execution": False,
        "evaluated_at": finished.isoformat(),
    }


def _freeze(contract, snapshot, boundary, manifest, qualification, source, target,
            inputs, spec, identity=None, failback=None, *, identity_unit=False,
            prerequisite=None):
    members = tuple(boundary["members"])
    resources = {r.node_id: r.kind for r in snapshot.graph.resources}
    scopes = {r.node_id: r.scope.environment_id for r in snapshot.graph.resources}
    uids = dict(snapshot.resource_uids)
    template = TEMPLATES[manifest.strategy_id]
    ids = plan_step_ids(template, boundary["unit_digest"])
    obligations = _obligations(spec, template, identity_unit=identity_unit)
    if target.compute_backend == LINUX_VM_OCI:
        # Measure before progress can reach source quiescence and again at the
        # platform-owned intent step, before the worker can enable target writes.
        for name, step in (
            ("prepared", template[0].step_id),
            ("pre_activation", "record_activation_intent"),
        ):
            obligations.append({
                "id": "runtime.linux_vm." + name,
                "kind": VM_READINESS,
                "required_at": step,
                "environment_id": target.profile_id,
                "profile_digest": target.fingerprint,
                "image_id": dict(target.versions)["oci-image"],
                "app_side": "source" if failback else "target",
            })
    # §14.4: existing automation that writes a member must be verifiably paused
    # before the platform's first source write; the plan names it for approval.
    controlled = {}
    for node, controller in snapshot.controllers:
        if node in members:
            controlled.setdefault(controller, []).append(node)
    for controller, nodes in sorted(controlled.items()):
        obligations.append({"id": f"controller.{controller}.paused",
                            "kind": "controller_pause_check",
                            "required_at": "pause_admission", "members": sorted(nodes)})
    obligations.sort(key=lambda o: o["id"])
    if identity is not None:
        steps = {s.step_id for s in template}
        for o in identity.obligations:
            o = dict(o)
            if identity_unit and o["required_at"] == "record_activation_intent":
                # Target sign-in opens only with this unit's activation, so the
                # flow tests confirm it afterwards; the data unit still gates on
                # them before its own activation.
                o["required_at"] = "stabilize"
            if o["required_at"] not in steps:
                raise ContractError("Compiler consistency violation")
            obligations.append(o)
        obligations.sort(key=lambda o: o["id"])
    if prerequisite is not None:
        # The data unit activates only after the account unit completed (ADR-0002).
        obligations.append({"id": "identity.unit_handoff_complete",
                            "kind": "unit_handoff_complete",
                            "required_at": "record_activation_intent",
                            "unit_digest": prerequisite["unit_digest"],
                            "members": list(prerequisite["members"])})
        obligations.sort(key=lambda o: o["id"])
    evidence_by_step = {}
    for o in obligations:
        evidence_by_step.setdefault(o["required_at"], []).append(o["id"])
        if o.get("still_valid_at"):  # the same evidence, re-checked there, not re-measured
            evidence_by_step.setdefault(o["still_valid_at"], []).append(o["id"])
    operations, previous = [], None
    for step in template:
        reads, writes = _sets(step, members, resources, identity_unit=identity_unit)
        operations.append({
            "operation_id": ids[step.step_id],
            "kind": step.step_id,
            "phase": step.phase,
            "adapter": None if step.operation is None else {
                "adapter_id": manifest.adapter_id,
                "adapter_version": manifest.adapter_version,
                "adapter_digest": manifest.adapter_digest,
                "manifest_digest": manifest.fingerprint,
                "operation": step.operation,
            },
            "read_set": reads,
            "write_set": writes,
            "requires": sorted(step.requires),
            "ensures": sorted(step.ensures),
            "depends_on": [] if previous is None else [previous],
            "idempotency": {"key_scope": "tenant+execution+operation",
                            "same_key_different_input": "reject"},
            "on_uncertain": "observe_or_safe_hold",
            "recovery_boundary": step.boundary,
            "required_evidence": sorted(evidence_by_step.get(step.step_id, [])),
        })
        previous = ids[step.step_id]
    for o in obligations:
        o["required_at"] = ids[o["required_at"]]
        if o.get("still_valid_at"):
            o["still_valid_at"] = ids[o["still_valid_at"]]
    valid_until = min(qualification.expires_at, snapshot.graph.valid_until)
    if "program_gate" in inputs:
        valid_until = min(valid_until, datetime.fromisoformat(inputs["program_gate"]["valid_until"]))
    document = {
        "schema_version": 1,
        "kind": "MigrationPlanRevision",
        "compiler_version": COMPILER_VERSION,
        "tenant_id": contract.tenant_id,
        "service_id": contract.service_id,
        "profile": str(contract.profile),
        "inputs": inputs,
        "unit": {"members": list(members), "unit_digest": boundary["unit_digest"]},
        "environments": {"source": source.profile_id, "target": target.profile_id},
        "resources": {
            node: {
                "kind": str(resources[node]),
                "environment": scopes[node],
                "resource_uid": uids[node],
            }
            for node in members
        },
        "strategy": {"strategy_id": manifest.strategy_id,
                     "strategy_version": manifest.strategy_version,
                     "evidence_grade": str(qualification.grade)},
        "operations": operations,
        "obligations": obligations,
        "recovery": {
            PRE: "ABORT_ONLY_AFTER_TARGET_INACTIVE_VERIFIED_THEN_RESTORE_SOURCE_ADMISSION",
            POST: "SAFE_HOLD_ON_UNCERTAINTY_FAILBACK_REQUIRES_SEPARATE_PLAN",
            "source_auto_reopen_after_possible_activation": "forbidden",
            "source_retirement": "separate_approval_required",
            "cleanup": "owned_uid_scoped_temporary_resources_only",
        },
        "approval_policy": {
            "scope": "processing_authority_handoff",
            "separation_of_duties": spec["approval"]["separation_of_duties"],
            "high_risk_handoff": spec["approval"]["high_risk_handoff"],
        },
        "deferred": {
            "lowering": "C9_NOT_LOWERED",
            "exit_contract": {"remove": sorted(spec["exit"]["remove"]),
                              "allowed_remaining": sorted(spec["exit"]["allowed_remaining"]),
                              "identity": None if identity is None else identity.document},
            "remaining_strategy_decisions": boundary["remaining_strategy_decisions"],
        },
        "valid_until": utc(valid_until).isoformat(),
    }
    if controlled:
        document["controllers"] = {
            "paused_before": "pause_admission",
            "write_ownership": {c: sorted(n) for c, n in sorted(controlled.items())},
            "handback": "separate_approval_required_never_resume_against_source",
        }
    if failback is not None:
        document["failback_of"] = {
            key: failback[key] for key in (
                "forward_compiled_digest", "forward_plan_digest", "forward_unit_digest",
                "forward_epoch", "forward_environments", "return_resources", "reason")
        }
    _check_consistency(document, members)
    return PlanRevision(canonical_json(document, limit=MAX_PLAN_BYTES))


def _check_consistency(document, members):
    """C10 internal invariants; a violation is a compiler defect, not a status."""
    ops = document["operations"]
    ids = [o["operation_id"] for o in ops]
    if len(set(ids)) != len(ids):
        raise ContractError("Compiler consistency violation")
    seen = set()
    for op in ops:
        if any(d not in seen for d in op["depends_on"]):
            raise ContractError("Compiler consistency violation")
        seen.add(op["operation_id"])
        for ref in op["read_set"] + op["write_set"]:
            node = ref.split("/")[1] if ref.count("/") >= 1 else None
            if ref.startswith(("source/", "target/")) and node not in members:
                raise ContractError("Compiler consistency violation")
    if any(o["required_at"] not in seen for o in document["obligations"]):
        raise ContractError("Compiler consistency violation")
    order = [op["operation_id"] for op in ops]
    for o in document["obligations"]:
        if "still_valid_at" in o and (o["still_valid_at"] not in seen or order.index(
                o["still_valid_at"]) <= order.index(o["required_at"])):
            raise ContractError("Compiler consistency violation")
    boundaries = [o["recovery_boundary"] for o in ops]
    first_post = boundaries.index(POST)
    if any(b != POST for b in boundaries[first_post:]) or ops[first_post]["kind"] != (
        "record_activation_intent"
    ):
        raise ContractError("Compiler consistency violation")
    if not isinstance(document["valid_until"], str):
        raise ContractError("Compiler consistency violation")


def compile_plan(contract, snapshot, **kwargs):
    """JSON-ready result only; use ``compile_revision`` for the frozen object."""
    return compile_revision(contract, snapshot, **kwargs)[1]


def compile_failback(forward_revision, forward_record, contract, snapshot, **kwargs):
    """Compile the separate clean-failback plan for a forward handoff (§15.4, §19.3).

    Preconditions are not statuses: the forward record must be this compiled
    plan's authority in FAILBACK_REQUIRED. The new plan runs from the current
    authority back to the forward plan's source resources, which it names by
    their forward identities so their recreation or restore is detected.
    """
    from sova.domain.handoff_authority import AuthorityRecord, HandoffState

    if not isinstance(forward_revision, PlanRevision) or not isinstance(
        forward_record, AuthorityRecord
    ):
        raise ContractError("Forward compiled plan and its authority record required")
    if forward_record.compiled_digest != forward_revision.digest:
        raise ContractError("Authority record belongs to another plan")
    if forward_record.state != HandoffState.FAILBACK_REQUIRED:
        raise ContractError("Failback requires a forward handoff in FAILBACK_REQUIRED")
    forward = json.loads(forward_revision.canonical)
    if forward.get("failback_of") is not None:
        raise ContractError("A failback of a failback is a new forward handoff")
    if (contract.tenant_id, contract.service_id) != (forward["tenant_id"],
                                                     forward["service_id"]):
        raise ContractError("Failback contract belongs to another service")
    failback = {
        "forward_compiled_digest": forward_revision.digest,
        "forward_plan_digest": forward_record.plan_digest,
        "forward_unit_digest": forward["unit"]["unit_digest"],
        "forward_epoch": forward_record.epoch,
        "forward_environments": dict(forward["environments"]),
        "return_resources": forward["resources"],
        "reason": forward_record.reason,
    }
    return compile_revision(contract, snapshot, failback=failback, **kwargs)
