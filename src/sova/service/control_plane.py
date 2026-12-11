"""The control plane's operations for one tenant, as a service exposes them.

Every operation takes the calling ``Principal`` and checks its role here, not
only at the API: a worker, a CLI and the HTTP layer all reach the same rules.

* register   (registrar)  a registry document, compare-and-set by revision
* attest     (attestor)   a signed registry attestation, verified on ingest
* compile    (planner)    a plan from registered subjects' current revisions
* approve    (approver)   never by the principal who compiled the plan
* admit      (operator)   recompile from the same request, claim, open authority
* status     (auditor or any role of the tenant)
* abort      (operator)   before activation only, as the authority allows

Nothing here executes an effect: admitted handoffs are run by workers holding
an execution lease (``sova.service.worker``).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
import json

from sova_security.adapters.protection_codec import decode_protection_policy
from sova_security.domain.protection_profiles import production_protection_profile

from sova.adapters.ed25519_evidence import Ed25519EvidenceVerifier
from sova.adapters.postgres_change_feed import PostgresChangeFeed
from sova.adapters.postgres_compiled_plans import PostgresCompiledPlans
from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations
from sova.adapters.postgres_handoff_authority import PostgresHandoffAuthority
from sova.adapters.postgres_handoff_claims import PostgresHandoffClaims
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_protection_parity import PostgresProtectionParity
from sova.adapters.postgres_registrations import PostgresRegistrations
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.adapters.registration import registry_codec as codecs
from sova.adapters.signed_evidence_codec import decode_envelope
from sova.application.change_monitor import ChangeImpactSource
from sova.application.exit_readiness import ExitReadiness
from sova.application.handoff_admission import HandoffAdmission
from sova.application.handoff_coordinator import AUTHORITY_RECOVERY_VERIFIER, HandoffCoordinator, SignedObligationEvidence
from sova.application.migration_protection import MigrationProtection
from sova.application.registry_authentication import postgres_registry_authenticator
from sova.application.signed_evidence import SignedEvidenceAuthority
from sova.domain.contracts import ContractError, identifier, utc
from sova.domain.migration_program import MigrationProgramReference
from sova.domain.operations import OperationRequest
from sova.domain.plan_compiler import compile_revision, compile_failback
from sova.domain.plan_lowering import lower_plan
from sova.domain.plans import PlanApproval, PlanPurpose
from sova.service.recovery_status import read_status
from sova.service import workspace


class Role(StrEnum):
    REGISTRAR = "registrar"
    ATTESTOR = "attestor"
    PLANNER = "planner"
    APPROVER = "approver"
    OPERATOR = "operator"
    AUDITOR = "auditor"
    TRUST_REQUESTER = "trust_requester"
    TRUST_APPROVER = "trust_approver"
    PROTECTION_PUBLISHER = "protection_publisher"
    AI_INVOKER = "ai_invoker"


WORKSPACE_ROLES = frozenset(Role) - {Role.AI_INVOKER}


class Forbidden(ContractError):
    pass


class NotFound(ContractError):
    pass


@dataclass(frozen=True, slots=True)
class Principal:
    subject: str
    tenant_id: str
    roles: frozenset

    def __post_init__(self):
        identifier(self.subject, "subject")
        identifier(self.tenant_id, "tenant_id")
        if not all(isinstance(r, Role) for r in self.roles):
            raise ContractError("Typed roles required")


@dataclass(frozen=True, slots=True)
class PlanRequest:
    service_id: str
    snapshot_id: str
    source_profile: str
    target_profile: str
    manifest: str
    qualification: str
    nodes: tuple
    rows: int
    program_reference: MigrationProgramReference | None = None

    @classmethod
    def from_document(cls, data):
        fields = ("service_id", "snapshot_id", "source_profile", "target_profile",
                  "manifest", "qualification", "nodes", "rows")
        if type(data) is not dict or set(data) - {"program_reference"} != set(fields):
            raise ContractError("Plan request fields do not match the schema")
        if type(data["nodes"]) is not list or not data["nodes"]:
            raise ContractError("At least one requested node")
        if type(data["rows"]) is not int or data["rows"] < 1:
            raise ContractError("A positive row bound")
        reference = MigrationProgramReference.from_document(data["program_reference"]) if "program_reference" in data else None
        return cls(*(data[f] for f in fields[:6]), tuple(sorted(data["nodes"])), data["rows"], reference)

    @property
    def document(self):
        return {"service_id": self.service_id, "snapshot_id": self.snapshot_id,
                "source_profile": self.source_profile, "target_profile": self.target_profile,
                "manifest": self.manifest, "qualification": self.qualification,
                "nodes": list(self.nodes), "rows": self.rows,
                **({"program_reference": self.program_reference.document} if self.program_reference is not None else {})}


@dataclass(frozen=True, slots=True)
class FailbackPlanRequest:
    forward_plan_id: str
    request: PlanRequest

    @property
    def service_id(self):
        return self.request.service_id

    @property
    def document(self):
        return {"request_kind": "failback.v1", "forward_plan_id": self.forward_plan_id,
                "request": self.request.document}

    @classmethod
    def from_document(cls, data):
        if type(data) is not dict or set(data) != {"request_kind", "forward_plan_id", "request"}:
            raise ContractError("Stored failback request fields do not match the schema")
        if data["request_kind"] != "failback.v1":
            raise ContractError("Unsupported stored failback request version")
        identifier(data["forward_plan_id"], "forward plan")
        return cls(data["forward_plan_id"], PlanRequest.from_document(data["request"]))


@dataclass(frozen=True, slots=True)
class Settings:
    registry_verifier_version: str
    evidence_verifier: str          # verifier identity named in every obligation
    evidence_issuer: str            # the issuer whose signatures that verifier stands for
    witness_for: object             # tenant_id -> authority witness
    max_approval: timedelta = timedelta(hours=4)
    protection_evidence_issuer: str | None = None
    recovery_evidence_issuer: str | None = None

    def __post_init__(self):
        if self.protection_evidence_issuer is not None:
            identifier(self.protection_evidence_issuer, "protection evidence issuer")
            if self.protection_evidence_issuer == self.evidence_issuer:
                raise ContractError("Protection issuer must be independent of the worker issuer")
        if self.evidence_verifier == AUTHORITY_RECOVERY_VERIFIER:
            raise ContractError("Rollback settlement verifier version is reserved")
        if self.recovery_evidence_issuer is not None:
            identifier(self.recovery_evidence_issuer, "recovery evidence issuer")
            if self.recovery_evidence_issuer in (self.evidence_issuer, self.protection_evidence_issuer):
                raise ContractError("Recovery issuer must be independent")


class ControlPlane:
    def __init__(self, connect, *, settings, clock):
        if not callable(connect) or not callable(clock):
            raise ContractError("Connection factory and trusted clock required")
        self.connect, self.settings, self.clock = connect, settings, clock

    # -- plumbing ------------------------------------------------------------------
    def _require(self, principal, *roles):
        if not isinstance(principal, Principal) or not principal.roles & set(roles):
            raise Forbidden("The caller lacks the role this operation needs")
        return principal.tenant_id

    def _lifecycle(self, tenant):
        return PostgresLifecycleRepository(self.connect, tenant_id=tenant, clock=self.clock)

    def _registrations(self, tenant):
        return PostgresRegistrations(self.connect, tenant_id=tenant)

    def _verifiers(self, revision):
        kinds = {o["kind"] for o in json.loads(revision.canonical)["obligations"]}
        return {k: self.settings.evidence_verifier for k in kinds}

    def _changes(self, tenant):
        return ChangeImpactSource(feed=PostgresChangeFeed(self.connect, tenant_id=tenant),
                                  clock=self.clock)

    def _coordinator(self, tenant, application_id, *, connect=None):
        if connect is None:
            changes = self._changes(tenant)
            connect = self.connect
        else:
            changes = ChangeImpactSource(
                feed=PostgresChangeFeed(connect, tenant_id=tenant), clock=self.clock,
            )
        registry = PostgresVerifierRegistry(connect, tenant_id=tenant,
                                            application_id=application_id)
        store = PostgresHandoffAuthority(connect, tenant_id=tenant,
                                         witness=self.settings.witness_for(tenant))
        signed = PostgresSignedEvidence(connect, tenant_id=tenant)
        issuers = {self.settings.evidence_verifier: self.settings.evidence_issuer}
        if self.settings.recovery_evidence_issuer is not None:
            issuers[AUTHORITY_RECOVERY_VERIFIER] = self.settings.recovery_evidence_issuer
        evidence = SignedObligationEvidence(
            current_envelope=signed.current_envelope,
            resolve_trust=registry.resolve,
            issuers=issuers,
            clock=self.clock)
        protection = None
        if self.settings.protection_evidence_issuer is not None:
            protection = MigrationProtection(
                latest_policy=PostgresProtectionParity(connect, tenant_id=tenant).latest_policy,
                current_envelope=signed.current_envelope,
                resolve_trust=registry.resolve, issuer=self.settings.protection_evidence_issuer,
                clock=self.clock)
        from sova.service.program_observation import require_handoff_program_gate

        def program_gate(document, gate, *, connection=None):
            return require_handoff_program_gate(
                PostgresLifecycleRepository(connect, tenant_id=tenant, clock=self.clock),
                PostgresRegistrations(connect, tenant_id=tenant), document, gate,
                worker_issuer=self.settings.evidence_issuer, connection=connection,
            )
        return HandoffCoordinator(store=store, evidence=evidence, changes=changes, clock=self.clock,
                                  protection=protection, program_gate=program_gate), store

    # -- registry ------------------------------------------------------------------
    def identity(self, principal):
        tenant = self._require(principal, *Role)
        return {"tenant_id":tenant,"subject":principal.subject,
                "roles":sorted(str(role) for role in principal.roles)}

    def registry_catalog(self, principal, kind, after=""):
        tenant = self._require(principal, *WORKSPACE_ROLES)
        return workspace.registrations(self.connect,tenant,kind,after)

    def operational_observations(self, principal, application_id, reader):
        tenant = self._require(principal, Role.AUDITOR)
        identifier(application_id, "application_id")
        contract = self._registrations(tenant).current("service_contract", application_id)
        if contract is None:
            raise NotFound("Register this application's contract before reading observations")
        if reader is None:
            from sova.service.operational_reads import OperationalReadModels
            reader = OperationalReadModels([{"tenant_id": tenant,
                "application_id": application_id, "health": None, "cost": None}], clock=self.clock)
        details = reader.read(tenant, application_id)
        registered_placement = getattr(reader, "cost_placement_registration", None)
        placement = registered_placement(tenant, application_id) if registered_placement is not None else None
        if placement is not None:
            from sova.service.cost_comparison import placement_review

            details["cost_comparison"]["placement_review"] = placement_review(
                details["cost_comparison"], placement, contract,
                lambda: self.migration_readiness(principal, application_id, reader), clock=self.clock,
            )
        return details

    def migration_readiness(self, principal, application_id, reader):
        from sova.service.program_observation import read_program_observation, unavailable

        tenant = self._require(principal, Role.AUDITOR)
        identifier(application_id, "application_id")
        spec = reader.program_registration(tenant, application_id) if reader is not None else None
        if spec is None:
            return unavailable()
        def authority():
            return PostgresHandoffAuthority(self.connect, tenant_id=tenant, witness=self.settings.witness_for(tenant))

        return read_program_observation(self._lifecycle(tenant), self._registrations(tenant), application_id, spec,
                                        clock=self.clock, authority_for=authority if self.settings is not None else None)

    def register_migration_program(self, principal, application_id, program_digest, body):
        from sova.adapters.migration_codec import decode_migration_program
        from sova.adapters.postgres_migration_programs import PostgresMigrationProgramRepository

        tenant = self._require(principal, Role.REGISTRAR)
        application = identifier(application_id, "application_id")
        if type(body) is not dict or set(body) != {"program"}:
            raise ContractError("One compiled migration program is required")
        program = decode_migration_program(body["program"])
        if (program.source_scope.tenant_id, program.source_scope.application_id) != (tenant, application):
            raise Forbidden("Migration program scope differs from the path")
        if not program.verifier_issuers or program.fingerprint != program_digest:
            raise ContractError("Compiled program, contract, run and verifier channels must match the registration")
        PostgresMigrationProgramRepository(self._lifecycle(tenant)).save_program(program, actor_id=principal.subject)
        return {"program_sha256": program.fingerprint, "service_contract_sha256": program.service_contract_digest,
                "run_sha256": program.run_digest, "execution_authorized": False}

    def publish_migration_observation(self, principal, application_id, reader, body):
        from sova.service.program_observation import publish_program_observation

        tenant = self._require(principal, Role.ATTESTOR)
        application = identifier(application_id, "application_id")
        spec = reader.program_registration(tenant, application) if reader is not None else None
        if spec is None:
            raise NotFound("Register the application migration program before publishing observations")
        if type(body) is not dict or set(body) != {"envelope", "artifact"}:
            raise ContractError("A signed envelope and its measured artifact are required")
        envelope = decode_envelope(body["envelope"])
        if (envelope.evidence.scope.tenant_id, envelope.evidence.scope.application_id) != (tenant, application):
            raise Forbidden("Signed observation scope differs from the path")
        return publish_program_observation(self._lifecycle(tenant), self._registrations(tenant), application,
                                           spec, envelope, body["artifact"], principal.subject)

    def change_history(self, principal, application_id, after=""):
        from sova.service.change_history import read

        tenant = self._require(principal, Role.AUDITOR)
        identifier(application_id, "application_id")
        if self._registrations(tenant).current("service_contract", application_id) is None:
            raise NotFound("Register this application's contract before reading changes")
        return read(self.connect, tenant, application_id, after)

    def plan_catalog(self, principal, application_id, after=""):
        tenant = self._require(principal, *WORKSPACE_ROLES)
        return workspace.plans(self._lifecycle(tenant),application_id,after)

    def plan_detail(self, principal, application_id, plan_id):
        tenant = self._require(principal, *WORKSPACE_ROLES)
        return workspace.plan_detail(self.connect,self._lifecycle(tenant),application_id,plan_id)

    def plan_topology(self, principal, application_id, plan_id, reader):
        tenant = self._require(principal, *WORKSPACE_ROLES)

        def health_for(now):
            if Role.AUDITOR in principal.roles and reader is not None:
                return reader.workload_health(tenant, application_id, now)
            return {}

        return workspace.plan_topology(self._lifecycle(tenant), application_id, plan_id, health_for)

    def plan_protection(self, principal, application_id, plan_id):
        tenant = self._require(principal, *WORKSPACE_ROLES)
        plan = self._lifecycle(tenant).get_plan(application_id, plan_id)
        compiled = PostgresCompiledPlans(self.connect, tenant_id=tenant).for_plan(plan)
        document = json.loads(compiled.canonical)
        policy = document["inputs"].get("protection_policy_digest")
        result = {"plan_id": plan_id, "plan_digest": plan.fingerprint,
                  "policy_digest": policy, "authorizes_execution": False}
        if policy is None:
            return result | {"state": "unbound"}
        if utc(self.clock()) >= plan.valid_until:
            return result | {"state": "expired"}
        coordinator, store = self._coordinator(tenant, application_id)
        if coordinator.protection is None:
            return result | {"state": "unavailable"}
        try:
            report = coordinator.protection.assess(document)
            held = store.active_hold(application_id)
        except ContractError:
            return result | {"state": "unavailable"}
        deadline = min(plan.valid_until, datetime.fromisoformat(report["valid_until"]))
        if utc(self.clock()) >= deadline:
            return result | {"state": "expired"}
        checks = [
            {"requirement_id": row["requirement_id"], "required": row["required"],
             "source": row["source"]["state"], "target": row["target"]["state"],
             "comparison": row["comparison"]}
            for row in report["requirements"]
        ]
        return result | {"state": "held" if held else ("satisfied" if report["accepted"] else "blocked"),
                         "evaluated_at": report["assessed_at"], "valid_until": deadline.isoformat(),
                         "checks": checks}

    def plan_independence(self, principal, application_id, plan_id):
        tenant = self._require(principal, Role.AUDITOR)
        plan = self._lifecycle(tenant).get_plan(application_id, plan_id)
        compiled = PostgresCompiledPlans(self.connect, tenant_id=tenant).for_plan(plan)
        result = {"plan_id": plan_id, "plan_digest": plan.fingerprint,
                  "state": "unavailable", "authorizes_execution": False}
        if self.settings is None:
            return result
        try:
            coordinator, store = self._coordinator(tenant, application_id)
            assessor = ExitReadiness(
                store=store, evidence=coordinator.evidence, changes=coordinator.changes,
                clock=self.clock, verifier_version=self.settings.evidence_verifier,
            )
            report = assessor.assess(compiled, plan)
            held = store.active_hold(application_id)
        except ContractError:
            return result
        if utc(self.clock()) >= datetime.fromisoformat(report["valid_until"]):
            return result
        return result | {
            "state": "held" if held else "observed",
            "observed_at": report["observed_at"], "valid_until": report["valid_until"],
            "levels": {name: level["status"] for name, level in report["levels"].items()},
            "identity": report["identity"], "residual_dependencies": report["residual_dependencies"],
            "source_retirement_reviewable": report["source_retirement"]["reviewable"] and not held,
        }

    def register(self, principal, kind, subject_id, document, *, expected_revision):
        tenant = self._require(principal, Role.REGISTRAR)
        registrations = self._registrations(tenant)
        if kind == "harbor_patch":
            from sova_security.adapters.postgres_modernization import PostgresSecurityArtifacts
            from sova_security.domain.remediation import RehearsalRequest

            record = codecs.decode(kind, document)
            if record.sandbox.scope.tenant_id != tenant:
                raise Forbidden("Harbor candidate belongs to another tenant")
            stored = PostgresSecurityArtifacts(self.connect, tenant_id=tenant).get(
                record.proposal_scope, record.rehearsal_digest, require_active=False,
            )
            rehearsal = stored.value
            if (not isinstance(rehearsal, RehearsalRequest)
                    or record.sandbox.scope not in {target.scope for target in rehearsal.targets}):
                raise ContractError("Registered rehearsal does not include the Harbor target")
            if record.active and (stored.revoked or not rehearsal.created_at <= utc(self.clock()) < rehearsal.valid_until):
                raise ContractError("Active Harbor candidate requires a current rehearsal")
        return registrations.register(
            kind, subject_id, document, expected_revision=expected_revision,
            registered_by=principal.subject)

    def registration(self, principal, kind, subject_id):
        tenant = self._require(principal, *WORKSPACE_ROLES)
        return self._registrations(tenant).current(kind, subject_id)

    def publish_protection_policy(self, principal, application, document, *, expected_revision):
        tenant = self._require(principal, Role.PROTECTION_PUBLISHER)
        policy = decode_protection_policy(document)
        if (policy.tenant_id, policy.application_id) != (tenant, application):
            raise Forbidden("Protection policy belongs to another application or tenant")
        registrations = self._registrations(tenant)
        if registrations.current("service_contract", application) is None:
            raise NotFound("Register this application before publishing a protection policy")
        production_protection_profile().require_policy(policy)
        environments = {}
        directions = set()
        for requirement in policy.requirements:
            directions.add((requirement.source.scope.environment_id,
                            requirement.target.scope.environment_id))
            for endpoint in (requirement.source, requirement.target):
                environment = endpoint.scope.environment_id
                if environment not in environments:
                    environments[environment] = registrations.current("environment_profile", environment)
                registered = environments[environment]
                if registered is None or (registered.value.fingerprint, str(registered.value.provider)) != (
                    endpoint.environment_digest, endpoint.provider
                ):
                    raise ContractError("Protection policy must name a current registered environment")
        if len(directions) != 1:
            raise ContractError("Protection policy must cover one migration direction")
        saved = PostgresProtectionParity(self.connect, tenant_id=tenant).publish_policy(
            policy, actor=principal.subject, expected_revision=expected_revision,
        )
        return {"revision": saved.revision, "digest": saved.fingerprint}

    def _trust_requests(self, tenant, application):
        from sova.adapters.postgres_trust_requests import PostgresTrustRequests

        identifier(application, "application_id")
        return PostgresTrustRequests(self.connect, tenant_id=tenant, application_id=application)

    def request_verifier_trust(self, principal, application, request_id, document):
        from sova.domain.trust_requests import new_request

        tenant = self._require(principal, Role.TRUST_REQUESTER)
        if self._registrations(tenant).current("service_contract", application) is None:
            raise NotFound("Register this application's contract before requesting a verifier")
        request = new_request(tenant=tenant, application=application, request_id=request_id,
                              document=document, actor=principal.subject, now=self.clock())
        return self._trust_requests(tenant, application).create(request)

    def verifier_trust_request(self, principal, application, request_id):
        tenant = self._require(principal, Role.TRUST_REQUESTER, Role.TRUST_APPROVER, Role.AUDITOR)
        return self._trust_requests(tenant, application).get(request_id)

    def approve_verifier_trust(self, principal, application, request_id, document):
        tenant = self._require(principal, Role.TRUST_APPROVER)
        if type(document) is not dict or set(document) != {"approval_id", "request_digest"}:
            raise ContractError("Body is {approval_id, request_digest}; approver and time are server-derived")
        store = self._trust_requests(tenant, application)
        if store.get(request_id)["request"]["requested_by"] == principal.subject:
            raise Forbidden("The verifier requester cannot approve this key")
        return store.approve(request_id, approval_id=document["approval_id"], actor=principal.subject,
                             expected_digest=document["request_digest"])

    def attest(self, principal, envelope_document):
        """Ingest a signed registry attestation; its signature and the signer's
        current trust for that application are verified before it is stored."""
        tenant = self._require(principal, Role.ATTESTOR)
        envelope = decode_envelope(envelope_document)
        scope = envelope.evidence.scope
        if scope.tenant_id != tenant:
            raise Forbidden("The attestation belongs to another tenant")
        registry = PostgresVerifierRegistry(self.connect, tenant_id=tenant,
                                            application_id=scope.application_id)
        SignedEvidenceAuthority(PostgresSignedEvidence(self.connect, tenant_id=tenant),
                                Ed25519EvidenceVerifier(registry.resolve),
                                clock=self.clock).ingest(envelope)
        return {"evidence_id": envelope.evidence.evidence_id, "scope": {
            "application_id": scope.application_id, "environment_id": scope.environment_id,
            "resource_id": scope.resource_id}}

    # -- planning ------------------------------------------------------------------
    def _recompile(self, tenant, request):
        forward = request if isinstance(request, FailbackPlanRequest) else None
        request = request.request if forward else request
        r = self._registrations(tenant)

        def current(kind, subject):
            found = r.current(kind, subject)
            if found is None:
                raise ContractError(f"Nothing registered as {kind} {subject}")
            return found.value

        authenticate = postgres_registry_authenticator(
            self.connect, tenant_id=tenant, application_id=request.service_id,
            verifier_version=self.settings.registry_verifier_version, clock=self.clock)
        inputs = dict(
            requested_nodes=request.nodes, expected_tenant=tenant,
            source=current("environment_profile", request.source_profile),
            target=current("environment_profile", request.target_profile),
            manifest=current("capability_manifest", request.manifest),
            qualification=current("strategy_qualification", request.qualification),
            rows=request.rows, authenticate=authenticate, clock=self.clock)
        subjects = (current("service_contract", request.service_id),
                    current("dependency_snapshot", request.snapshot_id))
        if request.program_reference is not None:
            from sova.adapters.postgres_migration_programs import PostgresMigrationProgramRepository
            from sova.ports.plans import RecordNotFound

            if not isinstance(request.program_reference, MigrationProgramReference):
                raise ContractError("Typed migration program reference required")
            programs = PostgresMigrationProgramRepository(self._lifecycle(tenant))
            try:
                program = programs.get_program(request.service_id, request.program_reference.program_sha256)
            except RecordNotFound:
                program = None
            inputs.update(migration_program=program, program_reference=request.program_reference)
        if forward:
            original, digest = self._request(tenant, request.service_id, forward.forward_plan_id)
            if isinstance(original, FailbackPlanRequest):
                raise ContractError("A failback must refer to a forward migration")
            revision = PostgresCompiledPlans(self.connect, tenant_id=tenant).load(digest)
            _, store = self._coordinator(tenant, request.service_id)
            unit = json.loads(revision.canonical)["unit"]["unit_digest"]
            candidate = compile_failback(
                revision, store.current(request.service_id, unit),
                *subjects, **inputs)
        else:
            candidate = compile_revision(*subjects, **inputs)
        revision, report = candidate
        if revision is None:
            return candidate
        pinned = "protection_policy_digest" in report["inputs"]
        configured = self.settings.protection_evidence_issuer is not None
        if pinned != configured:
            code = ("INDEPENDENT_PROTECTION_ISSUER_REQUIRED" if pinned
                    else "DIRECTIONAL_PROTECTION_POLICY_REQUIRED")
            return None, report | {"status": "NEEDS_EVIDENCE", "plan": None,
                                   "plan_digest": None, "approval_available": False,
                                   "blockers": [{"stage": "C4", "code": code}]}
        return candidate

    def compile(self, principal, request):
        tenant = self._require(principal, Role.PLANNER)
        if not isinstance(request, PlanRequest):
            raise ContractError("A typed plan request is required")
        return self._compile_and_store(principal, tenant, request)

    def plan_failback(self, principal, application_id, forward_plan_id, request):
        tenant = self._require(principal, Role.PLANNER)
        if not isinstance(request, PlanRequest) or request.service_id != application_id:
            raise ContractError("A typed request for the same application is required")
        identifier(forward_plan_id, "forward plan")
        return self._compile_and_store(principal, tenant, FailbackPlanRequest(forward_plan_id, request))

    def _compile_and_store(self, principal, tenant, request):
        revision, result = self._recompile(tenant, request)
        if result["status"] != "COMPILED":
            return {"status": result["status"], "blockers": result["blockers"]}
        plan = lower_plan(revision, created_by=principal.subject,
                          verifiers=self._verifiers(revision))
        lifecycle = self._lifecycle(tenant)
        with lifecycle.transaction() as conn:
            lifecycle._save_plan(conn, plan)
            PostgresCompiledPlans(self.connect, tenant_id=tenant)._save(conn, revision)
            if (program_gate := result["inputs"].get("program_gate")) is not None:
                from sova.adapters.postgres_migration_programs import PostgresMigrationProgramRepository

                PostgresMigrationProgramRepository(lifecycle)._bind_handoff(conn, plan, program_gate["program_sha256"])
            conn.execute(
                """INSERT INTO sova_control.plan_requests
                (tenant_id,application_id,plan_id,compiled_digest,request,requested_by)
                VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                (tenant, plan.application_id, plan.plan_id, revision.digest,
                 json.dumps(request.document, sort_keys=True), principal.subject))
        return {"status": "COMPILED", "application_id": plan.application_id,
                "plan_id": plan.plan_id, "plan_digest": plan.fingerprint,
                "compiled_digest": revision.digest, "blockers": result["blockers"]}

    def _request(self, tenant, application_id, plan_id):
        with self._lifecycle(tenant).transaction() as conn:
            row = conn.execute(
                """SELECT request, compiled_digest FROM sova_control.plan_requests
                WHERE tenant_id=%s AND application_id=%s AND plan_id=%s""",
                (tenant, application_id, plan_id)).fetchone()
        if row is None:
            raise ContractError("No plan request for this plan")
        document = json.loads(row[0])
        request_type = FailbackPlanRequest if "request_kind" in document else PlanRequest
        return request_type.from_document(document), row[1]

    def require_failback(self, principal, application_id, plan_id, *, reason):
        """An operator may request recovery, not grant writes or approve a plan.

        Terminal handoffs retain their existing prohibition; a repeated request
        does not revise the authority again and invalidate a pending approval.
        """
        tenant = self._require(principal, Role.OPERATOR)
        if type(reason) is not str or reason not in {
                "operator_requested", "service_regression", "destination_incident"}:
            raise ContractError("Unsupported failback reason")
        request, digest = self._request(tenant, application_id, plan_id)
        if isinstance(request, FailbackPlanRequest):
            raise ContractError("A failback must refer to a forward migration")
        plan = self._lifecycle(tenant).get_plan(application_id, plan_id)
        revision = PostgresCompiledPlans(self.connect, tenant_id=tenant).load(digest)
        coordinator, store = self._coordinator(tenant, application_id)
        unit = json.loads(revision.canonical)["unit"]["unit_digest"]
        record = store.current(application_id, unit)
        if record is None or record.plan_digest != plan.fingerprint or record.compiled_digest != revision.digest:
            raise ContractError("Forward authority does not match this plan")
        if str(record.state) != "FAILBACK_REQUIRED":
            record = coordinator.require_failback(revision, plan, reason=reason,
                                                  actor_id=principal.subject)
        return {"state": str(record.state), "revision": record.revision,
                "plan_id": plan_id, "unit_digest": unit}

    # -- approval and admission -------------------------------------------------------
    def approve(self, principal, application_id, plan_id, approval_id, *,
                purpose="migration_phase", valid_for=timedelta(hours=1)):
        tenant = self._require(principal, Role.APPROVER)
        if not timedelta(0) < valid_for <= self.settings.max_approval:
            raise ContractError("Approval validity out of bounds")
        lifecycle = self._lifecycle(tenant)
        plan = lifecycle.get_plan(application_id, plan_id)
        if plan.created_by == principal.subject:
            raise Forbidden("Separation of duties: a plan is approved by someone else")
        lifecycle.save_approval(application_id, plan_id, approval_id, PlanApproval(
            plan.fingerprint, principal.subject, PlanPurpose(purpose),
            utc(self.clock()) + valid_for))
        return {"approval_id": approval_id, "plan_id": plan_id}

    def admit(self, principal, application_id, approval_id):
        """Admit an approved plan (the authority is opened in SOURCE_ACTIVE) and
        submit its operation for a worker; returns the unit to watch."""
        tenant = self._require(principal, Role.OPERATOR)
        lifecycle = self._lifecycle(tenant)
        approval = lifecycle.get_approval(application_id, approval_id)
        request, compiled_digest = self._request(tenant, application_id, approval.plan_id)
        compiled = PostgresCompiledPlans(self.connect, tenant_id=tenant)
        revision = compiled.load(compiled_digest)

        def recompile():
            return self._recompile(tenant, request)

        HandoffAdmission(lifecycle=lifecycle,
                         claims=PostgresHandoffClaims(self.connect, tenant_id=tenant),
                         changes=self._changes(tenant), compiled=compiled,
                         clock=self.clock).admit(application_id, approval_id,
                                                 recompile=recompile,
                                                 verifiers=self._verifiers(revision))
        plan = lifecycle.get_plan(application_id, approval.plan_id)
        coordinator, _ = self._coordinator(tenant, application_id)
        coordinator.open(revision, plan, actor_id=principal.subject)
        operation = "handoff-" + plan.plan_id[-24:]
        PostgresOperationRepository(lifecycle).submit(OperationRequest(
            tenant, application_id, operation, plan.plan_id, plan.fingerprint, approval_id,
            approval.revision, principal.subject, operation + "-request"))
        return {"application_id": application_id, "plan_id": plan.plan_id,
                "operation_id": operation, "unit_digest": json.loads(
                    revision.canonical)["unit"]["unit_digest"]}

    # -- observation and abort ----------------------------------------------------------
    def status(self, principal, application_id, unit_digest):
        tenant = self._require(principal, *WORKSPACE_ROLES)
        _, store = self._coordinator(tenant, application_id)
        return read_status(store, self._lifecycle(tenant), application_id, unit_digest)

    def evidence(self, principal, application_id):
        """The latest signed result of each obligation the worker measured, with
        the digest of the observation it judged and whether that is kept."""
        tenant = self._require(principal, *WORKSPACE_ROLES)
        identifier(application_id, "application_id")
        with self._lifecycle(tenant).transaction() as conn:
            rows = conn.execute(
                """SELECT DISTINCT ON (document #>> '{evidence,obligation_id}')
                       document #>> '{evidence,obligation_id}', document #>> '{evidence,result}',
                       document #>> '{evidence,observed_at}',
                       document #>> '{evidence,artifact_digest}', evidence_id,
                       EXISTS (SELECT 1 FROM sova_control.evidence_observations o
                               WHERE o.tenant_id=e.tenant_id
                               AND o.application_id=e.application_id
                               AND o.artifact_digest=e.document #>> '{evidence,artifact_digest}')
                FROM sova_control.signed_security_evidence e
                WHERE tenant_id=%s AND application_id=%s AND issuer_id=%s
                ORDER BY document #>> '{evidence,obligation_id}', stored_at DESC""",
                (tenant, application_id, self.settings.evidence_issuer)).fetchall()
        return {"evidence": [
            {"obligation_id": r[0], "result": r[1], "observed_at": r[2],
             "artifact_digest": r[3], "evidence_id": r[4], "observation_kept": r[5]}
            for r in rows]}

    def observation(self, principal, application_id, digest):
        """What a probe observed, by the digest its signed evidence names."""
        tenant = self._require(principal, *WORKSPACE_ROLES)
        found = PostgresEvidenceObservations(self.connect, tenant_id=tenant).get(
            application_id, digest)
        if found is None:
            raise NotFound("No observation with this digest")
        return found

    def abort(self, principal, application_id, plan_id, *, target_inactive_verified):
        tenant = self._require(principal, Role.OPERATOR)
        lifecycle = self._lifecycle(tenant)
        plan = lifecycle.get_plan(application_id, plan_id)
        _, compiled_digest = self._request(tenant, application_id, plan_id)
        revision = PostgresCompiledPlans(self.connect, tenant_id=tenant).load(compiled_digest)
        coordinator, _ = self._coordinator(tenant, application_id)
        record = coordinator.abort(revision, plan,
                                   target_inactive_verified=target_inactive_verified,
                                   actor_id=principal.subject)
        return {"state": str(record.state)}

    def kinds(self):
        return codecs.KINDS
