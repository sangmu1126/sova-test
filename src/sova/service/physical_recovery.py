"""Drive one admitted physical recovery with the control-plane repositories."""

from dataclasses import dataclass
from typing import Callable

from sova.adapters.ed25519_evidence import Ed25519EvidenceVerifier
from sova.adapters.postgres_effects import PostgresEffectJournal
from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations
from sova.adapters.postgres_execution import PostgresExecutionOwnership
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_physical_recovery import (
    PROMOTE, ROUTE, PhysicalRecoveryBinding, PostgresPhysicalRecovery, PostgresRecoveryState,
)
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.application.effects import EffectExecutor
from sova.application.plans import ApprovedPlanExecutor
from sova.application.stored_plans import StoredPlanExecutor
from sova.domain.contracts import ContractError, EffectStatus, identifier
from sova.domain.plans import PlanPurpose
from sova.ports.execution import RecoveryRequired
from sova.ports.plans import RecordNotFound


@dataclass(frozen=True, slots=True)
class RegisteredPhysicalRecovery:
    binding: PhysicalRecoveryBinding
    source_terminal: Callable
    standby_state: Callable
    promote: Callable
    route: object
    target_ready: Callable


class PhysicalRecoveryWorker:
    def __init__(self, lifecycle, *, registration_for, evidence_issuer, authenticate_approval, governance_guard):
        if not all(callable(f) for f in (registration_for, authenticate_approval, governance_guard)):
            raise ContractError("Operator registration, approval authority and independent governance are required")
        self.lifecycle = lifecycle
        self.operations = PostgresOperationRepository(lifecycle)
        self.ownership = PostgresExecutionOwnership(lifecycle)
        self.registration_for = registration_for
        self.issuer = identifier(evidence_issuer)
        self.authenticate_approval, self.governance_guard = authenticate_approval, governance_guard

    def drive(self, application_id, operation_id, *, owner_id):
        request = self.operations.get(application_id, operation_id).request
        plan = self.lifecycle.get_plan(application_id, request.plan_id)
        if plan.purpose != PlanPurpose.RECOVERY or plan.fingerprint != request.plan_digest:
            raise ContractError("Operation does not own an approved physical recovery plan")
        registered = self.registration_for(request.tenant_id, application_id)
        if not isinstance(registered, RegisteredPhysicalRecovery):
            raise ContractError("No registered physical recovery deployment")
        binding = registered.binding
        if plan.steps != binding.steps or binding.obligation not in plan.obligations:
            raise ContractError("Stored recovery plan differs from its deployment binding")
        if registered.source_terminal() is not True:
            return {"operation_id": operation_id, "status": "waiting_for_terminal_fence"}

        connect, tenant = self.lifecycle.connect, self.lifecycle.tenant_id
        envelopes = PostgresSignedEvidence(connect, tenant_id=tenant)
        observations = PostgresEvidenceObservations(connect, tenant_id=tenant)
        verifier = Ed25519EvidenceVerifier(PostgresVerifierRegistry(connect, tenant_id=tenant,
                                                                    application_id=application_id).resolve)
        obligation = binding.obligation

        def latest():
            return envelopes.current_envelope(binding.standby, obligation_id=obligation.obligation_id,
                                               issuer_id=self.issuer)

        def authenticate_evidence(record):
            authenticated = verifier.verify(latest(), expected_record=record, now=self.lifecycle.clock())
            artifact = observations.get(application_id, authenticated.artifact_digest)
            if not artifact or artifact["obligation_id"] != obligation.obligation_id:
                raise ContractError("Signed recovery observation is not stored under its obligation")
            facts = artifact["observation"]
            if (type(facts) is not dict or set(facts) != {
                    "binding", "fence", "system_identifier", "in_recovery", "timeline", "durable_lsn"}
                    or facts["binding"] != plan.steps[0].expected_revision or facts["fence"] != "terminated"):
                raise ContractError("Recovery observation differs from the approved source fence")
            state = PostgresRecoveryState(facts["system_identifier"], facts["in_recovery"],
                                          facts["timeline"], facts["durable_lsn"])
            binding.check_standby(state, in_recovery=True)
            return authenticated

        try:
            evidence = (latest().evidence,)
        except RecordNotFound:
            return {"operation_id": operation_id, "status": "waiting_for_recovery_evidence"}
        authenticate_evidence(evidence[0])
        lease = self.ownership.acquire(application_id, operation_id, owner_id, lease_seconds=90)
        try:
            journal = PostgresEffectJournal(self.ownership, lease)
            adapter = PostgresPhysicalRecovery(binding, plan, journal, source_terminal=registered.source_terminal,
                standby_state=registered.standby_state, promote=registered.promote, route=registered.route,
                target_ready=registered.target_ready)
            effects = EffectExecutor(journal, authorize=journal.authorize, clock=self.lifecycle.clock,
                                     before_dispatch=adapter.require_dispatch)
            approved = ApprovedPlanExecutor(effects, required_obligations=lambda _: (obligation,),
                authenticate_approval=self.authenticate_approval, authenticate_evidence=authenticate_evidence,
                governance_guard=self.governance_guard, clock=self.lifecycle.clock)
            stored = StoredPlanExecutor(self.lifecycle, approved)
            receipts = {}
            for step in (PROMOTE, ROUTE):
                receipt = stored.execute_step(application_id, plan.plan_id, request.approval_id, step,
                    operation_id=operation_id, epoch=lease.epoch, evidence=evidence, adapter=adapter)
                if receipt.status != EffectStatus.APPLIED:
                    raise ContractError("Physical recovery step is not confirmed")
                receipts[step] = receipt.command.fingerprint
            return {"operation_id": operation_id, "status": "recovery_effects_confirmed", "receipts": receipts}
        finally:
            try:
                self.ownership.release(lease)
            except RecoveryRequired:
                pass  # An unresolved provider effect requires read-only reconciliation.
