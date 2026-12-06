"""Dispatch only the stored recovery outbox event for the worker's tenant."""

from dataclasses import asdict

from sova.adapters.postgres_physical_recovery import ADAPTER, PROMOTE, ROUTE
from sova.application.operation_delivery import DeliveryOutcome
from sova.domain.contracts import ContractError, EffectCommand, EffectStatus, identifier
from sova.domain.operations import OperationEventReference
from sova.domain.plans import PlanPurpose


class PhysicalRecoveryDelivery:
    def __init__(self, worker, *, reference=None):
        if reference is not None and not isinstance(reference, OperationEventReference):
            raise ContractError("Typed registered recovery operation required")
        self.worker = worker
        self.reference = reference
        self.allowed_tenants = (worker.operations.tenant_id,)

    def handle(self, event, *, owner_id):
        identifier(owner_id, "owner_id")
        reference = OperationEventReference.from_event(event)
        if self.reference is not None and reference != self.reference:
            raise ContractError("Recovery message is outside the registered operation")
        repo = self.worker.operations
        if reference.tenant_id != repo.tenant_id:
            raise ContractError("Recovery message cannot select another tenant")
        app, operation = reference.application_id, reference.operation_id
        if repo.get_event(app, operation) != event:
            raise ContractError("Recovery message differs from the stored outbox event")
        plan = self.worker.lifecycle.get_plan(app, reference.plan_id)
        if (plan.purpose != PlanPurpose.RECOVERY or plan.fingerprint != reference.plan_digest
                or tuple((step.step_id, step.adapter_id) for step in plan.steps) != ((PROMOTE, ADAPTER), (ROUTE, ADAPTER))):
            raise ContractError("Recovery message is outside the physical recovery consumer")
        receipts = self._confirmed(plan, operation)
        if receipts is not None:
            return DeliveryOutcome(True, "recovery_effects_confirmed", operation, {"receipts": receipts, "receipt_only": True})
        result = self.worker.drive(app, operation, owner_id=owner_id)
        if result.get("operation_id") != operation:
            raise ContractError("Recovery worker returned another operation")
        if result.get("status") in {
            "waiting_for_terminal_fence", "waiting_for_recovery_evidence",
            "waiting_for_worker", "waiting_for_effect_reconciliation", "retiring_for_effect_reconciliation",
        }:
            retry_after = 30 if result["status"] == "waiting_for_worker" else None
            return DeliveryOutcome(False, result["status"], operation, retry_after_seconds=retry_after)
        receipts = self._confirmed(plan, operation)
        if result.get("status") != "recovery_effects_confirmed" or receipts is None or result.get("receipts") != receipts:
            raise ContractError("Recovery worker has no matching immutable completion receipts")
        return DeliveryOutcome(True, "recovery_effects_confirmed", operation, {"receipts": receipts, "receipt_only": True})

    def _confirmed(self, plan, operation):
        with self.worker.lifecycle.transaction() as conn:
            rows = conn.execute("""SELECT fingerprint,command_document,observation_document
                FROM sova_control.effects WHERE tenant_id=%s AND application_id=%s AND operation_id=%s
                AND status='confirmed_applied'""", (plan.tenant_id, plan.application_id, operation)).fetchall()
        receipts = {}
        for fingerprint, document, observation in rows:
            command = EffectCommand.from_document(document)
            expected = plan.command(command.step_id, operation_id=operation, epoch=command.fencing_epoch)
            if (fingerprint != command.fingerprint or command != expected or command.step_id in receipts
                    or type(observation) is not dict or observation.get("command_digest") != fingerprint
                    or observation.get("scope") != asdict(command.scope)
                    or observation.get("status") != EffectStatus.APPLIED):
                raise ContractError("Stored recovery completion differs from the admitted effect")
            receipts[command.step_id] = fingerprint
        if set(receipts) == {PROMOTE, ROUTE}:
            return receipts
        return None
