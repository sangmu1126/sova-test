"""Durable DB selection and separate serving readback for one recovery route."""

from dataclasses import asdict, dataclass
from hashlib import sha256

from sova.adapters.postgres_recovery_barrier import route_key
from sova.domain.contracts import ContractError, ResourceScope, canonical_json, identifier
from sova.domain.plans import PlanPurpose


@dataclass(frozen=True, slots=True)
class PhysicalRecoveryRouteRegistration:
    scope: ResourceScope
    source_environment: str
    target_environment: str
    source_revision: int

    def __post_init__(self):
        if not isinstance(self.scope, ResourceScope):
            raise ContractError("Registered route scope required")
        identifier(self.source_environment)
        identifier(self.target_environment)
        if (self.source_environment == self.target_environment or type(self.source_revision) is not int
                or not 1 <= self.source_revision < 9223372036854775807):
            raise ContractError("Distinct route environments and a bounded source revision required")

    @property
    def fingerprint(self):
        return sha256(canonical_json(asdict(self)).encode()).hexdigest()


class PostgresPhysicalRecoveryRoute:
    def __init__(self, routes, binding, plan, registration, *, observe, guarded=False):
        if (not isinstance(registration, PhysicalRecoveryRouteRegistration) or registration.scope != binding.route
                or routes.tenant_id != binding.route.tenant_id or plan.purpose != PlanPurpose.RECOVERY
                or plan.steps != binding.steps or plan.revisions.configuration != registration.fingerprint
                or registration.target_environment != binding.standby.environment_id or not callable(observe)):
            raise ContractError("Recovery route registration is outside the approved plan")
        self.routes, self.registration, self.plan_digest = routes, registration, plan.fingerprint
        self.observe = observe
        self.guarded = guarded

    def selection(self):
        """Selection for the application connector, without a serving claim."""
        registered = self.registration
        row = self.routes.get(registered.scope.application_id, registered.scope.resource_id)
        if (row["environment_id"], row["revision"]) == (registered.source_environment, registered.source_revision):
            return "source"
        if (row["environment_id"], row["revision"], row["plan_digest"]) == (
            registered.target_environment, registered.source_revision + 1, self.plan_digest,
        ):
            return "target"
        return None

    def set(self, side):
        if side != "target":
            raise ContractError("Only the registered recovery destination may be activated")
        selected = self.selection()
        if selected == "target":
            return
        if selected != "source":
            raise ContractError("Registered recovery route revision changed")
        r = self.registration
        lock = {"transaction_lock": route_key(r.scope)} if self.guarded else {}
        self.routes.switch(r.scope.application_id, r.scope.resource_id, source=r.source_environment,
                           target=r.target_environment, expected_revision=r.source_revision, plan_digest=self.plan_digest, **lock)

    def get(self):
        selected = self.selection()
        if selected is not None and self.observe() == selected and self.selection() == selected:
            return selected
        return None
