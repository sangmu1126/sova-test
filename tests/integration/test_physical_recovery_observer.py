from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qualification_fixture_clock import observed_database_time
from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
from sova.adapters.postgres_effects import PostgresEffectJournal
from sova.adapters.postgres_execution import PostgresExecutionOwnership
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_physical_recovery import PROMOTE, ROUTE, PhysicalRecoveryBinding, PostgresRecoveryState
from sova.adapters.postgres_physical_recovery_route import PhysicalRecoveryRouteRegistration, PostgresPhysicalRecoveryRoute
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_recovery_barrier import promotion_key, route_key, try_barrier
from sova.adapters.postgres_security_routes import PostgresSecurityRoutes
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.domain.contracts import EffectStatus, ResourceScope
from sova.domain.evidence import RevisionSet
from sova.domain.operations import OperationRequest
from sova.domain.plans import LifecyclePlan, PlanApproval, PlanPurpose
from sova.domain.signed_evidence import VerifierTrust
from sova.domain.verifier_registry import VerifierTrustChange
from sova.service import physical_recovery_observer
from sova.service.physical_recovery_settlement import VERIFIER
from sova.service.schema import grant_recovery_route_writer, grant_recovery_settlement_observer


pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls]


@pytest.mark.parametrize("step", [PROMOTE, ROUTE])
def test_observer_uses_actual_postgres_barriers_and_insert_only_role(postgres_database, monkeypatch, step):
    dsn, runtime_role = postgres_database
    tenant, app, op = uuid4().hex, "orders", "recover"
    standby = ResourceScope(tenant, app, "vm", "db")
    edge = ResourceScope(tenant, app, "edge", "route")
    binding = PhysicalRecoveryBinding(standby, edge, "000000000123", "ap-northeast-2",
        "i-0123456789abcdef0", "123456", 1, "0/FF")
    route = PhysicalRecoveryRouteRegistration(edge, "aws", standby.environment_id, 1)

    def connect_runtime():
        return psycopg.connect(dsn, user=runtime_role)

    at = observed_database_time(connect_runtime)
    until = at + timedelta(minutes=5)
    revisions = RevisionSet("a" * 64, route.fingerprint, "b" * 64, "c" * 64)
    plan = LifecyclePlan("plan", tenant, app, "author", PlanPurpose.RECOVERY, revisions, until,
        binding.steps, (binding.obligation,), "d" * 64, "Guarded recovery settlement trial")
    runtime = PostgresLifecycleRepository(connect_runtime, tenant_id=tenant)
    runtime.save_plan(plan)
    runtime.save_approval(app, plan.plan_id, "approval", PlanApproval(plan.fingerprint, "approver", plan.purpose, until))
    PostgresOperationRepository(runtime).submit(OperationRequest(tenant, app, op, plan.plan_id, plan.fingerprint,
        "approval", 1, "operator", "request-id"))
    owner = f"recovery-0.{uuid4()}.0123456789abcdef"
    ownership = PostgresExecutionOwnership(runtime)
    prior = ownership.acquire(app, op, owner, lease_seconds=90)
    command = plan.command(step, operation_id=op, epoch=prior.epoch)
    journal = PostgresEffectJournal(ownership, prior)
    prepared = journal.reserve(command)
    flying = journal.transition(command, prepared.revision, prepared.status, EffectStatus.IN_FLIGHT)
    journal.transition(command, flying.revision, flying.status, EffectStatus.UNKNOWN)

    observer_role, route_role = (prefix + uuid4().hex for prefix in ("observer_", "route_"))
    with psycopg.connect(dsn) as admin:
        for role in (observer_role, route_role):
            admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT").format(sql.Identifier(role)))
        grant_recovery_settlement_observer(admin, observer_role)
        grant_recovery_route_writer(admin, route_role)

    def connect_observer():
        return psycopg.connect(dsn, user=observer_role)

    observer_repo = PostgresLifecycleRepository(connect_observer, tenant_id=tenant)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), observer_repo.transaction() as conn:
        conn.execute("UPDATE sova_control.app_execution SET epoch=epoch+1 WHERE application_id=%s", (app,))
    with pytest.raises(psycopg.errors.InsufficientPrivilege), observer_repo.transaction() as conn:
        conn.execute("UPDATE sova_control.security_routes SET revision=revision+1 WHERE application_id=%s", (app,))
    with pytest.raises(psycopg.errors.InsufficientPrivilege), observer_repo.transaction() as conn:
        conn.execute("INSERT INTO sova_control.verifier_trust_events DEFAULT VALUES")

    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="settlement", key_id="key")
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (standby,), (VERIFIER,), at, until)
    registry = PostgresVerifierRegistry(connect_runtime, tenant_id=tenant, application_id=app)
    registry.publish(VerifierTrustChange(tenant, app, 1, trust, "requester", "reviewer", "Separate signer", at, until))
    deployment = SimpleNamespace(guarded=True, binding=binding, route=route, plan_digest=plan.fingerprint,
        operation_id=op, settlement_issuer=signer.issuer_id, settlement_public_key=signer.public_key_hex)
    terminal = False
    monkeypatch.setattr(physical_recovery_observer, "read_standby_state",
                        lambda _: PostgresRecoveryState("123456", False, 2, "0/100"))
    observer = physical_recovery_observer.PhysicalRecoveryObserver(deployment, observer_repo, plan,
        standby_connect=connect_observer, worker_terminated=lambda *_: terminal, signer=signer)
    assert observer.publish_once() is None
    with runtime.transaction() as conn:
        conn.execute("UPDATE sova_control.app_execution SET valid_until=clock_timestamp() WHERE application_id=%s", (app,))
    assert observer.publish_once() is None
    terminal = True
    for key in (promotion_key(binding), route_key(edge)):
        with connect_runtime() as remote:
            assert try_barrier(remote, key, transaction=False)
            assert observer.publish_once() is None
    if step == ROUTE:
        PostgresSecurityRoutes(connect_runtime, tenant_id=tenant).register(app, edge.resource_id, "aws")
        assert observer.publish_once() is None
        writer = PostgresSecurityRoutes(lambda: psycopg.connect(dsn, user=route_role), tenant_id=tenant)
        installed = PostgresPhysicalRecoveryRoute(writer, binding, plan, route, observe=lambda: "target", guarded=True)
        installed.set("target")
    assert observer.publish_once()
    assert observer.publish_once() is None
    proof = observer.verifier.prove(observer_repo, tenant, app, op, (command.fingerprint,))
    assert proof and proof.source_epoch == prior.epoch
