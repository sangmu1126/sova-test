from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.responses import JSONResponse
import httpx
from postgres_business import Route
import psycopg
from psycopg import sql
from qualification_fixture_clock import observed_database_time
from qualification_orders import serve
import pytest

from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_physical_recovery import PROMOTE, ROUTE, PhysicalRecoveryBinding, PostgresRecoveryState
from sova.adapters.postgres_physical_recovery_route import PhysicalRecoveryRouteRegistration, PostgresPhysicalRecoveryRoute
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_security_routes import PostgresSecurityRoutes
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.evidence import EvidenceRecord, RevisionSet, VerificationResult
from sova.domain.operations import OperationRequest
from sova.domain.plans import LifecyclePlan, PlanApproval, PlanPurpose
from sova.domain.signed_evidence import VerifierTrust
from sova.domain.verifier_registry import VerifierTrustChange
from sova.service.physical_recovery import PhysicalRecoveryWorker, RegisteredPhysicalRecovery
from sova.service.physical_recovery_delivery import PhysicalRecoveryDelivery
from sova.service.quiescence import KubernetesWorkerQuiescence
from sova.service.schema import grant_recovery_route_writer


pytestmark = pytest.mark.postgres


@pytest.fixture
def recovery(postgres_database):
    dsn, role = postgres_database

    def now():
        return datetime.now(UTC)

    tenant, app = uuid4().hex, "orders"
    standby = ResourceScope(tenant, app, "onprem", "standby")
    binding = PhysicalRecoveryBinding(standby, replace(standby, resource_id="route"), "000000000123",
                                      "ap-northeast-2", "i-0123456789abcdef0", "123456", 2, "0/FF")
    revision = binding.steps[0].expected_revision
    deadline = now() + timedelta(minutes=2)
    plan = LifecyclePlan("recover", tenant, app, "planner", PlanPurpose.RECOVERY,
        RevisionSet(revision, revision, revision, revision), deadline, binding.steps, (binding.obligation,),
        "a" * 64, "Test a separately approved restoration from host failure")
    approval = PlanApproval(plan.fingerprint, "reviewer", plan.purpose, deadline)

    def connect():
        return psycopg.connect(dsn, user=role)

    repo = PostgresLifecycleRepository(connect, tenant_id=tenant, clock=now)
    repo.save_plan(plan)
    repo.save_approval(app, plan.plan_id, "approved", approval)
    operations = PostgresOperationRepository(repo)
    operations.submit(OperationRequest(tenant, app, "operation", plan.plan_id,
        plan.fingerprint, "approved", 1, "operator", "only-this-recovery"))
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="recovery-observer", key_id="test-key")
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (standby,),
                          (binding.obligation.verifier_version,), now() - timedelta(seconds=5), deadline)
    change = VerifierTrustChange(tenant, app, 1, trust, "key-requester", "key-reviewer", "Independent recovery proof",
                                observed_database_time(connect), deadline)
    registry = PostgresVerifierRegistry(connect, tenant_id=tenant, application_id=app)
    registry.publish(change)

    def add_evidence(**changes):
        artifact = {"binding": revision, "fence": "terminated", "system_identifier": "123456", "in_recovery": True,
                    "timeline": 2, "durable_lsn": "0/FF"} | changes
        checksum = PostgresEvidenceObservations(connect, tenant_id=tenant).record(app, binding.obligation.obligation_id, artifact)
        at = observed_database_time(connect)
        record = EvidenceRecord(uuid4().hex, binding.obligation.obligation_id, standby, plan.revisions,
            binding.obligation.verifier_version, at, deadline, VerificationResult.PASS, "artifact", checksum)
        PostgresSignedEvidence(connect, tenant_id=tenant).save_envelope(signer.sign(record, issued_at=at))

    live = SimpleNamespace(fenced=False, state=PostgresRecoveryState("123456", True, 2, "0/FF"), calls=0,
                           revoke_on_promotion=False, lose_promotion_response=False, prior_worker_running=True,
                           remote_settled=False, wrong_proof_scope=False)
    prior_uid = str(uuid4())
    live.prior_owner = f"recovery-first.{prior_uid}.abcd1234"
    route = Route("source")

    def promote():
        live.calls += 1
        live.state = PostgresRecoveryState("123456", False, 3, "0/100")
        if live.revoke_on_promotion:
            registry.publish(replace(change, revision=2, trust=replace(trust, revoked=True),
                                     approved_at=observed_database_time(connect)))
        if live.lose_promotion_response:
            raise TimeoutError("Provider finished promotion before losing the response")
        return True

    def authorize(current_plan, current_approval):
        if (plan, approval) != (current_plan, current_approval):
            raise ContractError("Approval differs from this recovery")

    def registration(asked_tenant, asked_app):
        return (RegisteredPhysicalRecovery(binding, lambda: live.fenced, lambda: live.state, promote, route,
                 lambda: not live.state.in_recovery) if (asked_tenant, asked_app) == (tenant, app) else None)

    def worker(*, retire_on_uncertainty=False):
        quiescence = KubernetesWorkerQuiescence(
            pod_running=lambda name, uid: live.prior_worker_running if (name, uid) == ("recovery-first", prior_uid) else None,
            requests_settled=lambda **bound: live.remote_settled and bound["owner_id"] == live.prior_owner,
            clock=now,
        )
        if live.wrong_proof_scope:
            scoped_verifier = quiescence

            def wrong_scope(*args):
                return replace(scoped_verifier.prove(*args), application_id="other-app")

            quiescence = SimpleNamespace(prove=wrong_scope, authenticate=scoped_verifier.authenticate)
        return PhysicalRecoveryWorker(repo, registration_for=registration, evidence_issuer=signer.issuer_id,
                                      authenticate_approval=authorize, governance_guard=lambda *_: deadline,
                                      quiescence=quiescence, retire_on_uncertainty=retire_on_uncertainty)

    def drive(owner="one"):
        return worker().drive(app, "operation", owner_id=owner)

    def deliver(*, forged=False, owner="delivery", retire_on_uncertainty=False):
        event = operations.get_event(app, "operation")
        if forged:
            event = replace(event, event_id="forged-event")
        return PhysicalRecoveryDelivery(worker(retire_on_uncertainty=retire_on_uncertainty)).handle(event, owner_id=owner)

    def effects():
        with repo.transaction() as conn:
            return dict(conn.execute("SELECT command_document->>'step_id',status FROM sova_control.effects "
                                     "WHERE application_id=%s", (app,)).fetchall())

    def expire_previous_lease():
        with repo.transaction() as conn:
            changed = conn.execute(
                """UPDATE sova_control.app_execution SET valid_until=clock_timestamp()-interval '1 millisecond'
                WHERE application_id=%s AND owner_id=%s""", (app, live.prior_owner),
            )
            assert changed.rowcount == 1

    def retired():
        with repo.transaction() as conn:
            return conn.execute("""SELECT owner_id,valid_until<=clock_timestamp(),action
                FROM sova_control.app_execution owner
                JOIN sova_control.execution_events event USING(tenant_id,application_id,operation_id,epoch,owner_id)
                WHERE owner.application_id=%s AND action='retired_for_reconciliation'""", (app,)).fetchall()

    live.expire_previous_lease = expire_previous_lease
    live.retired = retired
    return live, route, add_evidence, drive, effects, deliver


def test_registered_worker_refreshes_signed_proof_and_keeps_one_promotion_across_owners(recovery):
    live, route, add_evidence, drive, effects, _ = recovery
    assert drive()["status"] == "waiting_for_terminal_fence" and effects() == {}
    live.fenced = True
    assert drive()["status"] == "waiting_for_recovery_evidence" and effects() == {}
    add_evidence(durable_lsn="0/FE")
    with pytest.raises(ContractError, match="WAL"):
        drive()
    assert effects() == {} and live.calls == 0 and route.get() == "source"
    add_evidence()
    first = drive()
    assert first["status"] == "recovery_effects_confirmed"
    assert effects() == {PROMOTE: "confirmed_applied", ROUTE: "confirmed_applied"}
    assert drive("replacement") == first and live.calls == 1 and route.get() == "target"


def test_revoked_recovery_verifier_prevents_routing_after_promotion(recovery):
    live, route, add_evidence, drive, effects, _ = recovery
    live.fenced = live.revoke_on_promotion = True
    add_evidence()
    with pytest.raises(ContractError, match="revoked|trust"):
        drive()
    assert live.calls == 1 and route.get() == "source"
    assert effects() == {PROMOTE: "confirmed_applied"}


def test_event_is_acknowledged_only_after_both_stored_recovery_receipts(recovery):
    live, route, add_evidence, _, effects, deliver = recovery
    with pytest.raises(ContractError, match="stored outbox event"):
        deliver(forged=True)
    first = deliver()
    assert not first.acknowledge and first.status == "waiting_for_terminal_fence" and effects() == {}
    live.fenced = True
    waiting = deliver()
    assert not waiting.acknowledge and waiting.status == "waiting_for_recovery_evidence" and effects() == {}
    add_evidence()
    finished = deliver()
    assert finished.acknowledge and finished.result["receipt_only"] is True
    assert set(finished.result["receipts"]) == {PROMOTE, ROUTE}
    add_evidence(durable_lsn="0/FE")
    assert deliver() == finished and live.calls == 1 and route.get() == "target"


def test_lost_promotion_reply_waits_for_quiescence_and_only_reads_the_prior_effect(recovery):
    live, route, add_evidence, _, effects, deliver = recovery
    live.fenced = live.lose_promotion_response = True
    add_evidence()
    lost = deliver(owner=live.prior_owner)
    assert not lost.acknowledge and lost.status == "waiting_for_effect_reconciliation"
    assert effects() == {PROMOTE: "unknown"} and live.calls == 1 and route.get() == "source"

    busy = deliver()
    assert busy.status == "waiting_for_worker" and busy.retry_after_seconds == 30
    live.expire_previous_lease()
    assert deliver() == lost
    live.prior_worker_running = False
    assert deliver() == lost and effects() == {PROMOTE: "unknown"}

    live.remote_settled = True
    live.wrong_proof_scope = True
    with pytest.raises(ContractError, match="outside the physical recovery operation"):
        deliver()
    assert effects() == {PROMOTE: "unknown"}
    live.wrong_proof_scope = False
    finished = deliver()
    assert finished.acknowledge and set(finished.result["receipts"]) == {PROMOTE, ROUTE}
    assert deliver() == finished and live.calls == 1 and route.get() == "target"
    assert effects() == {PROMOTE: "confirmed_applied", ROUTE: "confirmed_applied"}

def test_guarded_worker_retires_its_lease_but_requires_independent_proof_before_transfer(recovery):
    live, route, add_evidence, _, effects, deliver = recovery
    live.fenced = live.lose_promotion_response = True
    add_evidence()
    stopped = deliver(owner=live.prior_owner, retire_on_uncertainty=True)
    assert not stopped.acknowledge and stopped.status == "retiring_for_effect_reconciliation"
    assert live.retired() == [(live.prior_owner, True, "retired_for_reconciliation")]
    assert effects() == {PROMOTE: "unknown"} and live.calls == 1 and route.get() == "source"

    # An expired owner, even with settled remote requests, may still be alive.
    live.remote_settled = True
    waiting = deliver(retire_on_uncertainty=True)
    assert not waiting.acknowledge and waiting.status == "waiting_for_effect_reconciliation"
    assert route.get() == "source"

    live.prior_worker_running = False
    live.remote_settled = False
    assert deliver(retire_on_uncertainty=True) == waiting
    assert effects() == {PROMOTE: "unknown"}

    live.remote_settled = True
    finished = deliver(retire_on_uncertainty=True)
    assert finished.acknowledge and set(finished.result["receipts"]) == {PROMOTE, ROUTE}
    assert deliver(retire_on_uncertainty=True) == finished
    assert live.calls == 1 and route.get() == "target"


def test_durable_route_requires_serving_readback_and_refuses_out_of_band_change(postgres_database):
    dsn, role = postgres_database
    tenant, app_id = uuid4().hex, "orders"
    standby = ResourceScope(tenant, app_id, "onprem", "standby")
    scope = replace(standby, environment_id="entry", resource_id="db-route")
    binding = PhysicalRecoveryBinding(standby, scope, "000000000123", "ap-northeast-2",
                                      "i-0123456789abcdef0", "123456", 2, "0/FF")
    registered = PhysicalRecoveryRouteRegistration(scope, "aws", "onprem", 1)
    plan = LifecyclePlan("recovery", tenant, app_id, "planner", PlanPurpose.RECOVERY,
        RevisionSet("a" * 64, registered.fingerprint, "b" * 64, "c" * 64),
        datetime.now(UTC) + timedelta(minutes=2), binding.steps, (binding.obligation,), "d" * 64, "Check durable routing")
    reader = PostgresSecurityRoutes(lambda: psycopg.connect(dsn, user=role), tenant_id=tenant)
    assert reader.register(app_id, scope.resource_id, "aws")["revision"] == 1
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        reader.switch(app_id, scope.resource_id, source="aws", target="onprem", expected_revision=1,
                      plan_digest=plan.fingerprint)
    writer_role = "recovery_route_" + uuid4().hex
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT").format(
                      sql.Identifier(writer_role)))
        grant_recovery_route_writer(admin, writer_role)
    routes = PostgresSecurityRoutes(lambda: psycopg.connect(dsn, user=writer_role), tenant_id=tenant)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        routes.register(app_id, "unapproved-route", "aws")

    app = FastAPI()
    available = True

    @app.get("/ready")
    def active_side():
        selected = route.selection()
        if not available or selected is None:
            return JSONResponse({}, status_code=503)
        return JSONResponse({}, headers={"x-sova-side": selected})

    def observe():
        response = client.get(origin + "/ready")
        return response.headers.get("x-sova-side") if response.status_code == 200 else None

    route = PostgresPhysicalRecoveryRoute(routes, binding, plan, registered, observe=observe)
    with serve(app) as origin, httpx.Client(trust_env=False) as client:
        assert route.get() == "source"
        available = False
        route.set("target")
        assert route.selection() == "target" and route.get() is None
        available = True
        reopened = PostgresPhysicalRecoveryRoute(routes, binding, plan, registered, observe=observe)
        assert reopened.get() == "target"
        assert routes.get(app_id, scope.resource_id)["plan_digest"] == plan.fingerprint
        routes.switch(app_id, scope.resource_id, source="onprem", target="unexpected", expected_revision=2,
                      plan_digest="e" * 64)
        assert reopened.get() is None
        with pytest.raises(ContractError, match="revision changed"):
            reopened.set("target")
