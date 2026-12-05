from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
import sqlite3

from botocore.exceptions import ClientError, EndpointConnectionError
from postgres_business import Route
from psycopg.pq import TransactionStatus
from support import permit_for
import pytest

from sova.adapters.postgres_physical_recovery import (
    PROMOTE, ROUTE, PhysicalRecoveryBinding, PostgresPhysicalRecovery, PostgresRecoveryState, ec2_is_terminated,
    promote_registered_standby,
)
from sova.adapters.sqlite_effects import SQLiteEffectJournal
from sova.application.effects import EffectExecutor, UncertainEffect
from sova.domain.contracts import ContractError, EffectStatus, ResourceScope
from sova.domain.evidence import RevisionSet
from sova.domain.plans import LifecyclePlan, PlanPurpose


@pytest.fixture
def binding():
    standby = ResourceScope("tenant", "orders", "onprem", "standby")
    return PhysicalRecoveryBinding(standby, replace(standby, environment_id="entry", resource_id="https"),
                                   "000000000123", "ap-northeast-2", "i-0123456789abcdef0", "123456", 2, "0/FF")


@pytest.fixture
def setup(binding, now, tmp_path):
    revision = binding.steps[0].expected_revision
    plan = LifecyclePlan("recovery", "tenant", "orders", "planner", PlanPurpose.RECOVERY,
        RevisionSet(revision, revision, revision, revision), now + timedelta(minutes=1), binding.steps,
        (binding.obligation,), "a" * 64, "Recover after the source host has shut down")
    path = tmp_path / "effects.sqlite"
    state = SimpleNamespace(fenced=True, available=True, row=PostgresRecoveryState("123456", True, 2, "0/FF"),
                            promotions=0, lose_reply=False, allow_reconcile=False)
    route = Route("source")

    def promote():
        state.promotions += 1
        state.row = replace(state.row, in_recovery=False, timeline=3, durable_lsn="0/100")
        if state.lose_reply:
            raise TimeoutError("Promotion result lost")
        return True

    def authorize(command, permit, at, mutation):
        if not mutation and not state.allow_reconcile:
            raise ContractError("Previous writer must be quiescent before reconciliation")

    def build():
        db = sqlite3.connect(path)
        journal = SQLiteEffectJournal(db)
        adapter = PostgresPhysicalRecovery(binding, plan, journal, source_terminal=lambda: state.fenced,
            standby_state=lambda: state.row, promote=promote, route=route, target_ready=lambda: state.available)
        return db, adapter, EffectExecutor(journal, authorize=authorize, clock=lambda: now,
                                          before_dispatch=adapter.require_dispatch)

    commands = tuple(plan.command(step, operation_id="operation", epoch=1) for step in (PROMOTE, ROUTE))
    return state, route, build, commands


@pytest.mark.parametrize("fenced,changes", [
    (False, {}), (True, {"durable_lsn": "0/FE"}), (True, {"system_identifier": "98765"}),
    (True, {"timeline": 3}), (True, {"in_recovery": False}),
])
def test_wrong_fence_and_standby_state_cannot_promote(setup, fenced, changes):
    state, route, build, (promotion, switch) = setup
    db, adapter, executor = build()
    try:
        state.fenced = fenced
        state.row = replace(state.row, **changes)
        with pytest.raises(ContractError):
            executor.execute(promotion, permit_for(promotion), adapter)
        assert executor.journal.get(promotion).status == EffectStatus.NOT_APPLIED
        with pytest.raises(ContractError, match="confirmed promotion"):
            adapter.require_dispatch(switch)
        assert state.promotions == 0 and route.get() == "source"
    finally:
        db.close()


def test_lost_reply_holds_route_across_restart_until_authorized_readback(setup):
    state, route, build, (promotion, switch) = setup
    db, adapter, executor = build()
    try:
        state.lose_reply = True
        with pytest.raises(UncertainEffect, match="read-only"):
            executor.execute(promotion, permit_for(promotion), adapter)
        assert executor.journal.get(promotion).status == EffectStatus.UNKNOWN
    finally:
        db.close()

    db, adapter, executor = build()
    try:
        with pytest.raises(UncertainEffect, match="cannot be replayed"):
            executor.execute(promotion, permit_for(promotion), adapter)
        with pytest.raises(ContractError, match="confirmed promotion"):
            adapter.require_dispatch(switch)
        with pytest.raises(ContractError, match="quiescent"):
            executor.reconcile(promotion, permit_for(promotion), adapter)
        state.allow_reconcile = True
        assert executor.reconcile(promotion, permit_for(promotion), adapter).status == EffectStatus.APPLIED
        state.available = False
        with pytest.raises(ContractError, match="cannot reach"):
            adapter.require_dispatch(switch)
        assert route.get() == "source"
        state.available = True
        assert executor.execute(switch, permit_for(switch), adapter).status == EffectStatus.APPLIED
        assert route.get() == "target" and state.promotions == 1
    finally:
        db.close()


def test_ec2_fence_accepts_only_matching_owner_instance_region_and_terminal_state(binding):
    ec2 = SimpleNamespace(meta=SimpleNamespace(region_name=binding.source_region))
    response = {"Reservations": [{"OwnerId": binding.source_account, "Instances": [
        {"InstanceId": binding.source_instance, "State": {"Name": "stopped"}},
    ]}]}
    ec2.describe_instances = lambda *, InstanceIds: response if InstanceIds == [binding.source_instance] else None
    assert not ec2_is_terminated(ec2, binding)
    response["Reservations"][0]["Instances"][0]["State"]["Name"] = "terminated"
    assert ec2_is_terminated(ec2, binding)
    response["NextToken"] = "partial"
    assert not ec2_is_terminated(ec2, binding)
    del response["NextToken"]
    assert not ec2_is_terminated(ec2, replace(binding, source_account="000000000099"))
    ec2.meta.region_name = "ap-northeast-1"
    with pytest.raises(ContractError, match="region"):
        ec2_is_terminated(ec2, binding)


@pytest.mark.parametrize("error", [
    EndpointConnectionError(endpoint_url="https://ec2.ap-northeast-2.amazonaws.com"),
    ClientError({"Error": {"Code": "UnauthorizedOperation"}}, "DescribeInstances"),
])
def test_aws_readback_failure_does_not_confirm_a_source_fence(binding, error):
    def unavailable(**_):
        raise error

    ec2 = SimpleNamespace(meta=SimpleNamespace(region_name=binding.source_region), describe_instances=unavailable)
    assert ec2_is_terminated(ec2, binding) is False

@pytest.mark.parametrize("mode,privileged,durable,allowed", [
    ("require", False, "0/FF", False), ("verify-full", True, "0/FF", False),
    ("verify-full", False, "0/FE", False), ("verify-full", False, "0/FF", True),
])
def test_promotion_rechecks_tls_actor_and_wal_on_the_mutating_connection(binding, mode, privileged, durable, allowed):
    queries = []
    rows = iter([("orders", "recovery", "recovery", privileged), ("123456", True, "2", durable), None, (True,)])

    def execute(query):
        queries.append(query)
        return SimpleNamespace(fetchone=lambda: next(rows)) if not query.startswith("SET ") else next(rows)

    connection = SimpleNamespace(autocommit=True, pgconn=SimpleNamespace(ssl_in_use=True),
        info=SimpleNamespace(transaction_status=TransactionStatus.IDLE, get_parameters=lambda: {"sslmode": mode}),
        execute=execute)
    if allowed:
        assert promote_registered_standby(connection, binding, database="orders", role="recovery")
        assert "pg_promote" in queries[-1] and len(queries) == 4
    else:
        with pytest.raises(ContractError):
            promote_registered_standby(connection, binding, database="orders", role="recovery")
        assert not any("pg_promote" in query for query in queries)
