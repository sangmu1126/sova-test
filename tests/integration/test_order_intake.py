"""Prove durable order acceptance and recovery with real TLS and PostgreSQL."""

import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import json
from math import ceil
import os
from pathlib import Path
import ssl
import subprocess
import sys
from threading import Event
import time
from uuid import UUID, uuid4

import httpx
import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
import pytest
from fastapi.testclient import TestClient

from handoff_drive import local_budgets
from handoff_support import admitted_handoff
from postgres_business import Route, prepare as prepare_business
from qualification_intake_client import observe_intake
from qualification_orders import application, serve
from qualification_postgres import INTAKE_LOAD_PROFILES, certificates
from test_order_http_handoff import http_business as http_business, migrate, prepare

from sova.adapters.postgres_connections import ReusedConnections
from sova.adapters.sql_resources import migration_sql
from sova.application.service_contracts import example_service_contract
from sova.domain.contracts import ContractError
from sova.qualification.order_gateway import order_gateway
from sova.qualification.order_intake import (
    IntakeLeaseLost, bind_order_intake_role, install_order_intake, open_intake,
)
from sova.qualification.order_intake_worker import OrderIntakeDispatcher
from sova.qualification.requests import OrderIntent


pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls]


@pytest.fixture
def intake_roles(postgres_database, tmp_path):
    dsn, _ = postgres_database
    registered = []
    stores = []
    with psycopg.connect(dsn, autocommit=True) as admin:
        install_order_intake(admin)

    def create(tenant, run, *, dispatch=False, capacity=50, window=120, pool_connections=0,
               status_pool_connections=0, role_prefix="intake_"):
        role = role_prefix + uuid4().hex
        password = uuid4().hex
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(password)))
            registered.append((role, tenant, run))
            bind_order_intake_role(admin, role, tenant=tenant, run=run, dispatch=dispatch)
        path = tmp_path / role
        path.touch(mode=0o600)
        parameters = conninfo_to_dict(dsn, user=role, password=password)
        parameters.pop("connect_timeout")
        path.write_text(make_conninfo(**parameters))
        store = open_intake({"dsn_file": str(path), "capacity": capacity, "window_seconds": window,
                             "pool_connections": pool_connections, "status_pool_connections": status_pool_connections},
                            tenant=tenant, run=run)
        stores.append(store)
        return store, role

    yield create
    for store in stores:
        store.close()
    with psycopg.connect(dsn, autocommit=True) as admin:
        for role, tenant, run in registered:
            admin.execute("DELETE FROM sova_order_intake.orders WHERE tenant_id=%s AND run_id=%s", (tenant, run))
            admin.execute("DELETE FROM sova_order_intake.run_roles WHERE role_name=%s", (role,))
            for command in ("DROP OWNED BY {}", "DROP ROLE {}"):
                admin.execute(sql.SQL(command).format(sql.Identifier(role)))


def test_pooled_intake_checks_revocation_on_the_existing_session(intake_roles, postgres_database):
    pytest.importorskip("psycopg_pool")
    run = uuid4().hex
    store, role = intake_roles("pool-security", run, pool_connections=1)
    store.pool.wait(5)
    first = store.accept(OrderIntent("test", "customer-a", "before-revocation", "17.00"))
    with store.connect() as conn:
        original, tls = conn.execute(
            "SELECT pg_backend_pid(),(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())"
        ).fetchone()
        assert tls
        conn.execute("SELECT set_config('sova.pool_probe', 'reset-me', false)")
    with store.connect() as conn:
        assert conn.execute("SELECT pg_backend_pid(),current_setting('sova.pool_probe', true)").fetchone() == (original, "")
    with psycopg.connect(postgres_database[0]) as admin:
        admin.execute("DELETE FROM sova_order_intake.run_roles WHERE role_name=%s", (role,))
    assert store.status(UUID(hex=first["acceptance_id"]), "customer-a") is None
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        store.accept(OrderIntent("test", "customer-a", "after-revocation", "17.00"))
    with store.connect() as conn:
        assert conn.execute("SELECT pg_backend_pid()").fetchone()[0] == original


def test_role_binding_preserves_the_case_of_registered_logins(intake_roles):
    tenant, run = "intake-case", uuid4().hex
    writer, _ = intake_roles(tenant, run, role_prefix="Intake_")
    dispatcher, _ = intake_roles(tenant, run, dispatch=True, role_prefix="Dispatch_")
    other, _ = intake_roles(tenant, uuid4().hex, role_prefix="Other_")
    with writer.connect() as conn:
        assert conn.execute("SELECT sova_order_intake.run_allowed(%s,%s,false)", (tenant, run)).fetchone() == (True,)

    accepted = writer.accept(OrderIntent("case", "buyer", "before", "12.00"))
    receipt = UUID(hex=accepted["acceptance_id"])
    assert writer.status(receipt, "buyer") == accepted
    assert other.status(receipt, "buyer") is None
    assert dispatcher.claim().acceptance_id == receipt


def test_status_pool_saturation_does_not_consume_an_admission_connection(intake_roles, postgres_database):
    pytest.importorskip("psycopg_pool")
    from psycopg_pool import PoolTimeout

    store, role = intake_roles("intake-separated", uuid4().hex, pool_connections=1, status_pool_connections=1)
    store.wait_ready()
    first = store.accept(OrderIntent("before", "customer-a", "before", "17.11"))
    accepted = UUID(hex=first["acceptance_id"])
    with store.status_pool.connection() as busy:
        status_backend = busy.execute("SELECT pg_backend_pid()").fetchone()[0]
        with pytest.raises(PoolTimeout):
            store.status(accepted, "customer-a")
        second = store.accept(OrderIntent("during", "customer-a", "during", "17.12"))
        assert second["state"] == "accepted"
        with store.connect() as writer:
            assert writer.execute("SELECT pg_backend_pid()").fetchone()[0] != status_backend
    assert store.status(accepted, "customer-a") == first
    with psycopg.connect(postgres_database[0]) as admin:
        admin.execute("DELETE FROM sova_order_intake.run_roles WHERE role_name=%s", (role,))
    assert store.status(accepted, "customer-a") is None


def test_scope_policy_upgrade_preserves_existing_registrations_and_enforces_role_boundaries(
        intake_roles, postgres_database):
    tenant, run = "intake-upgrade", uuid4().hex
    intake, writer = intake_roles(tenant, run, pool_connections=1)
    dispatch, worker = intake_roles(tenant, run, dispatch=True, pool_connections=1)
    foreign, other = intake_roles(tenant, uuid4().hex)
    dsn, _ = postgres_database
    with psycopg.connect(dsn, autocommit=True) as admin:
        with admin.transaction():
            for policy in ("registered_read", "registered_intake", "registered_dispatch"):
                admin.execute(sql.SQL("DROP POLICY {} ON sova_order_intake.orders").format(sql.Identifier(policy)))
            admin.execute(migration_sql("postgres_order_intake_v1.sql"))
            for login in (writer, worker, other):
                admin.execute(sql.SQL("REVOKE EXECUTE ON FUNCTION sova_order_intake.admitted_scope(boolean) FROM {}")
                              .format(sql.Identifier(login)))
        earlier = OrderIntent("upgrade", "buyer", "before", "12.00")
        accepted = intake.accept(earlier)
        with intake.connect() as conn:
            old_backend, table_oid = conn.execute(
                "SELECT pg_backend_pid(), 'sova_order_intake.orders'::regclass::oid").fetchone()
        with dispatch.connect() as conn:
            old_dispatch_backend = conn.execute("SELECT pg_backend_pid()").fetchone()[0]

        install_order_intake(admin)
        assert intake.accept(earlier) == accepted
        assert foreign.status(UUID(hex=accepted["acceptance_id"]), "buyer") is None
        assert intake.accept(OrderIntent("upgrade", "buyer", "after", "13.00"))["state"] == "accepted"
        assert dispatch.claim().acceptance_id == UUID(hex=accepted["acceptance_id"])

        with intake.connect() as conn:
            assert conn.execute("SELECT pg_backend_pid(), 'sova_order_intake.orders'::regclass::oid").fetchone() == (
                old_backend, table_oid)
            assert conn.execute("SELECT * FROM sova_order_intake.admitted_scope(true)").fetchall() == []
        with dispatch.connect() as conn:
            assert conn.execute("SELECT pg_backend_pid()").fetchone()[0] == old_dispatch_backend
        assert admin.execute("SELECT relforcerowsecurity FROM pg_class "
                             "WHERE oid='sova_order_intake.orders'::regclass").fetchone() == (True,)
        admin.execute("DELETE FROM sova_order_intake.run_roles WHERE role_name=%s", (worker,))
        assert dispatch.claim() is None
        assert intake.status(UUID(hex=accepted["acceptance_id"]), "buyer") is not None


def test_role_bound_durable_intake_is_idempotent_and_capacity_limited(intake_roles, postgres_database):
    run = uuid4().hex
    intake, intake_role = intake_roles("orders", run, capacity=1)
    dispatch, _ = intake_roles("orders", run, dispatch=True)
    foreign, _ = intake_roles("other", run)
    intent = OrderIntent("test", "customer-a", "batch-a", "18.23")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(intake.accept, (intent, intent)))
    assert results[0] == results[1]
    acceptance_id = UUID(hex=results[0]["acceptance_id"])
    assert results[0]["state"] == "accepted"
    assert foreign.status(acceptance_id, intent.customer) is None
    assert intake.status(acceptance_id, "other-customer") is None
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        dispatch.accept(OrderIntent("test", "customer-b", "new", "2"))
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        intake.claim()
    with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState, match="durability"):
        with intake.connect() as conn:
            conn.execute("SET LOCAL synchronous_commit=off")
            conn.execute("""INSERT INTO sova_order_intake.orders (tenant_id,run_id,customer,idempotency_key,amount,expires_at)
                            VALUES (%s,%s,'test','unflushed',10,clock_timestamp()+interval '1 minute')""", ("orders", run))
    with pytest.raises(ContractError, match="different amount"):
        intake.accept(OrderIntent("test", "customer-a", "batch-a", "5"))
    with pytest.raises(ContractError, match="capacity"):
        intake.accept(OrderIntent("test", "customer-a", "batch-b", "5"))
    with psycopg.connect(postgres_database[0], autocommit=True) as admin:
        with pytest.raises(ContractError, match="another scope"):
            bind_order_intake_role(admin, intake_role, tenant="other", run=run, dispatch=False)
    assert dispatch.claim() is not None


def test_status_batch_returns_only_scoped_orders_and_observes_revocation(intake_roles, postgres_database):
    run = uuid4().hex
    store, role = intake_roles("orders", run, pool_connections=1, status_pool_connections=1)
    foreign, _ = intake_roles("foreign", run)
    first = store.accept(OrderIntent("test", "buyer", "first", "1"))
    second = store.accept(OrderIntent("test", "buyer", "second", "2"))
    other_customer = store.accept(OrderIntent("test", "other", "third", "3"))
    other_tenant = foreign.accept(OrderIntent("test", "buyer", "fourth", "4"))
    token = "a" * 32
    app = order_gateway(
        "https://active.example.test", ca_file=ssl.get_default_verify_paths().cafile, bearer_token="b" * 32,
        tenant="orders", run=run, intake=store, client_token=token, client_customer="buyer",
    )
    headers = {"authorization": "Bearer " + token, "x-qualification-tenant": "orders",
               "x-qualification-run": run, "x-order-customer": "buyer"}
    keys = [row["acceptance_id"] for row in (second, other_customer, other_tenant, first)] + [uuid4().hex]
    body = {"acceptance_ids": keys}
    endpoint = "/order-intake/status"
    with TestClient(app) as client:
        response = client.post(endpoint, json=body, headers=headers)
        assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        assert response.headers["retry-after"] == "1"
        assert response.json() == {"orders": [second, first]}
        assert client.get("/order-intake/" + keys[2], headers=headers).status_code == 404
        for invalid in ([], [keys[0], keys[0]], [None], [keys[0].upper()], [uuid4().hex for _ in range(33)]):
            assert client.post(endpoint, json={"acceptance_ids": invalid}, headers=headers).status_code == 422
        assert client.post(endpoint, json=body, headers=headers | {"authorization": "Bearer " + "b" * 32}
                           ).status_code == 401
        assert client.post(endpoint, json=body, headers=headers | {"x-qualification-run": "other"}).status_code == 403
        assert client.post(endpoint, json=body, headers=list(headers.items()) + [("x-order-customer", "other")]
                           ).status_code == 422
        other_headers = headers | {"x-order-customer": "other"}
        assert client.post(endpoint, json=body, headers=other_headers).status_code == 403
        assert client.get("/order-intake/" + keys[1], headers=other_headers).status_code == 403
        assert client.post("/order-intake", json={"customer": "other", "amount": "5"},
                           headers=headers | {"idempotency-key": "forbidden"}).status_code == 403
        assert client.get("/orders", params={"customer": "other", "idempotency_key": "third"},
                          headers=headers).status_code == 403
        with psycopg.connect(postgres_database[0]) as admin:
            admin.execute("DELETE FROM sova_order_intake.run_roles WHERE role_name=%s", (role,))
        assert client.post(endpoint, json=body, headers=headers).json() == {"orders": []}


def test_intake_and_dispatch_preserve_transaction_contract_with_conflicting_role_defaults(
        intake_roles, postgres_database):
    run = uuid4().hex
    intake, writer = intake_roles("order-database-defaults", run)
    dispatch, worker = intake_roles("order-database-defaults", run, dispatch=True)
    with psycopg.connect(postgres_database[0], autocommit=True) as admin:
        for role in (writer, worker):
            for config in ("default_transaction_isolation='repeatable read'", "default_transaction_read_only=on",
                           "synchronous_commit=off"):
                admin.execute(sql.SQL("ALTER ROLE {} SET " + config).format(sql.Identifier(role)))

    with intake.connect() as conn:
        assert conn.execute("""SELECT current_setting('transaction_isolation'),
            current_setting('transaction_read_only'),current_setting('synchronous_commit')""").fetchone() == (
            "repeatable read", "on", "off",
        )

    order = OrderIntent("test", "buyer", "unique", "17.43")
    with ThreadPoolExecutor(max_workers=4) as pool:
        admissions = list(pool.map(intake.accept, (order,) * 4))
    assert len({row["acceptance_id"] for row in admissions}) == 1
    assert admissions == [admissions[0]] * 4
    lease = dispatch.claim()
    assert lease is not None and dispatch.allows_submission(lease)
    dispatch.settle(lease, review_required=True)
    assert intake.status(lease.acceptance_id, order.customer)["state"] == "review"
    assert dispatch.claim() is None


def stop_dispatcher(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=6)


def tls_material(tmp_path):
    certificates(tmp_path)
    ca = str(tmp_path / "ca.pem")
    cert, key = (tmp_path / "server" / name for name in ("server.pem", "server-key.pem"))
    return ca, cert, key


def test_http_accepts_while_postgres_source_is_fenced_and_finishes_on_target(
        postgres_database, http_business, intake_roles, tmp_path, request):
    b = http_business
    handoff, journal, route = prepare(postgres_database, b, tmp_path)
    request.addfinalizer(journal.close)
    tenant, run = journal.scope["tenant_id"], journal.scope["run_id"]
    intake, _ = intake_roles(tenant, run)
    dispatch, _ = intake_roles(tenant, run, dispatch=True)
    ca, cert, key = tls_material(tmp_path)
    upstream_token, client_token = uuid4().hex, uuid4().hex
    headers = {"authorization": "Bearer " + client_token, "x-qualification-tenant": tenant,
               "x-qualification-run": run, "idempotency-key": "during", "x-order-customer": "intake-test"}
    base = {"customer": "intake-test", "amount": "26.01"}
    states = {b["names"]["src"]: "source", b["names"]["tgt"]: "target"}

    async def tick(origin):
        async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=ca), trust_env=False) as client:
            return await OrderIntakeDispatcher(dispatch, origin, bearer_token=upstream_token, client=client).tick()

    with serve(application(b, route, journal.scope, upstream_token, database_sides=states),
               certificate=cert, key=key) as origin:
        app = order_gateway(origin, ca_file=ca, bearer_token=upstream_token, tenant=tenant, run=run,
                            client_token=client_token, intake=intake)
        with serve(app, certificate=cert, key=key, lifespan=True) as entry:
            with httpx.Client(verify=ssl.create_default_context(cafile=ca), trust_env=False) as client:
                locations = []

                def while_fenced(kind):
                    if kind != "copy_content":
                        return
                    assert client.post(entry + "/order-intake", headers={**headers, "x-qualification-run": "wrong"},
                                       json=base).status_code == 403
                    assert client.post(entry + "/order-intake", headers={**headers, "authorization": "Bearer " + upstream_token},
                                       json=base).status_code == 401
                    accepted = client.post(entry + "/order-intake", headers=headers, json=base)
                    assert accepted.status_code == 202 and "receipt" not in accepted.json()
                    locations.append(accepted.headers["location"])
                    assert asyncio.run(tick(origin)) == "deferred"
                    assert client.get(entry + locations[-1], headers=headers).json()["state"] == "accepted"

                migrate(postgres_database, handoff, b, route, before=while_fenced)
                assert len(locations) == 1
                deadline = time.monotonic() + 20
                outcomes = []
                while time.monotonic() < deadline:
                    outcomes.append(asyncio.run(tick(origin)))
                    if outcomes[-1] in ("confirmed", "review"):
                        break
                    time.sleep(.1)
                final = client.get(entry + locations[0], headers=headers).json()
                assert final["state"] == "confirmed" and final["served_by"] == "target", (outcomes, final["state"])
                assert final["receipt"]["amount"] == "26.01"
                retry = client.post(entry + "/order-intake", headers=headers, json=base)
                assert retry.status_code == 200 and retry.json() == final
    with b["connect"](b["names"]["tgt"]) as db:
        assert db.execute("SELECT count(*) FROM orders WHERE customer='intake-test' AND idempotency_key='during'").fetchone() == (1,)


def test_restart_recovers_the_actual_order_without_repeating_the_post(
        http_business, intake_roles, tmp_path):
    b = http_business
    tenant, run = "orders", uuid4().hex
    intake, _ = intake_roles(tenant, run)
    dispatch, _ = intake_roles(tenant, run, dispatch=True)
    token = uuid4().hex
    src = b["names"]["src"]
    ca, cert, key = tls_material(tmp_path)
    first = intake.accept(OrderIntent("test", "restart", "paid", "18.29"))
    claimed = dispatch.claim(lease_seconds=1)
    assert not dispatch.allows_submission(claimed)
    scope = {"tenant_id": tenant, "run_id": run}
    writes = []
    app = application(b, Route(src), scope, token, database_sides={src: "source"}, after_commit=writes.append)
    headers = {"authorization": "Bearer " + token, "x-qualification-tenant": tenant,
               "x-qualification-run": run, "idempotency-key": "paid"}

    async def recover(origin):
        async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=ca), trust_env=False) as client:
            return await OrderIntakeDispatcher(dispatch, origin, bearer_token=token, client=client).tick()

    with serve(app, certificate=cert, key=key) as origin:
        with httpx.Client(verify=ssl.create_default_context(cafile=ca), trust_env=False) as client:
            response = client.post(origin + "/orders", headers=headers, json={"customer": "restart", "amount": "18.29"})
            assert response.status_code == 200
        time.sleep(1.05)  # The process died after the POST and left the claim unacknowledged.
        with pytest.raises(IntakeLeaseLost):
            dispatch.settle(claimed, receipt=response.json(), served_by="source")
        assert asyncio.run(recover(origin)) == "confirmed"
    result = intake.status(UUID(hex=first["acceptance_id"]), "restart")
    assert result["receipt"] == response.json() and result["served_by"] == "source"
    assert len(writes) == 1


def committed_orders(business, customer):
    with business["connect"](business["names"]["tgt"]) as db:
        rows = db.execute("""SELECT o.idempotency_key, o.id, o.amount, w.state, r.result FROM orders o
            LEFT JOIN work_items w ON o.id=w.order_id LEFT JOIN idempotency_results r USING (customer,idempotency_key)
            WHERE o.customer=%s""", (customer,)).fetchall()
        results = db.execute("SELECT idempotency_key FROM idempotency_results WHERE customer=%s", (customer,)).fetchall()
    assert len(rows) == len(results) == len({key for key, *_ in rows})
    assert {key for key, *_ in rows} == {key for (key,) in results}
    assert all(state == "done" and result == "confirmed" for _, _, _, state, result in rows)
    return {key: (order_id, amount) for key, order_id, amount, _, _ in rows}


@pytest.mark.parametrize("independent", [False, True], ids=["offline-single-server", "logical-independent-servers"])
def test_fixed_rate_admission_and_completion_across_one_planned_cutover(
        postgres_database, intake_roles, tmp_path, request, independent):
    b = independent_business(postgres_database[0]) if independent else request.getfixturevalue("http_business")
    strategy = "snapshot-cdc" if independent else "offline-copy"
    use_control_pool = independent and os.environ.get("SOVA_TEST_INTAKE_CONTROL_POOL") == "1"
    connect = None
    if use_control_pool:
        dsn, role = postgres_database
        control = ReusedConnections(lambda _: psycopg.connect(dsn, user=role))
        request.addfinalizer(control.close)
        def connect():
            return control("control")
    handoff = admitted_handoff(postgres_database, datetime.now(UTC) - timedelta(seconds=1),
                               adjust=local_budgets, strategy=strategy, connection_factory=connect)
    route = Route(b["names"]["src"])
    tenant, run = handoff["tenant"], uuid4().hex
    scope = {"tenant_id": tenant, "run_id": run}
    profile = os.environ.get("SOVA_TEST_INTAKE_LOAD_PROFILE", "baseline")
    count, interval = INTAKE_LOAD_PROFILES[profile]
    batch_status = os.environ.get("SOVA_TEST_BATCH_INTAKE_STATUS") == "1"
    capacity, completion_window = count + 40, 240
    use_intake_pool = independent and os.environ.get("SOVA_TEST_INTAKE_STORE_POOL") == "1"
    split_status = use_intake_pool and os.environ.get("SOVA_TEST_SPLIT_STATUS_POOL") == "1"
    writer_connections = 4 if split_status else 8
    intake, _ = intake_roles(tenant, run, capacity=capacity, window=completion_window,
                            pool_connections=writer_connections if use_intake_pool else 0,
                            status_pool_connections=4 if split_status else 0)
    dispatch, dispatch_role = intake_roles(tenant, run, dispatch=True, capacity=capacity, window=completion_window)
    separate_dispatchers = independent and os.environ.get("SOVA_TEST_INDEPENDENT_DISPATCHERS") == "1"
    use_admin_pool = independent and os.environ.get("SOVA_TEST_INTAKE_ADMIN_POOL") == "1"
    ca, cert, key = tls_material(tmp_path)
    browser_token, service_token = uuid4().hex, uuid4().hex
    headers = {"authorization": "Bearer " + browser_token, "x-qualification-tenant": tenant,
               "x-qualification-run": run, "x-order-customer": "load-test"}
    states = {b["names"]["src"]: "source", b["names"]["tgt"]: "target"}
    tls = ssl.create_default_context(cafile=ca)
    before_cutover, fenced, accepted_under_fence = Event(), Event(), Event()
    separate_client = separate_dispatchers and os.environ.get("SOVA_TEST_INDEPENDENT_INTAKE_CLIENT") == "1"
    prewarm_writers = separate_client and os.environ.get("SOVA_TEST_PREWARM_INTAKE_WRITERS") == "1"
    clients = os.environ.get("SOVA_TEST_INTAKE_CLIENT_PROCESSES")
    if clients is None:
        clients = "2" if os.environ.get("SOVA_TEST_PARALLEL_INTAKE_CLIENTS") == "1" else "1"
    if clients not in ("1", "2", "4"):
        pytest.fail("An exact bound on independent client processes is required")
    client_count = int(clients) if separate_client else 1
    events_dir = tmp_path / "offered-load"
    if separate_client:
        events_dir.mkdir(mode=0o700)

    def while_fenced(step):
        if step == ("apply_final_changes" if independent else "copy_content"):
            fenced.set()
            if separate_client:
                (events_dir / "fenced").touch()
            assert accepted_under_fence.wait(12), "No independent durable receipt while the old writer was fenced"

    def cutover():
        assert before_cutover.wait(20), "No source order completed before the cutover"
        if not use_admin_pool:
            return migrate(postgres_database, handoff, b, route, before=while_fenced, cdc=independent)
        with closing(ReusedConnections(b["connect"])) as pool:
            # Only the catalog's administrative factory pools. Application, writer
            # denial and inter-server replication all keep their original connections.
            return migrate(postgres_database, handoff, b | {"connect": pool}, route,
                           before=while_fenced, cdc=True)

    async def observe_users(entry, origin):
        async with httpx.AsyncClient(verify=tls, trust_env=False, timeout=2) as upstream:
            dispatcher = OrderIntakeDispatcher(dispatch, origin, bearer_token=service_token, client=upstream)

            async def dispatch_orders():
                while True:
                    result = await dispatcher.tick()
                    if result == "confirmed":
                        before_cutover.set()
                    if result in (None, "lease_lost"):
                        await asyncio.sleep(.2)

            def accepted():
                if fenced.is_set() and route.get() == b["names"]["src"]:
                    accepted_under_fence.set()

            def confirmed(report):
                if separate_dispatchers and report.get("served_by") == "source":
                    before_cutover.set()

            running = None if separate_dispatchers else asyncio.create_task(dispatch_orders())
            try:
                return await observe_intake(entry, tls=tls, headers=headers, count=count, interval=interval,
                                            accepted=accepted, confirmed=confirmed, batch_status=batch_status)
            finally:
                if running is not None:
                    running.cancel()
                    try:
                        await running
                    except asyncio.CancelledError:
                        pass

    def observe_independent_client(entry):
        body = {"entry": entry, "ca_file": ca, "headers": headers, "count": count,
                "interval": interval, "events_directory": str(events_dir), "batch_status": batch_status,
                "prewarm_writer": prewarm_writers}
        command = [sys.executable, str(Path(__file__).resolve().parents[1] / "qualification_intake_client.py")]
        children = []
        with ExitStack() as clients:
            for shard in range(client_count):
                output_file = events_dir / f"client-{shard}.json"
                output = clients.enter_context(output_file.open("w"))
                log = clients.enter_context((events_dir / f"client-{shard}.log").open("w"))
                proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=output, stderr=log, text=True)
                clients.callback(stop_dispatcher, proc)
                children.append((proc, output_file))
                proc.stdin.write(json.dumps(body | {"shard": shard, "client_count": client_count}))
                proc.stdin.close()
            readiness = time.monotonic() + 8
            while not all((events_dir / f"client-{shard}.ready").exists() for shard in range(client_count)):
                if time.monotonic() >= readiness or any(proc.poll() is not None for proc, _ in children):
                    raise RuntimeError("An independent intake client did not become ready")
                time.sleep(.025)
            start = time.monotonic() + .25
            staged = events_dir / "start.tmp"
            staged.write_text(str(start))
            staged.replace(events_dir / "start.monotonic")
            deadline = start + interval * count + 120
            while any(proc.poll() is None for proc, _ in children):
                if (events_dir / "source-confirmed").exists():
                    before_cutover.set()
                if (events_dir / "accepted-while-fenced").exists() and route.get() == b["names"]["src"]:
                    accepted_under_fence.set()
                if time.monotonic() >= deadline:
                    raise TimeoutError("An independent intake client exceeded its deadline")
                time.sleep(.025)
            timings, final = {}, {}
            for shard, (proc, output_file) in enumerate(children):
                if proc.returncode != 0:
                    raise RuntimeError("An independent intake client failed")
                shard_timings, shard_final = json.loads(output_file.read_text())
                expected = {f"cutover-{number:03d}" for number in range(shard, count, client_count)}
                if set(shard_timings) != expected or not set(shard_final) <= expected:
                    raise RuntimeError("An intake client did not submit its exact assigned requests")
                timings.update(shard_timings)
                final.update(shard_final)
            return timings, final

    app = application(b, route, scope, service_token, database_sides=states)
    processes = []
    worker_logs = []
    with ExitStack() as stack:
        origin = stack.enter_context(serve(app, certificate=cert, key=key))
        gateway = order_gateway(origin, ca_file=ca, bearer_token=service_token, tenant=tenant, run=run,
                                client_token=browser_token, intake=intake, client_customer="load-test")
        entry = stack.enter_context(serve(gateway, certificate=cert, key=key, lifespan=True))
        if separate_dispatchers:
            token_path = tmp_path / "dispatch.token"
            token_path.touch(mode=0o600)
            token_path.write_text(service_token)
            _, second_role = intake_roles(tenant, run, dispatch=True, capacity=capacity, window=completion_window)
            for number, role in enumerate((dispatch_role, second_role)):
                config_path = tmp_path / f"dispatch-{number}.json"
                config_path.touch(mode=0o600)
                config_path.write_text(json.dumps({
                    "origin": origin, "ca_file": ca, "token_file": str(token_path), "tenant": tenant, "run": run,
                    "intake": {"dsn_file": str(tmp_path / role), "capacity": capacity,
                               "window_seconds": completion_window, "pool_connections": 1 if use_intake_pool else 0},
                }))
                worker_log = tmp_path / f"worker-{number}.log"
                worker_logs.append(worker_log)
                log = stack.enter_context(worker_log.open("w"))
                proc = subprocess.Popen(
                    [sys.executable, "-m", "sova.qualification.order_intake_worker", "--config", str(config_path)],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                )
                processes.append(proc)
                stack.callback(stop_dispatcher, proc)
        with ThreadPoolExecutor(max_workers=1) as pool:
            changed = pool.submit(cutover)
            if separate_client:
                timings, final = observe_independent_client(entry)
            else:
                timings, final = asyncio.run(observe_users(entry, origin))
            final_state, observed = changed.result(timeout=20)
        assert all(proc.poll() is None for proc in processes)
    assert all(proc.poll() is not None for proc in processes)
    rows = committed_orders(b, "load-test")
    settled = {key: item["receipt"]["order_id"] for key, item in final.items() if item["state"] == "confirmed"}
    budgets = example_service_contract().document["spec"]["availability"]
    actual_activation = observed.get("activate_target")
    paused = observed.get("pause_admission")
    write_pause_ms = (actual_activation - paused).total_seconds() * 1000 if actual_activation and paused else None
    waits = [timings[key]["completion_wait_ms"] for key in settled]
    first_valid = sum(item["attempt_statuses"][0] in (200, 202) for item in timings.values())
    max_launch_delay = max((item["launch_delay_ms"] for item in timings.values()), default=None)
    uploads = [item["first_upload_delay_ms"] for item in timings.values() if item["first_upload_delay_ms"] is not None]
    max_upload_delay = max(uploads, default=None)
    on_time_uploads = sum(delay <= interval * 1000 for delay in uploads)
    rejected_attempts = Counter(str(code) if code is not None else "transport"
                                for item in timings.values() for code in item["attempt_statuses"] if code not in (200, 202))
    pooled_workers = sum(
        any(line.startswith("{") and json.loads(line).get("pooled_confirmation") is True
            for line in path.read_text().splitlines()) for path in worker_logs
    )
    intake_stats = intake.pool.get_stats() if intake.pool is not None else {}
    stages = {}
    for name, field, keys in (
        ("scheduled_to_launch", "launch_delay_ms", timings),
        ("launch_to_first_upload", "first_upload_from_launch_ms", timings),
        ("launch_to_transport", "first_upload_launch_to_transport_ms", timings),
        ("tcp_connect", "first_upload_tcp_ms", timings),
        ("tls_handshake", "first_upload_tls_ms", timings),
        ("http_headers_start_to_body_sent", "first_upload_http_send_ms", timings),
        ("launch_to_acceptance", "elapsed_ms", timings),
        ("acceptance_to_confirmation", "completion_after_ack_ms", settled),
        ("scheduled_to_confirmation", "completion_from_offer_ms", settled),
    ):
        points = sorted(timings[key][field] for key in keys if timings[key].get(field) is not None)
        stages[name] = {
            "samples": len(points),
            "p95_ms": round(points[ceil(len(points) * .95) - 1], 2) if points else None,
            "max_ms": round(points[-1], 2) if points else None,
        }
    transport = Counter()
    for timing in timings.values():
        delay = timing["first_upload_delay_ms"]
        connection = "new_tcp_observed" if timing["first_upload_tcp_started"] else "no_new_tcp_observed"
        outcome = "unobserved" if delay is None else "late" if delay > interval * 1000 else "in_interval"
        transport[f"{connection}_{outcome}"] += 1
    summary = {"scheduled": count, "accepted": sum(item["accepted"] for item in timings.values()),
               "load_profile": profile, "offered_interval_ms": round(interval * 1000),
               "separate_client_process": separate_client,
               "client_processes": client_count if separate_client else 0,
               "writer_health_reads_before_offers": client_count if prewarm_writers else 0,
               "maximum_schedule_delay_ms": max_launch_delay,
               "first_attempt_uploads_observed": len(uploads),
               "first_attempt_uploads_within_interval": on_time_uploads,
               "maximum_first_upload_delay_ms": max_upload_delay,
               "client_stage_latency": stages,
               "first_upload_transport_counts": dict(transport),
               "offered_schedule_met": (len(timings) == on_time_uploads == count
                                        and max_launch_delay <= interval * 1000),
               "intake_db_connections_opened": intake_stats.get("connections_num"),
               "intake_db_pool_requests": intake_stats.get("requests_num"),
               "separate_status_pool": split_status,
               "status_db_pool_requests": intake.status_pool.get_stats().get("requests_num") if split_status else None,
               "pooled_dispatch_processes": pooled_workers,
               "confirmed": len(settled), "independent_database_rows": len(rows),
               "matching_receipt_ids": settled == {key: order_id for key, (order_id, _) in rows.items()},
               "matching_committed_amounts": all(amount == Decimal("12.34") for _, amount in rows.values()),
               "independent_business_servers": independent, "strategy": strategy,
               "handoff_admin_pool": use_admin_pool, "handoff_control_pool": use_control_pool,
               "independent_dispatch_processes": len(processes), "dispatcher_processes_cleaned_up": bool(processes),
               "both_sides": sorted({item.get("served_by", "unverified") for item in final.values()}),
               "accepted_while_old_writer_fenced": accepted_under_fence.is_set(), "handoff_state": str(final_state.state),
               "handoff_steps": {name: stamp.isoformat() for name, stamp in observed.items() if isinstance(stamp, datetime)},
               "acknowledgment_latency_ms": [item["elapsed_ms"] for item in timings.values() if item["accepted"]],
               "first_attempt_accepted": first_valid,
               "submission_refusals_by_status": dict(rejected_attempts),
               "submission_refusals_by_reason": dict(Counter(reason for item in timings.values() for reason in item["refusals"])),
               "order_submission_retries": sum(len(item["attempt_statuses"]) - 1 for item in timings.values()),
               "unavailable_status_polls": sum(item.get("unavailable_status_polls", 0) for item in timings.values()),
               "status_http_requests": sum(item.get("status_http_requests", 0) for item in timings.values()),
               "batch_status": batch_status,
               "client_completion_wait_ms": waits,
               "pause_to_activation_ms": round(write_pause_ms, 2) if write_pause_ms is not None else None,
               "example_contract": {
                   "write_pause_budget_ms": budgets["max_write_admission_pause_ms"],
                   "client_completion_budget_ms": budgets["max_client_completion_wait_ms"],
                   "write_pause_budget_met": write_pause_ms is not None and 0 <= write_pause_ms <= budgets["max_write_admission_pause_ms"],
                   "all_client_completions_within_budget": len(waits) == count
                       and max(waits) <= budgets["max_client_completion_wait_ms"],
               },
               "recorded_at": datetime.now(UTC).isoformat(), "qualification_issued": False}
    if directory := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
        filename = "durable-order-independent-arrivals.json" if independent else "durable-order-arrivals.json"
        path = Path(directory) / filename
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
            json.dump(summary, file, indent=2)
    assert summary["accepted"] == summary["confirmed"] == count, summary
    assert summary["matching_receipt_ids"] and summary["matching_committed_amounts"]
    assert summary["both_sides"] == ["source", "target"] and summary["accepted_while_old_writer_fenced"]
    assert stages["scheduled_to_launch"]["samples"] == stages["launch_to_acceptance"]["samples"] == count
    assert stages["acceptance_to_confirmation"]["samples"] == stages["scheduled_to_confirmation"]["samples"] == count
    assert stages["launch_to_first_upload"]["samples"] == len(uploads)
    assert stages["http_headers_start_to_body_sent"]["samples"] == len(uploads)
    tls_handshakes = stages["tls_handshake"]["samples"]
    assert tls_handshakes <= stages["tcp_connect"]["samples"]
    assert tls_handshakes or prewarm_writers


def independent_business(control_dsn):
    databases = {side: os.environ.get(f"SOVA_TEST_ORDER_INDEPENDENT_{side.upper()}_DSN")
                 for side in ("source", "target")}
    if not all(databases.values()):
        pytest.skip("Explicit run-owned independent business servers required")
    identities = []
    for side, dsn in (("control", control_dsn), *databases.items()):
        deadline = time.monotonic() + 45
        while True:
            try:
                with psycopg.connect(dsn) as conn:
                    identity, tls = conn.execute("SELECT system_identifier::text,(SELECT ssl FROM pg_stat_ssl "
                                                 "WHERE pid=pg_backend_pid()) FROM pg_control_system()").fetchone()
                    assert tls, side
                    identities.append(identity)
                    break
            except psycopg.OperationalError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.2)
    assert len(set(identities)) == 3
    suffix = uuid4().hex[:10]
    names = {kind: f"{kind}_orders_{suffix}" for kind in ("src", "tgt", "scratch", "other")}
    hosts = {names["src"]: databases["source"]} | {name: databases["target"] for key, name in names.items() if key != "src"}
    app, batch, reader = (f"intake_{role}_{suffix}" for role in ("app", "batch", "replication"))
    for dsn in databases.values():
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(app)))
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(batch)))
    for name, dsn in hosts.items():
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
            if name == names["other"]:
                conn.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
            else:
                conn.execute(sql.SQL("COMMENT ON DATABASE {} IS 'approved-zone-a'").format(sql.Identifier(name)))

    def connect(database):
        return psycopg.connect(hosts[database], dbname=database)

    def connect_as(database, role):
        return psycopg.connect(hosts[database], dbname=database, user=role)

    prepare_business(names, app, batch, connect, connect_as, schema_on=(names["src"], names["tgt"], names["scratch"]))
    with connect(names["src"]) as conn:
        conn.execute("SELECT setval('public.order_number_seq',(SELECT max(id)+1 FROM orders),false)")
        for command in ("CREATE ROLE {} LOGIN REPLICATION", "GRANT USAGE ON SCHEMA public TO {}",
                        "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {}",
                        "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO {}"):
            conn.execute(sql.SQL(command).format(sql.Identifier(reader)))

    def replication(database):
        assert database == names["src"]
        return make_conninfo(os.environ["SOVA_TEST_POSTGRES_REPLICATION_CONNINFO"], dbname=database, user=reader)

    return {"names": names, "app": app, "batch": batch, "connect": connect, "connect_as": connect_as,
            "replication_conninfo": replication, "replication_role": reader}


def test_independent_intake_survives_a_tls_logical_handoff_and_source_shutdown(
        postgres_database, intake_roles, tmp_path):
    b = independent_business(postgres_database[0])
    handoff = admitted_handoff(postgres_database, datetime.now(UTC) - timedelta(seconds=1),
                               adjust=local_budgets, strategy="snapshot-cdc")
    tenant, run = handoff["tenant"], uuid4().hex
    intake, _ = intake_roles(tenant, run)
    dispatch, _ = intake_roles(tenant, run, dispatch=True)
    ca, cert, key = tls_material(tmp_path)
    tls = ssl.create_default_context(cafile=ca)
    scope = {"tenant_id": tenant, "run_id": run}
    state = {b["names"]["src"]: "source", b["names"]["tgt"]: "target"}
    route = Route(b["names"]["src"])
    token, visit = uuid4().hex, uuid4().hex
    headers = {"authorization": "Bearer " + visit, "x-qualification-tenant": tenant,
               "x-qualification-run": run, "x-order-customer": "relocation"}
    endpoints, planned, settled, logical_tls = {}, {}, {}, []

    async def drain(origin, stage, expected):
        async with httpx.AsyncClient(verify=tls, trust_env=False, timeout=3) as client:
            worker = OrderIntakeDispatcher(dispatch, origin, bearer_token=token, client=client)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                await worker.tick()
                withhold = []
                for order in stage:
                    response = await client.get(endpoints["gateway"] + planned[order], headers=headers)
                    status = response.json()
                    if status["state"] != "confirmed":
                        assert status["state"] == "accepted", status["state"]
                        withhold.append(order)
                    else:
                        assert status["served_by"] == expected
                        settled[order] = status["receipt"]["order_id"]
                stage = tuple(withhold)
                if not stage:
                    return
                await asyncio.sleep(.25)
            pytest.fail("Accepted order did not get a business receipt within the test deadline")

    def accept(key):
        with httpx.Client(verify=tls, trust_env=False, timeout=4) as client:
            response = client.post(endpoints["gateway"] + "/order-intake", headers=headers | {"idempotency-key": key},
                                   json={"customer": "relocation", "amount": "12.50"})
        assert response.status_code == 202
        planned[key] = response.headers["location"]

    def while_fenced(step):
        if step == "pause_admission":
            with b["connect"](b["names"]["src"]) as conn:
                logical_tls.extend(row[0] for row in conn.execute(
                    "SELECT tls.ssl FROM pg_stat_replication r JOIN pg_stat_ssl tls USING(pid) "
                    "WHERE r.usename=%s", (b["replication_role"],)))
        if step == "apply_final_changes":
            for key in ("queued-one", "queued-two", "queued-three"):
                accept(key)

    application_server = application(b, route, scope, token, database_sides=state)
    with serve(application_server, certificate=cert, key=key) as origin:
        gateway = order_gateway(origin, ca_file=ca, bearer_token=token, tenant=tenant, run=run, client_token=visit, intake=intake)
        with serve(gateway, certificate=cert, key=key, lifespan=True) as endpoint:
            endpoints["gateway"] = endpoint
            accept("before")
            asyncio.run(drain(origin, ("before",), "source"))
            cutover, _ = migrate(postgres_database, handoff, b, route, before=while_fenced, cdc=True)
            asyncio.run(drain(origin, ("queued-one", "queued-two", "queued-three"), "target"))
            owned = os.environ["SOVA_TEST_ORDER_INDEPENDENT_SOURCE_CONTAINER"]
            owner = os.environ["SOVA_TEST_ORDER_INDEPENDENT_RUN"]
            label = subprocess.check_output(["docker", "inspect", "--format", '{{index .Config.Labels "sova.qualification"}}',
                                             owned], text=True, timeout=15).strip()
            assert owned == "sova-" + owner + "-business-source" and owner.startswith("order-intake-") and label == owner
            subprocess.run(["docker", "stop", "--time", "8", owned], capture_output=True, check=True, timeout=20)
            with pytest.raises(psycopg.OperationalError):
                b["connect"](b["names"]["src"])
            accept("without-source")
            asyncio.run(drain(origin, ("without-source",), "target"))
    written = committed_orders(b, "relocation")
    result = {"three_distinct_servers": True, "logical_replication_tls": bool(logical_tls) and all(logical_tls),
              "source_unavailable": True, "post_source_stop_confirmed": True,
              "independent_order_readback": set(written) == set(planned)
              and settled == {key: order_id for key, (order_id, _) in written.items()}
              and all(amount == Decimal("12.50") for _, amount in written.values()), "business_orders_observed": len(written),
              "cutover_state": str(cutover.state), "qualification_issued": False}
    (Path(os.environ["SOVA_TEST_QUALIFICATION_ARTIFACTS"]) / "durable-order-independent.json").write_text(
        json.dumps(result, indent=2) + "\n")
    assert result["logical_replication_tls"] and result["independent_order_readback"]
