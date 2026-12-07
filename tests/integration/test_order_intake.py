"""Prove durable order acceptance and recovery with real TLS and PostgreSQL."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import ssl
import subprocess
from threading import Event
import time
from uuid import UUID, uuid4

import httpx
import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
import pytest

from handoff_drive import local_budgets
from handoff_support import admitted_handoff
from postgres_business import Route, prepare as prepare_business
from qualification_orders import application, serve
from qualification_postgres import certificates
from test_order_http_handoff import http_business as http_business, migrate, prepare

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
    with psycopg.connect(dsn, autocommit=True) as admin:
        install_order_intake(admin)

    def create(tenant, run, *, dispatch=False, capacity=50, window=120):
        role = "intake_" + uuid4().hex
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
        store = open_intake({"dsn_file": str(path), "capacity": capacity, "window_seconds": window},
                            tenant=tenant, run=run)
        return store, role

    yield create
    with psycopg.connect(dsn, autocommit=True) as admin:
        for role, tenant, run in registered:
            admin.execute("DELETE FROM sova_order_intake.orders WHERE tenant_id=%s AND run_id=%s", (tenant, run))
            admin.execute("DELETE FROM sova_order_intake.run_roles WHERE role_name=%s", (role,))
            for command in ("DROP OWNED BY {}", "DROP ROLE {}"):
                admin.execute(sql.SQL(command).format(sql.Identifier(role)))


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


def test_fixed_rate_admission_and_completion_across_one_planned_cutover(
        postgres_database, http_business, intake_roles, tmp_path, request):
    b = http_business
    handoff, journal, route = prepare(postgres_database, b, tmp_path)
    request.addfinalizer(journal.close)
    tenant, run = journal.scope["tenant_id"], journal.scope["run_id"]
    intake, _ = intake_roles(tenant, run, capacity=160, window=240)
    dispatch, _ = intake_roles(tenant, run, dispatch=True)
    ca, cert, key = tls_material(tmp_path)
    browser_token, service_token = uuid4().hex, uuid4().hex
    headers = {"authorization": "Bearer " + browser_token, "x-qualification-tenant": tenant,
               "x-qualification-run": run, "x-order-customer": "load-test"}
    states = {b["names"]["src"]: "source", b["names"]["tgt"]: "target"}
    tls = ssl.create_default_context(cafile=ca)
    before_cutover, fenced, accepted_under_fence = Event(), Event(), Event()
    count, interval = 120, .75

    def while_fenced(step):
        if step == "copy_content":
            fenced.set()
            assert accepted_under_fence.wait(12), "No independent durable receipt while the old writer was fenced"

    def cutover():
        assert before_cutover.wait(20), "No source order completed before the cutover"
        return migrate(postgres_database, handoff, b, route, before=while_fenced)

    async def observe_users(entry, origin):
        async with httpx.AsyncClient(verify=tls, trust_env=False, timeout=3) as visitor, \
                httpx.AsyncClient(verify=tls, trust_env=False, timeout=2) as upstream:
            worker = OrderIntakeDispatcher(dispatch, origin, bearer_token=service_token, client=upstream)
            first = asyncio.Event()
            timings = {}

            async def dispatch_orders():
                while True:
                    result = await worker.tick()
                    if result == "confirmed" and not first.is_set():
                        first.set()
                        before_cutover.set()
                    if result in (None, "lease_lost"):
                        await asyncio.sleep(.2)

            async def submit(number):
                started = time.monotonic()
                key = f"cutover-{number:03d}"
                try:
                    # Keep the same business key if the client loses the initial response.
                    for attempt in range(3):
                        response = await visitor.post(entry + "/order-intake", headers=headers | {"idempotency-key": key},
                                                      json={"customer": "load-test", "amount": "12.34"})
                        if response.status_code != 503:
                            break
                        await asyncio.sleep(.2 * (attempt + 1))
                    if response.status_code in (200, 202):
                        if fenced.is_set() and route.get() == b["names"]["src"]:
                            accepted_under_fence.set()
                        timings[key] = {"accepted": True, "status": response.status_code,
                                        "elapsed_ms": round((time.monotonic() - started) * 1000, 2)}
                        return key, response.headers["location"]
                    timings[key] = {"accepted": False, "status": response.status_code}
                except httpx.HTTPError:
                    timings[key] = {"accepted": False, "status": None}
                return key, None

            loop = asyncio.get_running_loop()
            running = asyncio.create_task(dispatch_orders())
            try:
                start = loop.time()
                tasks = []
                for n in range(count):
                    await asyncio.sleep(max(0, start + interval * n - loop.time()))
                    tasks.append(asyncio.create_task(submit(n)))
                receipts = {key: location for key, location in await asyncio.gather(*tasks) if location}
                final = {}
                deadline = loop.time() + 110
                while receipts and loop.time() < deadline:
                    for key, location in tuple(receipts.items()):
                        response = await visitor.get(entry + location, headers=headers)
                        if response.status_code != 200:
                            continue
                        report = response.json()
                        if report["state"] in ("confirmed", "review"):
                            final[key] = report
                            del receipts[key]
                    if receipts:
                        await asyncio.sleep(.6)
                return timings, final
            finally:
                running.cancel()
                try:
                    await running
                except asyncio.CancelledError:
                    pass

    app = application(b, route, journal.scope, service_token, database_sides=states)
    with serve(app, certificate=cert, key=key) as origin:
        gateway = order_gateway(origin, ca_file=ca, bearer_token=service_token, tenant=tenant, run=run,
                                client_token=browser_token, intake=intake)
        with serve(gateway, certificate=cert, key=key, lifespan=True) as entry, ThreadPoolExecutor(max_workers=1) as pool:
            changed = pool.submit(cutover)
            timings, final = asyncio.run(observe_users(entry, origin))
            final_state, observed = changed.result(timeout=20)
    with b["connect"](b["names"]["tgt"]) as db:
        rows = dict(db.execute("SELECT orders.idempotency_key,orders.id FROM orders JOIN work_items "
            "ON orders.id=work_items.order_id JOIN idempotency_results USING (customer,idempotency_key) "
            "WHERE orders.customer='load-test' AND work_items.state='done' AND idempotency_results.result='confirmed'").fetchall())
    settled = {key: item["receipt"]["order_id"] for key, item in final.items() if item["state"] == "confirmed"}
    summary = {"scheduled": count, "accepted": sum(item["accepted"] for item in timings.values()),
               "confirmed": len(settled), "independent_database_rows": len(rows), "matching_receipt_ids": settled == rows,
               "both_sides": sorted({item.get("served_by", "unverified") for item in final.values()}),
               "accepted_while_old_writer_fenced": accepted_under_fence.is_set(), "handoff_state": str(final_state.state),
               "handoff_steps": {name: stamp.isoformat() for name, stamp in observed.items() if isinstance(stamp, datetime)},
               "acknowledgment_latency_ms": [item["elapsed_ms"] for item in timings.values() if item["accepted"]],
               "recorded_at": datetime.now(UTC).isoformat(), "qualification_issued": False}
    if directory := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
        path = Path(directory) / "durable-order-arrivals.json"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
            json.dump(summary, file, indent=2)
    assert summary["accepted"] == summary["confirmed"] == count, summary
    assert settled == rows and summary["both_sides"] == ["source", "target"]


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
    names = {"src": "source_orders", "tgt": "target_orders", "scratch": "restore_orders", "other": "unrelated_orders"}
    hosts = {names["src"]: databases["source"]} | {name: databases["target"] for key, name in names.items() if key != "src"}
    app, batch, reader = "intake_test_app", "intake_test_batch", "intake_test_replication"
    for dsn in databases.values():
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute("CREATE ROLE intake_test_app LOGIN")
            conn.execute("CREATE ROLE intake_test_batch LOGIN")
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
        conn.execute("CREATE ROLE intake_test_replication LOGIN REPLICATION")
        conn.execute("GRANT USAGE ON SCHEMA public TO intake_test_replication")
        conn.execute("GRANT SELECT ON ALL TABLES IN SCHEMA public TO intake_test_replication")
        conn.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO intake_test_replication")

    def replication(database):
        assert database == names["src"]
        return make_conninfo(os.environ["SOVA_TEST_POSTGRES_REPLICATION_CONNINFO"], dbname=database, user=reader)

    return {"names": names, "app": app, "batch": batch, "connect": connect, "connect_as": connect_as,
            "replication_conninfo": replication}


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
    endpoints, planned, logical_tls = {}, {}, []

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
                    "WHERE r.usename='intake_test_replication'"))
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
    with b["connect"](b["names"]["tgt"]) as conn:
        written = {row[0] for row in conn.execute("SELECT idempotency_key FROM orders WHERE customer='relocation'")}
    result = {"three_distinct_servers": True, "logical_replication_tls": bool(logical_tls) and all(logical_tls),
              "source_unavailable": True, "post_source_stop_confirmed": True,
              "independent_order_readback": written == set(planned), "business_orders_observed": len(written),
              "cutover_state": str(cutover.state), "qualification_issued": False}
    (Path(os.environ["SOVA_TEST_QUALIFICATION_ARTIFACTS"]) / "durable-order-independent.json").write_text(
        json.dumps(result, indent=2) + "\n")
    assert result["logical_replication_tls"] and result["independent_order_readback"]
