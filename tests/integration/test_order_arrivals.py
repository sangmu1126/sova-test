"""Fixed-rate input across real TLS, application commits and client retries."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import ssl
from threading import Event
from uuid import uuid4

import httpx
import pytest

from handoff_drive import local_budgets
from handoff_support import admitted_handoff
from postgres_business import Route
from qualification_orders import application, observe, serve
from qualification_postgres import certificates
from test_order_http_handoff import http_business as http_business
from test_order_http_handoff import migrate

from sova.qualification.bounded_orders import BoundedOrderClient, CompletionBudget
from sova.qualification.order_gateway import DEADLINE_SECONDS, order_gateway
from sova.qualification.order_load import OrderArrivalProfile, run_order_arrivals
from sova.qualification.requests import RequestJournal, receipt_matches, reconcile
from sova.domain.handoff_authority import HandoffState


pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls]


def record(run, profile, snapshot, observation, integrity, case):
    if directory := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
        path = Path(directory) / f"open-loop-{case}.json"
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            json.dump({"profile": profile, "arrivals": run, "client_journal": snapshot,
                       "database_observation": observation, "integrity": integrity}, file, indent=2)
            file.write("\n")


@pytest.mark.parametrize(("case", "profile"), [
    ("response-delay", OrderArrivalProfile(requests=30, interval_ms=300, max_in_flight=6)),
    ("capacity", OrderArrivalProfile(requests=30, interval_ms=75, max_in_flight=1)),
])
def test_fixed_rate_tls_orders_reconcile_without_hiding_capacity(http_business, tmp_path, case, profile):
    budget = CompletionBudget(seconds=6, attempt_seconds=1.2)
    source_profile = {"arrivals": asdict(profile), "budget": asdict(budget),
                      "first_response_delay_ms": 2500}
    digest = hashlib.sha256(json.dumps(source_profile, sort_keys=True).encode()).hexdigest()
    journal = RequestJournal.create(tmp_path / "arrivals.sqlite", tenant_id="qualification-tenant",
                                    run_id=f"arrivals-{uuid4().hex}", profile_digest=digest)
    token = uuid4().hex
    route = Route(http_business["names"]["src"])
    certificates(tmp_path)
    cert, key = (tmp_path / "server" / name for name in ("server.pem", "server-key.pem"))
    app = application(http_business, route, journal.scope, token)

    async def delayed_response(scope, receive, send):
        delay = (scope["type"] == "http" and scope["method"] == "POST"
                 and (b"idempotency-key", b"burst-00001") in scope["headers"])

        async def delayed_send(message):
            if delay and message["type"] == "http.response.start" and message["status"] == 200:
                await asyncio.sleep(2.5)
            await send(message)

        await app(scope, receive, delayed_send)

    async def submit(origin):
        async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=str(tmp_path / "ca.pem")),
                                     trust_env=False, limits=httpx.Limits(max_connections=profile.max_in_flight)) as transport:
            client = BoundedOrderClient(origin, bearer_token=token, journal=journal, client=transport,
                                        budget=budget, jitter=lambda _low, _high: 0)
            return await run_order_arrivals(client, profile=profile, customer="load-test", key_prefix="burst")

    try:
        with serve(delayed_response, certificate=cert, key=key) as origin:
            run = asyncio.run(submit(origin))
        snapshot = journal.snapshot()
        observation = observe(http_business, route.get(), journal)
        integrity = reconcile(snapshot, observation)
        record(run, source_profile, snapshot, observation, integrity, case)
        assert len(snapshot["requests"]) == len(run["arrivals"]) == run["planned"] == 30
        assert run["confirmed"] == run["reached_transport"] == len(observation["orders"])
        assert run["confirmed"] + run["capacity_dropped"] + run["scheduler_missed"] == run["planned"]
        assert run["qualification_issued"] is False
        first_attempts = [entry for entry in snapshot["attempts"] if entry["request_id"] == "burst-00001"]
        assert [entry["kind"] for entry in first_attempts] == ["submit", "lookup"]
        outcomes = {entry["attempt_id"]: entry["status"] for entry in snapshot["outcomes"]}
        assert [outcomes[entry["attempt_id"]] for entry in first_attempts] == [None, 200]
        if case == "response-delay":
            assert run["confirmed"] == 30
            assert integrity["data_integrity"] == "SATISFIED"
        else:
            assert run["capacity_dropped"] > 0
            assert integrity["data_integrity"] == "UNKNOWN"
            unobserved = [item["request_id"] for item in integrity["requests"] if item["resolution"] == "UNKNOWN"]
            assert unobserved == [row["request_id"] for row in run["arrivals"] if row["transport_calls"] == 0]
    finally:
        journal.close()


@pytest.mark.parametrize(("mode", "lookup_retry_after_seconds"), [
    ("baseline", None), ("lookup-backpressure", 1), ("gateway", 1), ("gateway-cdc", 1),
    ("gateway-cdc-window", 1), ("gateway-cdc-control-pool", 1),
], ids=["baseline", "lookup-backpressure", "gateway-offline", "gateway-cdc", "gateway-cdc-window",
        "gateway-cdc-control-pool"])
def test_fixed_rate_tls_orders_cover_fenced_writer_and_target(
        postgres_database, http_business, tmp_path, mode, lookup_retry_after_seconds, request):
    # Both PostgreSQL sides and the HTTP listener are independent of the load scheduler.
    cdc = mode.startswith("gateway-cdc")
    gateway_enabled = mode.startswith("gateway")
    if cdc and not os.environ.get("SOVA_TEST_POSTGRES_REPLICATION_CONNINFO"):
        pytest.skip("Use the isolated arrivals harness with a TLS replication client")
    pooled = mode == "gateway-cdc-control-pool"
    connect = None
    if pooled:
        if os.environ.get("SOVA_TEST_CONTROL_POOL_PINNED") != "1":
            pytest.skip("This comparison requires the pinned local control pool")
        from qualification_pool import ControlPool

        stack = ExitStack()
        request.addfinalizer(stack.close)
        connect = stack.enter_context(ControlPool(*postgres_database)).connect
    h = admitted_handoff(postgres_database, datetime.now(UTC) - timedelta(seconds=1), adjust=local_budgets,
                         strategy="snapshot-cdc" if cdc else "offline-copy", connection_factory=connect)
    route = Route(http_business["names"]["src"])
    profile = OrderArrivalProfile(requests=180 if mode in {"gateway-cdc-window", "gateway-cdc-control-pool"} else 100,
                                  interval_ms=500, max_in_flight=64)
    budget = CompletionBudget(seconds=30, max_attempts=16, attempt_seconds=18 if gateway_enabled else 4)
    document = {"arrivals": asdict(profile), "budget": asdict(budget), "fenced_probe_wait_seconds": 5,
                "lookup_retry_after_seconds": lookup_retry_after_seconds, "ingress_wait": gateway_enabled,
                "data_strategy": "snapshot-cdc" if cdc else "offline-copy",
                "control_database_pool": pooled}
    journal = RequestJournal.create(tmp_path / "fixed-load.sqlite", tenant_id=h["tenant"],
        run_id=f"cutover-{uuid4().hex}", profile_digest=hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest())
    token = uuid4().hex
    source_ok, source_denied = Event(), Event()
    events = []
    upstream_responses = []
    replication_tls = []
    certificates(tmp_path)
    cert, key = (tmp_path / "server" / name for name in ("server.pem", "server-key.pem"))

    def observe_attempt(event):
        events.append({**event, "route_at_completion": route.get()})
        if event["kind"] == "submit" and event["status"] == 200:
            source_ok.set()

    async def observe_upstream(scope, receive, send):
        async def observed_send(message):
            if scope["type"] == "http" and scope["path"] == "/orders" and message["type"] == "http.response.start":
                served = dict(message["headers"]).get(b"x-sova-side", b"unknown").decode()
                upstream_responses.append({"method": scope["method"], "status": message["status"], "route": served})
                if served == "source" and scope["method"] == "POST" and message["status"] == 503:
                    source_denied.set()
            await send(message)

        await app(scope, receive, observed_send)

    def while_fenced(step):
        if cdc and step == "pause_admission":
            with http_business["connect"](http_business["names"]["src"]) as conn:
                replication_tls.extend(row[0] for row in conn.execute(
                    "SELECT tls.ssl FROM pg_stat_replication r JOIN pg_stat_ssl tls USING(pid) "
                    "JOIN pg_replication_slots slot ON slot.active_pid=r.pid "
                    "WHERE slot.database=current_database()"))
        if step == ("apply_final_changes" if cdc else "copy_content"):
            assert source_denied.wait(5), "Expected a real request while the source writer is fenced"

    def cutover():
        assert source_ok.wait(5), "No confirmed order before cutover"
        return migrate(postgres_database, h, http_business, route, before=while_fenced,
                       check_completed=False, cdc=cdc)

    async def submit(origin):
        async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=str(tmp_path / "ca.pem")),
                                     trust_env=False, limits=httpx.Limits(max_connections=profile.max_in_flight)) as transport:
            client = BoundedOrderClient(origin, bearer_token=token, journal=journal, client=transport,
                                        budget=budget, observer=observe_attempt, side_header="x-sova-side")
            return await run_order_arrivals(client, profile=profile, customer="handoff-load", key_prefix="handoff")

    def verify_target(origin):
        confirmed = next((event["request_id"] for event in events if event["status"] == 200), None)
        if confirmed is None:
            return "no_confirmed_sample"
        key = {"customer": "handoff-load", "idempotency_key": confirmed}
        try:
            with httpx.Client(verify=ssl.create_default_context(cafile=str(tmp_path / "ca.pem")),
                              trust_env=False, follow_redirects=False, timeout=DEADLINE_SECONDS + 1) as client:
                response = client.get(origin + "/orders", params=key,
                                      headers={"authorization": "Bearer " + token,
                                               "x-qualification-tenant": journal.scope["tenant_id"],
                                               "x-qualification-run": journal.scope["run_id"]})
            if response.status_code != 200:
                return f"http_{response.status_code}"
            if response.headers.get("x-sova-side") != "target":
                return "wrong_response_side"
            if not receipt_matches(response.json(), key | {"amount": "12.34"}):
                return "receipt_mismatch"
            return "confirmed_target"
        except (httpx.HTTPError, ValueError):
            return "unconfirmed_response"

    try:
        app = application(http_business, route, journal.scope, token,
                          lookup_retry_after_seconds=lookup_retry_after_seconds,
                          database_sides={http_business["names"]["src"]: "source", http_business["names"]["tgt"]: "target"})
        with serve(observe_upstream, certificate=cert, key=key) as origin:
            with ThreadPoolExecutor(max_workers=1) as pool:
                cutover_result = pool.submit(cutover)
                if gateway_enabled:
                    gateway = order_gateway(origin, ca_file=str(tmp_path / "ca.pem"), bearer_token=token,
                                            tenant=journal.scope["tenant_id"], run=journal.scope["run_id"], capacity=64)
                    with serve(gateway, certificate=cert, key=key, lifespan=True) as client_origin:
                        run = asyncio.run(submit(client_origin))
                        cutover_state, transition_times = cutover_result.result(timeout=15)
                        target_readback = verify_target(client_origin)
                        direct_target_readback = verify_target(origin)
                else:
                    run = asyncio.run(submit(origin))
                    cutover_state, transition_times = cutover_result.result(timeout=15)
                    target_readback = verify_target(origin)
                    direct_target_readback = target_readback
        snapshot = journal.snapshot()
        observed = observe(http_business, route.get(), journal)
        integrity = reconcile(snapshot, observed)
        # Keep physical database names out of the measurement; endpoints and DSNs are private.
        for event in events:
            event["route_at_completion"] = "source" if event["route_at_completion"] == http_business["names"]["src"] else "target"
        run["attempts"] = events
        run["upstream_http_responses"] = upstream_responses
        run["handoff_state"] = str(cutover_state.state)
        run["handoff_reason"] = cutover_state.reason
        run["handoff_observed_at"] = {step: stamp.isoformat() for step, stamp in transition_times.items()
                                      if isinstance(stamp, datetime)}
        run["failed_obligations"] = [name for name, _ in transition_times.get("failed", ())]
        run["replication_tls_observed"] = bool(replication_tls) and all(replication_tls)
        run["target_readback_after_arrivals"] = target_readback
        run["direct_target_readback_after_arrivals"] = direct_target_readback
        run["target_received_arrivals"] = any(event["status"] == 200 and event["side"] == "target" for event in events)
        case = "cutover-" + mode
        record(run, document, snapshot, observed, integrity, case)
        assert cutover_state.state == HandoffState.HANDOFF_COMPLETE, transition_times
        assert route.get() == http_business["names"]["tgt"]
        assert run["planned"] == len(snapshot["requests"]) == profile.requests
        assert run["confirmed"] == integrity["counts"]["confirmed_requests"]
        assert len(observed["orders"]) == run["confirmed"] + integrity["counts"]["unresolved_commits"]
        assert any(event["status"] == 503 and event["route"] == "source" for event in upstream_responses)
        if gateway_enabled:
            assert all(event["side"] in ("source", "target") for event in events if event["status"] == 200)
            assert integrity["counts"]["confirmed_requests"] + sum(
                result["result"] != "CONFIRMED" for result in run["arrivals"]
            ) == profile.requests
        else:
            assert any(event["status"] == 503 and event["side"] == "source" for event in events)
        assert target_readback == "confirmed_target"
        if not gateway_enabled:
            assert run["target_received_arrivals"]
        assert integrity["data_integrity"] in ("SATISFIED", "UNKNOWN")
        assert integrity["counts"]["confirmed_requests"] > 0
        assert integrity["service_continuity"] == "NOT_QUALIFIED"
        if mode == "lookup-backpressure":
            assert run["confirmed"] == run["planned"]
        if cdc:
            assert run["replication_tls_observed"]
    finally:
        journal.close()
