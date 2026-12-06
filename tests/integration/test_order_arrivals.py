"""Fixed-rate input across real TLS, application commits and client retries."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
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
from sova.qualification.order_load import OrderArrivalProfile, run_order_arrivals
from sova.qualification.requests import RequestJournal, reconcile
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


@pytest.mark.parametrize("lookup_retry_after_seconds", [None, 1], ids=["baseline", "lookup-backpressure"])
def test_fixed_rate_tls_orders_cover_fenced_writer_and_target(
        postgres_database, http_business, tmp_path, lookup_retry_after_seconds):
    # Both PostgreSQL sides and the HTTP listener are independent of the load scheduler.
    h = admitted_handoff(postgres_database, datetime.now(UTC) - timedelta(seconds=1), adjust=local_budgets)
    route = Route(http_business["names"]["src"])
    profile = OrderArrivalProfile(requests=100, interval_ms=500, max_in_flight=64)
    budget = CompletionBudget(seconds=30, max_attempts=16, attempt_seconds=4)
    document = {"arrivals": asdict(profile), "budget": asdict(budget), "fenced_probe_wait_seconds": 5,
                "lookup_retry_after_seconds": lookup_retry_after_seconds}
    journal = RequestJournal.create(tmp_path / "fixed-load.sqlite", tenant_id=h["tenant"],
        run_id=f"cutover-{uuid4().hex}", profile_digest=hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest())
    token = uuid4().hex
    source_ok, source_denied = Event(), Event()
    events = []
    certificates(tmp_path)
    cert, key = (tmp_path / "server" / name for name in ("server.pem", "server-key.pem"))

    def observe_attempt(event):
        events.append({**event, "route_at_completion": route.get()})
        if event["kind"] == "submit" and event["status"] == 200:
            source_ok.set()
        if event["kind"] == "submit" and event["status"] == 503:
            source_denied.set()

    def while_fenced(step):
        if step == "copy_content":
            assert source_denied.wait(5), "Expected a real request while the source writer is fenced"

    def cutover():
        assert source_ok.wait(5), "No confirmed order before cutover"
        return migrate(postgres_database, h, http_business, route, before=while_fenced,
                       check_completed=False)

    async def submit(origin):
        async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=str(tmp_path / "ca.pem")),
                                     trust_env=False, limits=httpx.Limits(max_connections=profile.max_in_flight)) as transport:
            client = BoundedOrderClient(origin, bearer_token=token, journal=journal, client=transport,
                                        budget=budget, observer=observe_attempt)
            return await run_order_arrivals(client, profile=profile, customer="handoff-load", key_prefix="handoff")

    try:
        app = application(http_business, route, journal.scope, token,
                          lookup_retry_after_seconds=lookup_retry_after_seconds)
        with serve(app, certificate=cert, key=key) as origin:
            with ThreadPoolExecutor(max_workers=1) as pool:
                cutover_result = pool.submit(cutover)
                run = asyncio.run(submit(origin))
                cutover_state, transition_times = cutover_result.result(timeout=15)
        snapshot = journal.snapshot()
        observed = observe(http_business, route.get(), journal)
        integrity = reconcile(snapshot, observed)
        # Keep physical database names out of the measurement; endpoints and DSNs are private.
        for event in events:
            event["route_at_completion"] = "source" if event["route_at_completion"] == http_business["names"]["src"] else "target"
        run["attempts"] = events
        run["handoff_state"] = str(cutover_state.state)
        run["handoff_reason"] = cutover_state.reason
        run["handoff_observed_at"] = {step: stamp.isoformat() for step, stamp in transition_times.items()
                                      if isinstance(stamp, datetime)}
        run["failed_obligations"] = [name for name, _ in transition_times.get("failed", ())]
        case = "cutover-baseline" if lookup_retry_after_seconds is None else "cutover-lookup-backpressure"
        record(run, document, snapshot, observed, integrity, case)
        assert cutover_state.state == HandoffState.HANDOFF_COMPLETE, transition_times
        assert route.get() == http_business["names"]["tgt"]
        assert run["planned"] == len(snapshot["requests"]) == 100
        assert run["confirmed"] == integrity["counts"]["confirmed_requests"]
        assert len(observed["orders"]) == run["confirmed"] + integrity["counts"]["unresolved_commits"]
        assert any(event["status"] == 503 and event["route_at_completion"] == "source" for event in events)
        assert any(event["status"] == 200 and event["route_at_completion"] == "target" for event in events)
        assert integrity["data_integrity"] in ("SATISFIED", "UNKNOWN")
        assert integrity["counts"]["confirmed_requests"] > 0
        assert integrity["service_continuity"] == "NOT_QUALIFIED"
        if lookup_retry_after_seconds is not None:
            assert run["confirmed"] == run["planned"]
    finally:
        journal.close()
