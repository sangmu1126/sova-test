"""Bounded, transparent completion for the registered idempotent order API."""

import argparse
import asyncio
from contextlib import asynccontextmanager
import hmac
import json
import re
import ssl
import time
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import httpx
from psycopg import Error as PostgresError
from starlette.concurrency import run_in_threadpool

from sova.adapters.kubernetes.https import private_text
from sova.domain.json_documents import json_document
from sova.qualification.http_orders import fixed_origin, order_response
from sova.qualification.order_intake import MAX_STATUS_IDS, IntakeBusy, IntakeConflict, PostgresOrderIntake, open_intake
from sova.qualification.requests import OrderIntent, identifier, receipt_matches
from sova.service.http_boundary import RequestBodyBoundary

DEADLINE_SECONDS = 14
ATTEMPT_SECONDS = 2
MAX_ATTEMPTS = 16
RETRY_INTERVAL_SECONDS = .9
UPSTREAM_CONNECTIONS = 4
INTAKE_ACTIVE_ADMISSIONS = 4
INTAKE_WAITING_ADMISSIONS = 8
INTAKE_QUEUE_WAIT_SECONDS = .75
_TRANSIENT = (502, 503, 504)
_FORWARDED_ERRORS = {
    400: "bad request", 401: "unauthorized", 403: "scope mismatch",
    409: "business conflict", 413: "request too large", 422: "invalid order",
}


class _UpstreamRetryWindow:
    """During a shared outage, allow one readback before resuming ordinary traffic."""

    def __init__(self):
        self.changed = asyncio.Condition()
        self.paused = False
        self.probing = False
        self.next_check = 0.0
        self.revision = 0

    async def admit(self, deadline):
        async with self.changed:
            waited = self.paused
            while self.paused:
                now = time.monotonic()
                if now >= deadline:
                    return None
                if not self.probing and now >= self.next_check:
                    self.probing = True
                    return self.revision, True, waited
                wait = deadline if self.probing else min(deadline, self.next_check)
                try:
                    async with asyncio.timeout(wait - now):
                        await self.changed.wait()
                except TimeoutError:
                    continue
            return (self.revision, False, waited) if time.monotonic() < deadline else None

    async def finish(self, revision, *, probe, retry_in, recovered):
        async with self.changed:
            if retry_in is not None and revision == self.revision:
                self.revision += 1
                self.paused = True
                self.next_check = max(self.next_check, time.monotonic() + min(retry_in, DEADLINE_SECONDS))
            if probe:
                self.probing = False
                if recovered and revision == self.revision:
                    self.paused = False
                    self.next_check = 0.0
                elif retry_in is None:
                    self.next_check = max(self.next_check, time.monotonic() + RETRY_INTERVAL_SECONDS)
            self.changed.notify_all()


def order_gateway(origin, *, ca_file, bearer_token, tenant, run, capacity=8, transport=None,
                  intake=None, client_token=None, client_customer=None):
    """Serve bounded synchronous orders and optional durable acceptance."""
    origin = fixed_origin(origin)
    if urlsplit(origin).scheme != "https":
        raise ValueError("Registered HTTPS upstream required")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", bearer_token):
        raise ValueError("A scoped order credential is required")
    if client_token is not None and not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", client_token):
        raise ValueError("A scoped client credential is required")
    if intake is not None and (client_token is None or hmac.compare_digest(client_token, bearer_token)):
        raise ValueError("Durable intake requires a client credential separate from the upstream credential")
    if client_customer is not None:
        identifier(client_customer)
        if client_token is None or hmac.compare_digest(client_token, bearer_token):
            raise ValueError("A bound customer requires a separate client credential")
    supplied_credential = ("Bearer " + (client_token if client_token is not None else bearer_token)).encode()
    identifier(tenant)
    identifier(run)
    if type(capacity) is not int or not 1 <= capacity <= 64:
        raise ValueError("A bounded gateway capacity is required")
    if intake is not None and (not isinstance(intake, PostgresOrderIntake) or intake.scope != (tenant, run)):
        raise ValueError("Durable intake must match the registered order scope")
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    @asynccontextmanager
    async def lifespan(app):
        if intake is not None:
            await run_in_threadpool(intake.wait_ready)
        # Wait slots and active connections are separate bounds. Reopening a
        # route must not dispatch all waiting requests into the DB at once.
        connections = min(capacity, UPSTREAM_CONNECTIONS)
        async with httpx.AsyncClient(
            verify=context, trust_env=False, follow_redirects=False,
            limits=httpx.Limits(max_connections=connections, max_keepalive_connections=connections,
                                keepalive_expiry=3),
            transport=transport,
        ) as client:
            app.state.upstream = client
            app.state.slots = asyncio.Semaphore(capacity)
            app.state.connections = asyncio.Semaphore(connections)
            app.state.retry_window = _UpstreamRetryWindow()
            app.state.intake_admissions = asyncio.Semaphore(INTAKE_ACTIVE_ADMISSIONS)
            app.state.intake_queue = asyncio.Semaphore(INTAKE_ACTIVE_ADMISSIONS + INTAKE_WAITING_ADMISSIONS)
            app.state.intake_lookups = asyncio.Semaphore(4)
            yield

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(RequestBodyBoundary, limit=4096, seconds=3)

    def result(status, *, body=None, side=None, waited=False):
        headers = {"cache-control": "no-store", "x-content-type-options": "nosniff"}
        if side is not None:
            headers["x-sova-side"] = side
        if waited:
            headers["x-sova-order-waited"] = "true"
        if status == 503:
            headers["retry-after"] = "1"
        return JSONResponse(body, status_code=status, headers=headers)

    @app.get("/healthz")
    async def live():
        return {"status": "ok"}

    async def upstream(intent, method, timeout):
        return await order_response(app.state.upstream, origin, bearer_token=bearer_token, tenant=tenant,
                                    run=run, intent=intent, method=method, timeout=timeout)

    def authorization_error(request):
        authorization = request.headers.getlist("authorization")
        if len(authorization) != 1 or not hmac.compare_digest(
            authorization[0].encode("latin-1"), supplied_credential,
        ):
            return result(401, body={"error": "unauthorized"})
        if (request.headers.getlist("x-qualification-tenant") != [tenant]
                or request.headers.getlist("x-qualification-run") != [run]):
            return result(403, body={"error": "scope mismatch"})

    async def submitted_order(request):
        keys = request.headers.getlist("idempotency-key")
        payload = json_document((await request.body()).decode(), 4096)
        if len(keys) != 1 or type(payload) is not dict or set(payload) != {"customer", "amount"}:
            raise ValueError("Exact order request required")
        return OrderIntent("gateway", payload["customer"], keys[0], payload["amount"])

    if intake is not None:
        @app.post("/order-intake")
        async def accept_order(request: Request):
            error = authorization_error(request)
            if error is not None:
                return error
            try:
                intent = await submitted_order(request)
            except (ValueError, TypeError):
                return result(422, body={"error": "invalid order"})
            if client_customer is not None and intent.customer != client_customer:
                return result(403, body={"error": "scope mismatch"})
            if app.state.intake_queue.locked():
                return result(503, body={"error": "order intake capacity reached"})
            try:
                async with app.state.intake_queue:
                    try:
                        async with asyncio.timeout(INTAKE_QUEUE_WAIT_SECONDS):
                            await app.state.intake_admissions.acquire()
                    except TimeoutError:
                        return result(503, body={"error": "order intake wait exceeded"})
                    try:
                        row = await run_in_threadpool(intake.accept, intent)
                    finally:
                        app.state.intake_admissions.release()
            except IntakeConflict:
                return result(409, body={"error": "idempotency conflict"})
            except (IntakeBusy, PostgresError):
                return result(503, body={"error": "order acceptance unconfirmed"})
            status = {"accepted": 202, "confirmed": 200, "review": 409}[row["state"]]
            response = result(status, body=row)
            response.headers["location"] = "/order-intake/" + row["acceptance_id"]
            if status == 202:
                response.headers["retry-after"] = "1"
            return response

        async def read_status(request, load, keys):
            customers = request.headers.getlist("x-order-customer")
            if request.query_params or len(customers) != 1:
                return None, result(422, body={"error": "invalid acceptance inquiry"})
            if client_customer is not None and customers != [client_customer]:
                return None, result(403, body={"error": "scope mismatch"})
            if app.state.intake_lookups.locked():
                return None, result(503, body={"error": "order status capacity reached"})
            try:
                async with app.state.intake_lookups:
                    return await run_in_threadpool(load, keys, customers[0]), None
            except ValueError:
                return None, result(422, body={"error": "invalid acceptance inquiry"})
            except PostgresError:
                return None, result(503, body={"error": "order status unconfirmed"})

        async def order_statuses(request: Request):
            error = authorization_error(request)
            if error is not None:
                return error
            try:
                payload = json_document((await request.body()).decode(), 4096)
                keys = payload["acceptance_ids"] if type(payload) is dict and set(payload) == {"acceptance_ids"} else None
                if (type(keys) is not list or not 1 <= len(keys) <= MAX_STATUS_IDS
                        or any(type(key) is not str or not re.fullmatch(r"[a-f0-9]{32}", key) for key in keys)
                        or len(set(keys)) != len(keys)):
                    raise ValueError("Invalid acceptance inquiry")
            except ValueError:
                return result(422, body={"error": "invalid acceptance inquiry"})
            rows, error = await read_status(request, intake.statuses, tuple(UUID(hex=key) for key in keys))
            if error is not None:
                return error
            response = result(200, body={"orders": rows})
            if any(row["state"] == "accepted" for row in rows):
                response.headers["retry-after"] = "1"
            return response

        if client_customer is not None:
            app.add_api_route("/order-intake/status", order_statuses, methods=["POST"])

        @app.get("/order-intake/{acceptance_id}")
        async def order_status(request: Request, acceptance_id: str):
            error = authorization_error(request)
            if error is not None:
                return error
            if not re.fullmatch(r"[a-f0-9]{32}", acceptance_id):
                return result(422, body={"error": "invalid acceptance inquiry"})
            row, error = await read_status(request, intake.status, UUID(hex=acceptance_id))
            if error is not None:
                return error
            if row is None:
                return result(404, body={"error": "not found"})
            response = result(200, body=row)
            if row["state"] == "accepted":
                response.headers["retry-after"] = "1"
            return response

    @app.api_route("/orders", methods=["GET", "POST"])
    async def orders(request: Request):
        error = authorization_error(request)
        if error is not None:
            return error
        initial = request.method
        try:
            if initial == "POST":
                intent = await submitted_order(request)
            else:
                query = request.query_params
                if len(query.multi_items()) != 2 or set(query) != {"customer", "idempotency_key"}:
                    raise ValueError("Exact order key required")
                intent = OrderIntent("gateway", query["customer"], query["idempotency_key"], "1")
        except (ValueError, TypeError):
            return result(422, body={"error": "invalid order"})
        if client_customer is not None and intent.customer != client_customer:
            return result(403, body={"error": "scope mismatch"})

        slots = app.state.slots
        if slots.locked():
            return result(503, body={"error": "order wait capacity reached"})
        async with slots:
            deadline = time.monotonic() + DEADLINE_SECONDS
            method, delay = initial, 0
            waited = False
            for attempt in range(MAX_ATTEMPTS):
                if time.monotonic() + delay >= deadline:
                    break
                if delay:
                    await asyncio.sleep(delay)
                connections = app.state.connections
                waited = waited or connections.locked()
                try:
                    # Local queueing consumes only the request budget. It must
                    # never be reported as a failed probe of the active app.
                    async with asyncio.timeout(deadline - time.monotonic()):
                        await connections.acquire()
                except TimeoutError:
                    break
                try:
                    window = app.state.retry_window
                    admission = await window.admit(deadline)
                    if admission is None:
                        break
                    revision, probe, shared_wait = admission
                    waited = waited or shared_wait
                    retry_in, recovered = None, False
                    try:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        if probe:
                            method = "GET"
                        status, side, body, hint = await upstream(intent, method, min(ATTEMPT_SECONDS, remaining))
                        if status in _TRANSIENT and (hint is None or re.fullmatch(r"[0-9]{1,5}", hint)):
                            retry_in = max(RETRY_INTERVAL_SECONDS, int(hint or "0"))
                        if side and method == "GET":
                            recovered = status == 404 or (
                                status in (200, 201) and isinstance(body, dict) and receipt_matches(body, {
                                    "customer": intent.customer, "idempotency_key": intent.idempotency_key,
                                    "amount": intent.amount if initial == "POST" else body.get("amount"),
                                }))
                    finally:
                        if probe or retry_in is not None:
                            await window.finish(revision, probe=probe, retry_in=retry_in, recovered=recovered)
                finally:
                    connections.release()
                if status in (200, 201):
                    expected = {"customer": intent.customer, "idempotency_key": intent.idempotency_key,
                                "amount": body.get("amount") if isinstance(body, dict) else None}
                    if side is None or not receipt_matches(body, expected):
                        return result(502, body={"error": "unverified order response"})
                    if initial == "POST" and not receipt_matches(body, expected | {"amount": intent.amount}):
                        return result(409, body={"error": "business conflict"})
                    return result(200, body=body, side=side, waited=waited or attempt > 0)
                if method == "GET" and status == 404 and side is not None:
                    if initial == "GET":
                        return result(404, body={"error": "not found"})
                    # Only the authenticated active app's absence permits a
                    # second POST after an ambiguous request outcome.
                    method, delay = "POST", 0
                    continue
                if status in _FORWARDED_ERRORS and side is not None:
                    return result(status, body={"error": _FORWARDED_ERRORS[status]})
                if status not in _TRANSIENT:
                    return result(502, body={"error": "unverified order response"})
                if hint is not None and not re.fullmatch(r"[0-9]{1,5}", hint):
                    return result(502, body={"error": "unverified retry interval"})
                method, delay = "GET", max(RETRY_INTERVAL_SECONDS, int(hint or "0"))
            return result(503, body={"error": "order completion not confirmed"})

    return app


def main():
    import uvicorn

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--listen", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    config = json.loads(private_text(args.config))
    base = {"origin", "ca_file", "token_file", "tenant", "run"}
    intake_configuration = base | {"intake", "client_token_file"}
    if type(config) is not dict or set(config) not in (base, intake_configuration, intake_configuration | {"client_customer"}):
        raise ValueError("Exact isolated order gateway configuration required")
    token = private_text(config.pop("token_file"), limit=256).strip()
    if "intake" in config:
        config["client_token"] = private_text(config.pop("client_token_file"), limit=256).strip()
        config["intake"] = open_intake(config["intake"], tenant=config["tenant"], run=config["run"])
    try:
        uvicorn.run(
            order_gateway(**config, bearer_token=token), host="127.0.0.1", port=args.listen,
            ssl_certfile=args.cert, ssl_keyfile=args.key, server_header=False,
            access_log=False, proxy_headers=False, timeout_graceful_shutdown=20,
        )
    finally:
        if "intake" in config:
            config["intake"].close()


if __name__ == "__main__":
    main()
