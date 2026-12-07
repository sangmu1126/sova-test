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

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import httpx

from sova.adapters.kubernetes.https import private_text
from sova.domain.json_documents import json_document
from sova.qualification.http_orders import fixed_origin
from sova.qualification.requests import OrderIntent, identifier, receipt_matches
from sova.service.http_boundary import RequestBodyBoundary

DEADLINE_SECONDS = 14
ATTEMPT_SECONDS = 2
MAX_ATTEMPTS = 16
RETRY_INTERVAL_SECONDS = .9
UPSTREAM_CONNECTIONS = 4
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


def order_gateway(origin, *, ca_file, bearer_token, tenant, run, capacity=8, transport=None):
    """Serve a bounded in-memory wait. Committed results live in the application DB."""
    origin = fixed_origin(origin)
    if urlsplit(origin).scheme != "https":
        raise ValueError("Registered HTTPS upstream required")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", bearer_token):
        raise ValueError("A scoped order credential is required")
    identifier(tenant)
    identifier(run)
    if type(capacity) is not int or not 1 <= capacity <= 64:
        raise ValueError("A bounded gateway capacity is required")
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    @asynccontextmanager
    async def lifespan(app):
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
        headers = {
            "authorization": "Bearer " + bearer_token,
            "x-qualification-tenant": tenant, "x-qualification-run": run,
            "idempotency-key": intent.idempotency_key, "accept-encoding": "identity",
        }
        key = {"customer": intent.customer, "idempotency_key": intent.idempotency_key}
        inputs = {"params": key} if method == "GET" else {
            "json": {"customer": intent.customer, "amount": intent.amount},
        }
        try:
            async with asyncio.timeout(timeout):
                async with app.state.upstream.stream(
                    method, origin + "/orders", timeout=timeout, headers=headers, **inputs,
                ) as response:
                    side = response.headers.get("x-sova-side")
                    side = side if side in ("source", "target") else None
                    if response.status_code not in (200, 201):
                        return response.status_code, side, None, response.headers.get("retry-after")
                    if response.headers.get("content-encoding", "identity") != "identity":
                        return 500, None, None, None
                    body = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=4096):
                        body.extend(chunk)
                        if len(body) > 4096:
                            return 500, None, None, None
                    return response.status_code, side, json_document(body.decode(), 4096), None
        except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError, TimeoutError):
            return 503, None, None, None
        except (ValueError, TypeError):
            return 500, None, None, None

    @app.api_route("/orders", methods=["GET", "POST"])
    async def orders(request: Request):
        authorization = request.headers.getlist("authorization")
        if len(authorization) != 1 or not hmac.compare_digest(
            authorization[0].encode("latin-1"), ("Bearer " + bearer_token).encode(),
        ):
            return result(401, body={"error": "unauthorized"})
        if (request.headers.getlist("x-qualification-tenant") != [tenant]
                or request.headers.getlist("x-qualification-run") != [run]):
            return result(403, body={"error": "scope mismatch"})
        initial = request.method
        try:
            if initial == "POST":
                keys = request.headers.getlist("idempotency-key")
                payload = json_document((await request.body()).decode(), 4096)
                if len(keys) != 1 or type(payload) is not dict or set(payload) != {"customer", "amount"}:
                    raise ValueError("Exact order request required")
                intent = OrderIntent("gateway", payload["customer"], keys[0], payload["amount"])
            else:
                query = request.query_params
                if len(query.multi_items()) != 2 or set(query) != {"customer", "idempotency_key"}:
                    raise ValueError("Exact order key required")
                intent = OrderIntent("gateway", query["customer"], query["idempotency_key"], "1")
        except (ValueError, TypeError):
            return result(422, body={"error": "invalid order"})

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
    if type(config) is not dict or set(config) != {"origin", "ca_file", "token_file", "tenant", "run"}:
        raise ValueError("Exact isolated order gateway configuration required")
    token = private_text(config.pop("token_file")).strip()
    uvicorn.run(
        order_gateway(**config, bearer_token=token), host="127.0.0.1", port=args.listen,
        ssl_certfile=args.cert, ssl_keyfile=args.key, server_header=False,
        access_log=False, proxy_headers=False, timeout_graceful_shutdown=20,
    )


if __name__ == "__main__":
    main()
