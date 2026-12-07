"""Run-scoped order canary shared by local and physical handoff qualification.

Not a customer identity or payment service. It implements real SQL idempotency
and a scoped test client credential; approval, fencing and routing remain in
the native control plane. Test hooks are never exposed through HTTP.
"""

import asyncio
from decimal import Decimal
import hmac
import json

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import psycopg
from starlette.concurrency import run_in_threadpool

from sova.qualification.requests import OrderIntent
from sova.service.http_boundary import RequestBodyBoundary


def receipt(row):
    return {"order_id": row[0], "customer": row[1], "idempotency_key": row[2],
            "amount": str(row[3]), "result": row[4]}


def application(business, route, scope, token, *, after_commit=None, paused=None,
                lookup_retry_after_seconds=None, database_sides=None):
    # Opt-in fixture policy, not an inferred recovery promise or a client
    # deadline override. Leave historical profiles' response contract intact.
    if lookup_retry_after_seconds is not None and (type(lookup_retry_after_seconds) is not int
                                                 or not 1 <= lookup_retry_after_seconds <= 30):
        raise ValueError("Bounded integer lookup Retry-After required")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(RequestBodyBoundary, limit=4096, seconds=5)
    database_slots = asyncio.Semaphore(8)
    select = ("SELECT o.id,o.customer,o.idempotency_key,o.amount,r.result FROM orders o "
              "JOIN idempotency_results r USING(customer,idempotency_key) "
              "WHERE o.customer=%s AND o.idempotency_key=%s")

    def attribute(database, result):
        if database_sides is None:
            return result
        side = database_sides.get(database)
        if side not in ("source", "target"):
            return result
        response = JSONResponse(result) if isinstance(result, dict) else result
        response.headers["x-sova-side"] = side
        return response

    @app.middleware("http")
    async def authorize(request, call_next):
        if not hmac.compare_digest(request.headers.get("authorization", ""), "Bearer " + token):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if (request.headers.get("x-qualification-tenant") != scope["tenant_id"]
                or request.headers.get("x-qualification-run") != scope["run_id"]):
            return JSONResponse({"error": "scope mismatch"}, status_code=403)
        return await call_next(request)

    @app.post("/orders")
    async def submit(request: Request):
        body = await request.body()
        if len(body) > 4096:
            return JSONResponse({"error": "request too large"}, status_code=413)
        try:
            data = json.loads(body)
            if not isinstance(data, dict) or set(data) != {"customer", "amount"}:
                raise ValueError()
            intent = OrderIntent("http-order", data["customer"], request.headers.get("idempotency-key"),
                                 data["amount"])
        except (ValueError, TypeError):
            return JSONResponse({"error": "invalid order"}, status_code=422)
        if paused and paused.is_set():
            return JSONResponse({"error": "temporarily unavailable"}, status_code=503,
                                headers={"retry-after": "1"})
        if database_slots.locked():
            return JSONResponse({"error": "temporarily unavailable"}, status_code=503,
                                headers={"retry-after": "1"})
        async with database_slots:
            database = route.get()
            return attribute(database, await run_in_threadpool(store_order, database, intent))

    def store_order(database, intent):
        try:
            with business["connect_as"](database, business["app"]) as conn:
                row = conn.execute(
                    "INSERT INTO orders VALUES (nextval('order_number_seq'),%s,%s,%s) "
                    "ON CONFLICT(customer,idempotency_key) DO NOTHING RETURNING id",
                    (intent.customer, intent.idempotency_key, intent.amount)).fetchone()
                if row:
                    conn.execute("INSERT INTO work_items VALUES (%s,%s,'done')", (row[0], row[0]))
                    conn.execute("INSERT INTO idempotency_results VALUES (%s,%s,'confirmed')",
                                 (intent.customer, intent.idempotency_key))
                result = conn.execute(select, (intent.customer, intent.idempotency_key)).fetchone()
                if result is None or result[3] != Decimal(intent.amount):
                    raise ValueError("inconsistent business key")
                response = receipt(result)
        except psycopg.Error:
            return JSONResponse({"error": "temporarily unavailable"}, status_code=503,
                                headers={"retry-after": "1"})
        except ValueError:
            return JSONResponse({"error": "business conflict"}, status_code=409)
        if after_commit:
            after_commit(intent)
        return response

    @app.get("/orders")
    async def lookup(customer: str, idempotency_key: str):
        try:
            OrderIntent("http-lookup", customer, idempotency_key, "1")
        except ValueError:
            return JSONResponse({"error": "invalid key"}, status_code=422)
        if database_slots.locked():
            return JSONResponse({"error": "temporarily unavailable"}, status_code=503,
                                headers={"retry-after": "1"})
        async with database_slots:
            database = route.get()
            return attribute(database, await run_in_threadpool(find_order, database, customer, idempotency_key))

    def find_order(database, customer, idempotency_key):
        try:
            with business["connect_as"](database, business["app"]) as conn:
                row = conn.execute(select, (customer, idempotency_key)).fetchone()
                return receipt(row) if row else JSONResponse({"error": "not found"}, status_code=404)
        except psycopg.Error:
            return JSONResponse({"error": "temporarily unavailable"}, status_code=503,
                headers=({"retry-after": str(lookup_retry_after_seconds)} if lookup_retry_after_seconds is not None else None))

    return app


