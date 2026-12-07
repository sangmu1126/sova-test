"""Finish accepted orders through the pinned, idempotent qualification API."""

import argparse
import asyncio
from contextlib import closing
import json
import re
import ssl
from urllib.parse import urlsplit

import httpx
from psycopg import Error as PostgresError

from sova.adapters.kubernetes.https import private_text
from sova.qualification.http_orders import fixed_origin, order_response
from sova.qualification.order_intake import IntakeLeaseLost, open_intake
from sova.qualification.requests import receipt_matches


class OrderIntakeDispatcher:
    def __init__(self, store, origin, *, bearer_token, client):
        self.origin = fixed_origin(origin)
        if urlsplit(self.origin).scheme != "https" or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", bearer_token):
            raise ValueError("Registered HTTPS order path and scoped credential required")
        self.store = store
        self.token = bearer_token
        self.client = client

    async def _call(self, intent, method):
        tenant, run = self.store.scope
        return await order_response(self.client, self.origin, bearer_token=self.token, tenant=tenant,
                                    run=run, intent=intent, method=method, timeout=2)

    async def tick(self):
        lease = await asyncio.to_thread(self.store.claim)
        if lease is None:
            return None
        try:
            return await self.finish(lease)
        except IntakeLeaseLost:
            return "lease_lost"

    async def finish(self, lease):
        """Read first after restart and publish only from a current lease."""
        intent = lease.intent
        status, side, receipt, retry_after = await self._call(intent, "GET")
        if status == 404 and side in ("source", "target"):
            if not await asyncio.to_thread(self.store.allows_submission, lease):
                return "lease_lost"
            status, side, receipt, retry_after = await self._call(intent, "POST")
        if status in (200, 201) and side in ("source", "target") and receipt_matches(receipt, {
            "customer": intent.customer, "idempotency_key": intent.idempotency_key, "amount": intent.amount,
        }):
            await asyncio.to_thread(self.store.settle, lease, receipt=receipt, served_by=side)
            return "confirmed"
        if status in (502, 503, 504):
            hinted = int(retry_after) if retry_after and re.fullmatch(r"[0-9]{1,3}", retry_after) else 1
            backoff = 2 ** min(lease.attempt - 1, 3)
            await asyncio.to_thread(self.store.settle, lease, retry_seconds=min(10, max(backoff, hinted)))
            return "deferred"
        await asyncio.to_thread(self.store.settle, lease, review_required=True)
        return "review"


async def run(config, *, once):
    if type(config) is not dict or set(config) != {"origin", "ca_file", "token_file", "tenant", "run", "intake"}:
        raise ValueError("Exact dispatcher configuration required")
    context = ssl.create_default_context(cafile=config["ca_file"])
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    token = private_text(config["token_file"], limit=256).strip()
    with closing(open_intake(config["intake"], tenant=config["tenant"], run=config["run"])) as store:
        if store.pool is not None:
            await asyncio.to_thread(store.pool.wait, 5)
        async with httpx.AsyncClient(verify=context, trust_env=False, follow_redirects=False,
                                     limits=httpx.Limits(max_connections=1, max_keepalive_connections=1)) as client:
            dispatcher = OrderIntakeDispatcher(store, config["origin"], bearer_token=token, client=client)
            pool_confirmed = False
            while True:
                try:
                    outcome = await dispatcher.tick()
                except PostgresError:
                    outcome = "store_unavailable"
                if not pool_confirmed and store.pool is not None and outcome == "confirmed":
                    stats = store.pool.get_stats()
                    print(json.dumps({"pooled_confirmation": True, "requests": stats["requests_num"]}), flush=True)
                    pool_confirmed = True
                if once or outcome in ("review", "store_unavailable"):
                    print(json.dumps({"outcome": outcome or "idle"}), flush=True)
                if once:
                    return 1 if outcome in ("review", "store_unavailable", "lease_lost") else 0
                if outcome in (None, "store_unavailable", "lease_lost"):
                    await asyncio.sleep(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(run(json.loads(private_text(args.config)), once=args.once)))


if __name__ == "__main__":
    main()
