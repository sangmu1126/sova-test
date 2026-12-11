"""Keep HTTP attempt counts independent from pending-order waiters."""

import asyncio
import json

import httpx

from qualification_intake_client import poll_status_batches


def test_batch_counts_one_dispatched_request_if_its_first_waiter_cancels():
    async def exercise():
        first, second = "a" * 32, "b" * 32
        started, release = asyncio.Event(), asyncio.Event()
        attempts = []
        body = {"orders": [{"acceptance_id": key, "customer": "buyer"} for key in (first, second)]}

        async def respond(request):
            assert json.loads(request.content) == {"acceptance_ids": [first, second]}
            started.set()
            await release.wait()
            return httpx.Response(200, json=body)

        async with httpx.AsyncClient(transport=httpx.MockTransport(respond), trust_env=False) as client:
            queue = asyncio.Queue()
            first_waiter, second_waiter = (asyncio.get_running_loop().create_future() for _ in range(2))
            queue.put_nowait((first, "first", first_waiter))
            queue.put_nowait((second, "second", second_waiter))
            poller = asyncio.create_task(poll_status_batches(
                queue, client, "https://intake.fixture", {"x-order-customer": "buyer"}, attempts.append,
            ))
            try:
                await asyncio.wait_for(started.wait(), timeout=2)
                assert attempts == ["first"]
                first_waiter.cancel()
                release.set()
                response, row = await asyncio.wait_for(second_waiter, timeout=2)
                assert response.status_code == 200 and row["acceptance_id"] == second
            finally:
                poller.cancel()
                await asyncio.gather(poller, return_exceptions=True)

    asyncio.run(exercise())
