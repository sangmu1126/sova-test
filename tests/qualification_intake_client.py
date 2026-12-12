"""A fixed-rate HTTPS intake client, optionally isolated in its own process."""

import asyncio
import json
from pathlib import Path
import re
import ssl
import sys
import time

import httpx

from sova.qualification.order_intake import MAX_STATUS_IDS


FIRST_UPLOAD_EVENTS = {
    "connection.connect_tcp.started": "tcp_started",
    "connection.connect_tcp.complete": "tcp_complete",
    "connection.start_tls.started": "tls_started",
    "connection.start_tls.complete": "tls_complete",
    "http11.send_request_headers.started": "headers_started",
    "http2.send_request_headers.started": "headers_started",
    "http11.send_request_body.complete": "body_complete",
    "http2.send_request_body.complete": "body_complete",
}


def elapsed_ms(start, end):
    return max(0, (end - start) * 1000) if start is not None and end is not None else None


def retry_delay(response, default):
    value = response.headers.get("retry-after", "")
    return min(4, max(1, int(value))) if value.isascii() and value.isdecimal() and len(value) <= 2 else default


async def poll_status_batches(queue, reader, entry, headers, on_request):
    while True:
        group = [await queue.get()]
        await asyncio.sleep(.025)
        while len(group) < MAX_STATUS_IDS and not queue.empty():
            group.append(queue.get_nowait())
        group = [(key, order, future) for key, order, future in group if not future.done()]
        if not group:
            continue
        keys = [key for key, _, _ in group]
        response, orders = None, {}
        try:
            on_request(group[0][1])
            response = await reader.post(entry + "/order-intake/status", headers=headers, json={"acceptance_ids": keys})
            if response.status_code == 200:
                body = response.json()
                items = body["orders"] if type(body) is dict and set(body) == {"orders"} else None
                if type(items) is not list or any(type(item) is not dict for item in items):
                    raise ValueError("Exact order status response required")
                orders = {item["acceptance_id"]: item for item in items}
                if (len(orders) != len(items) or orders.keys() - set(keys)
                        or any(item.get("customer") != headers["x-order-customer"] for item in items)):
                    raise ValueError("Unbound order status response")
        except (httpx.TransportError, KeyError, TypeError, ValueError):
            orders = {}
        for key, _, future in group:
            if not future.done():
                future.set_result((response, orders.get(key)))


async def observe_intake(entry, *, tls, headers, count, interval, accepted, confirmed,
                         shard=0, client_count=1, synchronize_start=None, batch_status=False, prewarm_writer=False):
    async with (
        httpx.AsyncClient(verify=tls, trust_env=False, timeout=3,
                          limits=httpx.Limits(max_connections=16 // client_count)) as writer,
        httpx.AsyncClient(verify=tls, trust_env=False, timeout=3,
                          limits=httpx.Limits(max_connections=8 // client_count)) as reader,
    ):
        loop = asyncio.get_running_loop()
        timings = {}
        queue = asyncio.Queue() if batch_status else None

        def count_status_request(order):
            timings[order]["status_http_requests"] += 1

        async def lookup(acceptance_uri, order):
            if queue is None:
                count_status_request(order)
                try:
                    response = await reader.get(entry + acceptance_uri, headers=headers)
                    return response, response.json() if response.status_code == 200 else None
                except httpx.TransportError:
                    return None, None
            key = acceptance_uri.removeprefix("/order-intake/")
            future = loop.create_future()
            queue.put_nowait((key, order, future))
            return await future

        async def user_order(number, offered_at):
            started = loop.time()
            key = f"cutover-{number:03d}"
            statuses, refused = [], []
            admitted = None
            first_upload_events = {}

            async def trace_first_upload(event, _details):
                if stage := FIRST_UPLOAD_EVENTS.get(event):
                    first_upload_events.setdefault(stage, loop.time())

            for attempt in range(3):
                try:
                    response = await writer.post(
                        entry + "/order-intake", headers=headers | {"idempotency-key": key},
                        json={"customer": "load-test", "amount": "12.34"},
                        extensions={"trace": trace_first_upload} if attempt == 0 else None,
                    )
                    statuses.append(response.status_code)
                    if response.status_code in (200, 202):
                        admitted = response
                        break
                    try:
                        reason = response.json().get("error")
                    except (ValueError, AttributeError):
                        reason = None
                    refused.append(reason if reason in {
                        "order intake capacity reached", "order intake wait exceeded", "order acceptance unconfirmed",
                    } else "unknown")
                    if response.status_code != 503:
                        break
                    paused = retry_delay(response, 1)
                except httpx.TransportError:
                    statuses.append(None)
                    paused = 1
                if attempt < 2:
                    await asyncio.sleep(paused + (number % 11) / 50)
            first_sent_at = first_upload_events.get("body_complete")
            headers_at = first_upload_events.get("headers_started")
            tcp_at = first_upload_events.get("tcp_started")
            timing = {
                "accepted": admitted is not None, "attempt_statuses": statuses, "refusals": refused,
                "launch_delay_ms": elapsed_ms(offered_at, started),
                "first_upload_delay_ms": elapsed_ms(offered_at, first_sent_at),
                "first_upload_from_launch_ms": elapsed_ms(started, first_sent_at),
                "first_upload_tcp_started": tcp_at is not None,
                "first_upload_launch_to_transport_ms": elapsed_ms(started, tcp_at if tcp_at is not None else headers_at),
                "first_upload_tcp_ms": elapsed_ms(tcp_at, first_upload_events.get("tcp_complete")),
                "first_upload_tls_ms": elapsed_ms(first_upload_events.get("tls_started"),
                                                  first_upload_events.get("tls_complete")),
                "first_upload_http_send_ms": elapsed_ms(headers_at, first_sent_at),
            }
            timings[key] = timing
            if admitted is None:
                return key, None

            acknowledged = loop.time()
            accepted()
            timing["elapsed_ms"] = round((acknowledged - started) * 1000, 2)
            acceptance_uri = admitted.headers["location"]
            if not re.fullmatch(r"/order-intake/[a-f0-9]{32}", acceptance_uri):
                raise ValueError("The accepted order must reference one local status path")
            deadline = started + 110
            unavailable_polls = 0
            failed_polls = 0
            pause = retry_delay(admitted, 1)
            timing["status_http_requests"] = 0
            while deadline - loop.time() > pause:
                await asyncio.sleep(pause)
                try:
                    async with asyncio.timeout_at(deadline):
                        response, report = await lookup(acceptance_uri, key)
                except TimeoutError:
                    unavailable_polls += 1
                    break
                retry = retry_delay(response, 1) if response is not None else 1
                if (type(report) is dict and report.get("idempotency_key") == key
                        and report.get("customer") == "load-test"
                        and acceptance_uri == "/order-intake/" + str(report.get("acceptance_id"))
                        and report.get("state") in ("accepted", "confirmed", "review")):
                    failed_polls, pause = 0, retry
                    if report["state"] == "accepted":
                        continue
                    completed = loop.time()
                    timing["completion_wait_ms"] = round((completed - started) * 1000, 2)
                    timing["completion_from_offer_ms"] = max(0, (completed - offered_at) * 1000)
                    timing["completion_after_ack_ms"] = (completed - acknowledged) * 1000
                    timing["unavailable_status_polls"] = unavailable_polls
                    if report["state"] == "confirmed":
                        confirmed(report)
                    return key, report
                unavailable_polls += 1
                failed_polls += 1
                pause = max(retry, 2 ** min(failed_polls, 2)) + (number % 11) / 50
            timing["unavailable_status_polls"] = unavailable_polls
            return key, None

        if prewarm_writer:
            # This read uses the writer's existing connection limit and no order data.
            readiness = await writer.get(entry + "/healthz")
            if readiness.status_code != 200 or readiness.json() != {"status": "ok"}:
                raise RuntimeError("The intake writer's HTTPS connection could not be readied")
        start = await synchronize_start() if synchronize_start is not None else loop.time()
        tasks = []
        batcher = asyncio.create_task(
            poll_status_batches(queue, reader, entry, headers, count_status_request),
        ) if batch_status else None
        try:
            for number in range(shard, count, client_count):
                offered_at = start + interval * number
                await asyncio.sleep(max(0, offered_at - loop.time()))
                tasks.append(asyncio.create_task(user_order(number, offered_at)))
            final = {key: result for key, result in await asyncio.gather(*tasks) if result is not None}
        finally:
            if batcher is not None:
                tasks.append(batcher)
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        return timings, final


def main():
    config = json.load(sys.stdin)
    directory = Path(config.pop("events_directory"))
    tls = ssl.create_default_context(cafile=config.pop("ca_file"))
    shard, client_count = config["shard"], config["client_count"]
    if type(shard) is not int or type(client_count) is not int or client_count not in (1, 2, 4) or not 0 <= shard < client_count:
        raise ValueError("Invalid independent intake client partition")
    scheduled = directory / "start.monotonic"

    async def synchronize_start():
        (directory / f"client-{shard}.ready").touch(exist_ok=False)
        deadline = time.monotonic() + 10
        while not scheduled.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("The shared launch deadline was not published")
            await asyncio.sleep(.012)
        return float(scheduled.read_text())

    def accepted():
        if (directory / "fenced").exists():
            (directory / "accepted-while-fenced").touch(exist_ok=True)

    def confirmed(report):
        if report.get("served_by") == "source":
            (directory / "source-confirmed").touch(exist_ok=True)

    outcome = asyncio.run(observe_intake(**config, tls=tls, accepted=accepted, confirmed=confirmed,
                                        synchronize_start=synchronize_start))
    json.dump(outcome, sys.stdout)


if __name__ == "__main__":
    main()
