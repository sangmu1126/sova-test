"""A fixed-rate HTTPS intake client, optionally isolated in its own process."""

import asyncio
import json
from pathlib import Path
import ssl
import sys
import time

import httpx


def retry_delay(response, default):
    value = response.headers.get("retry-after", "")
    return min(4, max(1, int(value))) if value.isascii() and value.isdecimal() and len(value) <= 2 else default


async def observe_intake(entry, *, tls, headers, count, interval, accepted, confirmed,
                         shard=0, client_count=1, start_at=None):
    async with (
        httpx.AsyncClient(verify=tls, trust_env=False, timeout=3,
                          limits=httpx.Limits(max_connections=16 // client_count)) as writer,
        httpx.AsyncClient(verify=tls, trust_env=False, timeout=3,
                          limits=httpx.Limits(max_connections=8 // client_count)) as reader,
    ):
        loop = asyncio.get_running_loop()
        timings = {}

        async def user_order(number, offered_at):
            started = loop.time()
            key = f"cutover-{number:03d}"
            statuses, refused = [], []
            admitted = None
            first_sent_at = None

            async def trace_first_upload(event, _details):
                nonlocal first_sent_at
                if first_sent_at is None and event in (
                    "http11.send_request_body.complete", "http2.send_request_body.complete",
                ):
                    first_sent_at = loop.time()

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
            timing = {
                "accepted": admitted is not None, "attempt_statuses": statuses, "refusals": refused,
                "launch_delay_ms": max(0, (started - offered_at) * 1000),
                "first_upload_delay_ms": (max(0, (first_sent_at - offered_at) * 1000)
                                          if first_sent_at is not None else None),
            }
            timings[key] = timing
            if admitted is None:
                return key, None

            accepted()
            timing["elapsed_ms"] = round((loop.time() - started) * 1000, 2)
            acceptance_uri = admitted.headers["location"]
            deadline = started + 110
            unavailable_polls = 0
            failed_polls = 0
            pause = retry_delay(admitted, 1)
            while deadline - loop.time() > pause:
                await asyncio.sleep(pause)
                try:
                    response = await reader.get(entry + acceptance_uri, headers=headers)
                    if response.status_code == 200:
                        report = response.json()
                        failed_polls = 0
                        pause = retry_delay(response, 1)
                        if report["state"] in ("confirmed", "review"):
                            timing["completion_wait_ms"] = round((loop.time() - started) * 1000, 2)
                            timing["unavailable_status_polls"] = unavailable_polls
                            if report["state"] == "confirmed":
                                confirmed(report)
                            return key, report
                        continue
                    retry = retry_delay(response, 1)
                except httpx.TransportError:
                    retry = 1
                unavailable_polls += 1
                failed_polls += 1
                pause = max(retry, 2 ** min(failed_polls, 2)) + (number % 11) / 50
            timing["unavailable_status_polls"] = unavailable_polls
            return key, None

        start = loop.time() if start_at is None else start_at
        tasks = []
        for number in range(shard, count, client_count):
            offered_at = start + interval * number
            await asyncio.sleep(max(0, offered_at - loop.time()))
            tasks.append(asyncio.create_task(user_order(number, offered_at)))
        final = {key: result for key, result in await asyncio.gather(*tasks) if result is not None}
        return timings, final


def main():
    config = json.load(sys.stdin)
    directory = Path(config.pop("events_directory"))
    tls = ssl.create_default_context(cafile=config.pop("ca_file"))
    shard, client_count = config["shard"], config["client_count"]
    if type(shard) is not int or type(client_count) is not int or client_count not in (1, 2, 4) or not 0 <= shard < client_count:
        raise ValueError("Invalid independent intake client partition")
    (directory / f"client-{shard}.ready").touch(exist_ok=False)
    scheduled = directory / "start.monotonic"
    deadline = time.monotonic() + 10
    while not scheduled.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("The shared launch deadline was not published")
        time.sleep(.012)
    config["start_at"] = float(scheduled.read_text())

    def accepted():
        if (directory / "fenced").exists():
            (directory / "accepted-while-fenced").touch(exist_ok=True)

    def confirmed(report):
        if report.get("served_by") == "source":
            (directory / "source-confirmed").touch(exist_ok=True)

    outcome = asyncio.run(observe_intake(**config, tls=tls, accepted=accepted, confirmed=confirmed))
    json.dump(outcome, sys.stdout)


if __name__ == "__main__":
    main()
