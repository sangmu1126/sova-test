"""A fixed-rate HTTPS intake client, optionally isolated in its own process."""

import asyncio
import json
from pathlib import Path
import ssl
import sys

import httpx


async def observe_intake(entry, *, tls, headers, count, interval, accepted, confirmed):
    async with httpx.AsyncClient(verify=tls, trust_env=False, timeout=3) as visitor:
        loop = asyncio.get_running_loop()
        timings = {}

        async def user_order(number, offered_at):
            started = loop.time()
            key = f"cutover-{number:03d}"
            statuses, refused = [], []
            admitted = None
            for attempt in range(3):
                try:
                    response = await visitor.post(
                        entry + "/order-intake", headers=headers | {"idempotency-key": key},
                        json={"customer": "load-test", "amount": "12.34"},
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
                except httpx.TransportError:
                    statuses.append(None)
                await asyncio.sleep(.2 * (attempt + 1))
            timing = {
                "accepted": admitted is not None, "attempt_statuses": statuses, "refusals": refused,
                "launch_delay_ms": round(max(0, (started - offered_at) * 1000), 2),
            }
            timings[key] = timing
            if admitted is None:
                return key, None

            accepted()
            timing["elapsed_ms"] = round((loop.time() - started) * 1000, 2)
            acceptance_uri = admitted.headers["location"]
            deadline = started + 110
            unavailable_polls = 0
            while loop.time() < deadline:
                try:
                    response = await visitor.get(entry + acceptance_uri, headers=headers)
                    if response.status_code == 200:
                        report = response.json()
                        if report["state"] in ("confirmed", "review"):
                            timing["completion_wait_ms"] = round((loop.time() - started) * 1000, 2)
                            timing["unavailable_status_polls"] = unavailable_polls
                            if report["state"] == "confirmed":
                                confirmed(report)
                            return key, report
                    else:
                        unavailable_polls += 1
                except httpx.TransportError:
                    unavailable_polls += 1
                await asyncio.sleep(1)
            timing["unavailable_status_polls"] = unavailable_polls
            return key, None

        start = loop.time()
        tasks = []
        for number in range(count):
            offered_at = start + interval * number
            await asyncio.sleep(max(0, offered_at - loop.time()))
            tasks.append(asyncio.create_task(user_order(number, offered_at)))
        final = {key: result for key, result in await asyncio.gather(*tasks) if result is not None}
        return timings, final


def main():
    config = json.load(sys.stdin)
    directory = Path(config.pop("events_directory"))
    tls = ssl.create_default_context(cafile=config.pop("ca_file"))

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
