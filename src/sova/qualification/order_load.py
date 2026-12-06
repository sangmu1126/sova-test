"""Fixed-rate order qualification with explicit saturation and scheduling misses."""

import asyncio
from dataclasses import dataclass

from sova.qualification.requests import OrderIntent, identifier


@dataclass(frozen=True)
class OrderArrivalProfile:
    requests: int
    interval_ms: int
    max_in_flight: int

    def __post_init__(self):
        for value, limit in ((self.requests, 10000), (self.interval_ms, 60000),
                             (self.max_in_flight, 128)):
            if type(value) is not int or not 1 <= value <= limit:
                raise ValueError("Order arrival profile exceeds qualification limits")
        if self.requests * self.interval_ms > 3_600_000:
            raise ValueError("Use independent, bounded runs for windows longer than one hour")


async def run_order_arrivals(client, *, profile, customer, key_prefix):
    """Measure offered slots independently of completion, without an overflow queue.

    Capture every intent in the client journal, including arrivals never sent.
    Measure slot lateness and end-to-end time on the scheduler's own clock.
    """
    identifier(key_prefix)
    OrderIntent("arrival", customer, f"{key_prefix}-00001", "12.34")
    loop = asyncio.get_running_loop()
    interval = profile.interval_ms / 1000
    start = loop.time()
    arrivals = []
    in_flight = set()

    async def complete(row, intent, due):
        result = await client.complete(intent)
        row.update(result, completion_from_slot_ms=round((loop.time() - due) * 1000, 3))

    async with asyncio.TaskGroup() as group:
        for slot in range(profile.requests):
            due = start + slot * interval
            delay = due - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            key = f"{key_prefix}-{slot + 1:05}"
            intent = OrderIntent(key, customer, key, "12.34")
            client.journal.request(intent)
            lateness = max(0, loop.time() - due)
            row = {"request_id": key, "scheduled_ms": slot * profile.interval_ms,
                   "admission_lag_ms": round(lateness * 1000, 3), "transport_calls": 0}
            arrivals.append(row)
            if lateness >= interval:
                row.update(result="SCHEDULER_MISSED")
            elif len(in_flight) == profile.max_in_flight:
                row.update(result="CAPACITY_DROPPED")
            else:
                task = group.create_task(complete(row, intent, due))
                in_flight.add(task)
                task.add_done_callback(in_flight.discard)

    return {"planned": profile.requests, "interval_ms": profile.interval_ms,
            "max_in_flight": profile.max_in_flight, "arrivals": arrivals,
            "reached_transport": sum(row["transport_calls"] > 0 for row in arrivals),
            "confirmed": sum(row["result"] == "CONFIRMED" for row in arrivals),
            "scheduler_missed": sum(row["result"] == "SCHEDULER_MISSED" for row in arrivals),
            "capacity_dropped": sum(row["result"] == "CAPACITY_DROPPED" for row in arrivals),
            "qualification_issued": False, "authorizes_execution": False}
