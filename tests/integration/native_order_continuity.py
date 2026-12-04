"""Independent, bounded HTTPS clients for the optional native cutover trial."""

import asyncio
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import ssl
from threading import Event, Thread

import httpx

from sova.qualification.bounded_orders import BoundedOrderClient, CompletionBudget
from sova.qualification.requests import OrderIntent, RequestJournal

# Fixed before the run. This is a small, closed-loop test profile.
BUDGET = CompletionBudget(
    seconds=15, max_attempts=16, attempt_seconds=2,
    backoff_seconds=0.3, max_backoff_seconds=1, retry_floor_seconds=0.9,
)
CLIENTS = 2
THINK_SECONDS = 0.4


def private_json(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
        json.dump(value, file, sort_keys=True)
        file.write("\n")


class CutoverTraffic:
    def __init__(self, root, *, origin, ca, run, tenant, token, before, after):
        self.directory = Path(root) / before
        self.directory.mkdir(mode=0o700)
        self.origin, self.ca, self.token = origin, ca, token
        self.run, self.tenant, self.before, self.after = run, tenant, before, after
        self.events, self.results = [], []
        self.ready, self.switched, self.stopping = Event(), Event(), Event()
        self.thread, self.error, self.snapshot = Thread(target=self._run, daemon=True), None, None

    def __enter__(self):
        self.thread.start()
        if not self.ready.wait(20) or self.error is not None:
            self.stopping.set()
            self.thread.join(20)
            raise AssertionError("Native HTTPS traffic did not reach the initial writer") from self.error
        return self

    def __exit__(self, *_):
        self.stopping.set()
        self.thread.join(BUDGET.seconds + 5)
        if self.thread.is_alive():
            raise AssertionError("Bounded native HTTPS client failed to stop")
        if self.error is not None:
            raise AssertionError("Native HTTPS traffic could not be measured") from self.error

    def _run(self):
        try:
            profile = {"budget": asdict(BUDGET), "clients": CLIENTS, "think_seconds": THINK_SECONDS,
                       "initial_side": self.before, "final_side": self.after}
            fingerprint = hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()
            journal = RequestJournal.create(self.directory / "client.sqlite", run_id=self.run,
                                            tenant_id=self.tenant, profile_digest=fingerprint)
            try:
                asyncio.run(self._traffic(journal))
                self.snapshot = journal.snapshot()
                private_json(self.directory / "journal.json", self.snapshot)
                private_json(self.directory / "http.json", {
                    "profile": profile, "attempts": self.events, "completions": self.results,
                })
            finally:
                journal.close()
        except Exception as exc:
            self.error = exc
            self.ready.set()

    async def _traffic(self, journal):
        def observe(event):
            self.events.append(event)
            if event["status"] == 200 and event["error"] is None:
                if event["side"] == self.before:
                    self.ready.set()
                elif event["side"] == self.after:
                    self.switched.set()

        async with httpx.AsyncClient(
            verify=ssl.create_default_context(cadata=self.ca),
            trust_env=False,
            limits=httpx.Limits(max_connections=CLIENTS, max_keepalive_connections=0),
        ) as transport:
            client = BoundedOrderClient(
                self.origin, bearer_token=self.token, journal=journal, client=transport,
                budget=BUDGET, observer=observe, side_header="x-sova-side",
            )

            async def lane(lane_id):
                for number in range(240):
                    if self.stopping.is_set():
                        return
                    key = f"{self.before}-{lane_id}-{number:04d}"
                    intent = OrderIntent(key, "continuity-" + self.before, key, "12.34")
                    self.results.append(await client.complete(intent))
                    await asyncio.sleep(THINK_SECONDS)
                raise AssertionError("The test exhausted its fixed number of submissions")

            await asyncio.gather(*(lane(n) for n in range(CLIENTS)))

    def summary(self):
        destination = [event for event in self.events if event["status"] == 200 and event["side"] == self.after]
        maintenance = [event for event in self.events if event["status"] == 503 and event["side"] == self.before]
        assert destination and maintenance, "Traffic did not overlap the fenced and switched path"
        first_failures = sum(event["sequence"] == 1 and event["status"] != 200 for event in self.events)
        failed = sum(result["result"] != "CONFIRMED" for result in self.results)
        maximum = max(result["elapsed_ms"] for result in self.results)
        return {"logical_orders": len(self.results), "initial_failures": first_failures,
                "fenced_503_attempts": len(maintenance), "final_failures": failed,
                "max_completion_ms": maximum, "deadline_ms": BUDGET.seconds * 1000,
                "client_budget_met": failed == 0 and maximum <= BUDGET.seconds * 1000}
