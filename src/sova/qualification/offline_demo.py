"""Exercise the order reconciler with hypothetical observations and a local journal."""

from contextlib import closing
from hashlib import sha256
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory

from sova.qualification.requests import OrderIntent, RequestJournal, reconcile


SCENARIOS = (
    "confirmed",
    "missing-result",
    "duplicate-result",
    "response-lost",
    "lookup-recovered",
)


def run_demo(scenario):
    if scenario not in SCENARIOS:
        raise ValueError("Unknown demo scenario")
    intent = OrderIntent("demo-request", "demo-customer", "demo-order", "12.50")
    receipt = {
        "order_id": 1,
        "customer": intent.customer,
        "idempotency_key": intent.idempotency_key,
        "amount": intent.amount,
        "result": "confirmed",
    }
    order = dict(receipt, work_items=1, done_items=1)
    with TemporaryDirectory(prefix="sova-order-demo-") as directory:
        path = Path(directory) / "requests.sqlite"
        with closing(
            RequestJournal.create(
                path,
                run_id="offline-demo",
                tenant_id="demo-tenant",
                profile_digest=sha256(b"sova-offline-order-demo-v1").hexdigest(),
                clock=count(0, 1_000_000).__next__,
            )
        ) as journal:
            journal.request(intent)
            attempt = journal.begin(intent.request_id)
            if scenario in ("response-lost", "lookup-recovered"):
                journal.finish(attempt, error="transport_error")
            else:
                journal.finish(attempt, status=201, receipt=receipt)

        with closing(RequestJournal(path)) as journal:
            if scenario == "lookup-recovered":
                # A new process clock cannot measure latency from the original intent.
                lookup = journal.begin(intent.request_id, kind="lookup")
                journal.finish(lookup, status=200, receipt=receipt)
            snapshot = journal.snapshot()
            rows = [order]
            if scenario == "missing-result":
                rows = []
            elif scenario == "duplicate-result":
                rows.append(dict(order, order_id=2))
            observation = {"scope": snapshot["scope"], "complete": True, "orders": rows}
            report = reconcile(snapshot, observation)
    return {"mode": "offline_demo", "scenario": scenario, **report}
