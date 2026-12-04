"""Run on the temporary HAProxy host with only run-scoped database inputs."""

from datetime import UTC, datetime, timedelta
import http.client
import json
from pathlib import Path
import ssl
import sys
import time

import psycopg

from sova.adapters.postgres_offline_copy import PostgresOfflineCopyAdapter
from sova.domain.contracts import EffectCommand, EffectStatus, ResourceScope
from sova.qualification.order_schema import SCHEMA, TABLES
from sova.service.route_stores import route_from


def main(inputs):
    app, tenant, run = "orders", inputs["tenant"], inputs["run"]
    route_root = Path("/run/sova-route")
    entry_ca = str(route_root / "edge-ca.pem")

    def request(path, *, site="localhost", method="GET", key=None, data=None):
        if site == "localhost":
            conn = http.client.HTTPSConnection(site, 9443, timeout=4,
                                               context=ssl.create_default_context(cafile=entry_ca))
        elif site == inputs["source_app"]:
            conn = http.client.HTTPSConnection(
                site, 8080, timeout=4,
                context=ssl.create_default_context(cafile=route_root / "source-ca.pem"),
            )
        else:
            conn = http.client.HTTPConnection(site, 8080, timeout=4)
        headers = {"Authorization": "Bearer " + inputs["client_token"],
                   "X-Qualification-Tenant": tenant, "X-Qualification-Run": run}
        if key is not None:
            headers["Idempotency-Key"] = key
        if data is not None:
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, json.dumps(data) if data is not None else None, headers)
            response = conn.getresponse()
            return response.status, response.getheader("X-Sova-Side"), json.loads(response.read(4096))
        finally:
            conn.close()

    def submit(key, *, site="localhost"):
        return request("/orders", site=site, method="POST", key=key,
                       data={"customer": "demo", "amount": "1"})

    source_db, target_db = "source_orders", "postgres"
    route = route_from({
        "kind": "haproxy_map", "map_file": str(route_root / "active.map"),
        "runtime_map": str(route_root / "active.map"), "socket_path": str(route_root / "edge.sock"),
        "sides": {source_db: "source_app", target_db: "target_app"},
        "probe": {"url": "https://localhost:9443/healthz", "header": "X-Sova-Side",
                  "values": {source_db: "source", target_db: "target"}, "ca_file": entry_ca},
    })
    for attempt in range(30):
        current = route.get()
        if current is not None:
            break
        time.sleep(0.25)
    if inputs["action"] == "after-restart":
        assert current == source_db, "persisted source route must survive proxy restart"
        assert request("/orders?customer=demo&idempotency_key=target-only")[0:2] == (200, "source")
        print(json.dumps({"source_route_survived_restart": True}))
        return

    def connect(db):
        source = db == source_db
        return psycopg.connect(
            host="source-orders-db" if source else "orders-db", dbname=db, user="postgres",
            password=inputs["source_admin_password"] if source else inputs["admin_password"],
            sslmode="verify-full",
            sslrootcert=str(route_root / ("source-db-ca.pem" if source else "db-ca.pem")),
            connect_timeout=4,
            options="-c statement_timeout=5000 -c lock_timeout=3000",
        )

    def handoff(before, after, stale_site, *, epoch, return_path=False):
        adapter = PostgresOfflineCopyAdapter(
            "fixture-pg", connect=connect, source_db=before, target_db=after,
            app_role="orders_user", tables=TABLES, schema_sql=SCHEMA, route=route,
        )
        stages = (
            "verify_return_target" if return_path else "stage_target",
            "pause_admission", "fence_source_writes", "copy_content", "verify_final_state",
            "activate_target", "commit_route",
        )
        paused_at = None
        for stage in stages:
            if stage == "pause_admission":
                paused_at = time.monotonic()
            now = datetime.now(UTC)
            cmd = EffectCommand(ResourceScope(tenant, app, run, "fixture-db"), f"fixture-{epoch}", stage,
                                "fixture-pg", stage, f"fixture-{epoch}-{stage}", "a" * 64, "b" * 64,
                                epoch, now + timedelta(minutes=1), "{}")
            adapter.validate(cmd)
            adapter.apply(cmd)
            observation = adapter.readback(cmd, datetime.now(UTC))
            assert observation.status == EffectStatus.APPLIED, (stage, observation.evidence_json)
            if stage == "fence_source_writes":
                assert submit(f"fenced-{epoch}", site=stale_site)[0] == 503
        return round((time.monotonic() - paused_at) * 1000)

    if inputs["action"] == "forward":
        assert current == source_db, "initial edge must reach the source"
        assert submit("order-key")[0:2] == (200, "source")
        assert submit("source-only")[0:2] == (200, "source")
        forward_ms = handoff(source_db, target_db, inputs["source_app"], epoch=1)
        assert request("/orders?customer=demo&idempotency_key=source-only")[0:2] == (200, "target")
        new_order = submit("target-only")
        assert new_order[0:2] == (200, "target") and submit("target-only") == new_order
        print(json.dumps({"forward_pause_ms": forward_ms, "active_side": "target"}))
        return

    assert inputs["action"] == "return" and current == target_db
    new_order = request("/orders?customer=demo&idempotency_key=target-only")
    assert new_order[0:2] == (200, "target")
    return_ms = handoff(target_db, source_db, inputs["target_app"], epoch=2, return_path=True)
    recovered = request("/orders?customer=demo&idempotency_key=target-only")
    assert recovered[0:2] == (200, "source") and recovered[2] == new_order[2]
    assert submit("target-only")[2] == new_order[2]
    assert submit("after-return")[0:2] == (200, "source")
    with connect(source_db) as db:
        count, distinct_keys = db.execute(
            "SELECT count(*), count(DISTINCT idempotency_key) FROM orders"
        ).fetchone()
    assert count == distinct_keys == 4
    print(json.dumps({"failback_pause_ms": return_ms, "active_side": "source", "unique_orders": count,
                      "stale_writers_rejected": 2, "inserted_on_target_preserved": True,
                      "target_route_survived_restart": True}))


if __name__ == "__main__":
    main(json.load(sys.stdin))
