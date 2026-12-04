"""Run on the temporary HAProxy host with only run-scoped database inputs."""

from datetime import UTC, datetime, timedelta
import http.client
import json
from pathlib import Path
import ssl
import socket
import sys
import time

import psycopg

from sova.adapters.postgres_offline_copy import PostgresOfflineCopyAdapter
from sova.domain.contracts import EffectCommand, EffectStatus, ResourceScope
from sova.qualification.order_schema import SCHEMA, TABLES
from sova.qualification.postgres_orders import observe_order_snapshot
from sova.qualification.requests import reconcile
from sova.service.route_stores import route_from


def main(inputs):
    app, tenant, run = "orders", inputs["tenant"], inputs["run"]
    route_root = Path("/run/sova-route")
    entry_ca = str(route_root / "edge-ca.pem")
    remote = inputs.get("aws_source")

    def request(path, *, site="localhost", method="GET", key=None, data=None):
        if site == "localhost":
            conn = http.client.HTTPSConnection(site, 9443, timeout=4,
                                               context=ssl.create_default_context(cafile=entry_ca))
        elif site == inputs["source_app"]:
            context = ssl.create_default_context(cafile=route_root / "source-ca.pem")
            hostname = remote["app_name"] if remote is not None else site
            conn = http.client.HTTPSConnection(hostname, 8080, timeout=4, context=context)
            if remote is not None:
                raw = socket.create_connection((site, remote["app_port"]), timeout=5)
                try:
                    conn.sock = context.wrap_socket(raw, server_hostname=hostname)
                except BaseException:
                    raw.close()
                    raise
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
            side = response.getheader("X-Sova-Side")
            if remote is not None and side in {"source", "target"}:
                expected = remote["source_digest"] if side == "source" else inputs["target_digest"]
                assert response.getheader("X-Sova-Deployment") == expected
            return response.status, side, json.loads(response.read(4096))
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
        settings = (
            {"host": remote["db_name"], "hostaddr": socket.gethostbyname("host.docker.internal"),
             "port": remote["db_port"]}
            if source and remote is not None else {"host": "source-orders-db" if source else "orders-db"}
        )
        return psycopg.connect(
            **settings, dbname=db, user="postgres",
            password=inputs["source_admin_password"] if source else inputs["admin_password"],
            sslmode="verify-full",
            sslrootcert=str(route_root / ("source-db-ca.pem" if source else "db-ca.pem")),
            connect_timeout=4,
            options="-c statement_timeout=10000 -c lock_timeout=3000",
        )

    def database_identity(db):
        with connect(db) as conn:
            identity, enc = conn.execute(
                "SELECT (SELECT system_identifier FROM pg_control_system()),"
                " (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())"
            ).fetchone()
        assert enc is True
        return identity

    assert database_identity(source_db) != database_identity(target_db)

    if inputs["action"] == "reconcile-continuity":
        assert current == source_db
        reports = {}
        for side in ("source", "target"):
            snapshot = inputs["continuity_snapshots"][side]
            assert snapshot["scope"]["run_id"] == run and snapshot["scope"]["tenant_id"] == tenant
            observation = observe_order_snapshot(snapshot, lambda: connect(source_db))
            report = reconcile(snapshot, observation)
            counts = report["counts"]
            with connect(source_db) as db:
                db.execute("SET TRANSACTION READ ONLY")
                orders = db.execute("SELECT count(*) FROM orders WHERE customer=%s",
                                    ("continuity-" + side,)).fetchone()[0]
            reports[side] = counts | {
                "one_result_per_request": report["data_integrity"] == "SATISFIED"
                and orders == counts["confirmed_requests"] == counts["logical_requests"]
                and counts["unfinished_attempts"] == 0,
                "orders_in_final_database": orders,
            }
        print(json.dumps(reports))
        return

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
        print(json.dumps({"forward_pause_ms": forward_ms, "active_side": "target",
                          "independent_database_tls_verified": True}))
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
            "SELECT count(*), count(DISTINCT idempotency_key) FROM orders WHERE customer='demo'"
        ).fetchone()
    assert count == distinct_keys == 4
    print(json.dumps({"failback_pause_ms": return_ms, "active_side": "source", "unique_orders": count,
                      "stale_writers_rejected": 2, "inserted_on_target_preserved": True,
                      "target_route_survived_restart": True}))


if __name__ == "__main__":
    main(json.load(sys.stdin))
