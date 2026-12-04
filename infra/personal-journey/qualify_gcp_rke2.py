"""Qualify a real GCE/PostgreSQL to personal RKE2 canary and failback."""

import argparse
from datetime import UTC, datetime
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import ssl
from threading import Lock, Thread
import time

import psycopg
from psycopg import sql

from adapter_conformance import SEQUENCES, apply, readback
from gcp_rke2_canary import TENANT, TrialConfig, gce, rke2
from gcp_trial_source import PROJECT, ZONE, save
from postgres_business import prepare
from postgres_world import PostgresWorld
from sova.adapters.postgres_connections import ReusedConnections
from sova.domain.contracts import EffectStatus


REVERSE = ("verify_return_target", "start_sync", "pause_admission", "fence_source_writes",
           "apply_final_changes", "verify_final_state", "activate_target", "commit_route")


class Apps:
    def __init__(self, config, target_image):
        self.config = config
        self.digests = {"source": config.source_digest, "target": target_image}
        self.context = ssl.create_default_context(cafile=str(config.ca_path))
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2

    def request(self, side, method, path, data=None, headers=None):
        host = self.config.certs[side, "app"][0]
        client = http.client.HTTPSConnection(host, timeout=8, context=self.context)
        with socket.create_connection(("127.0.0.1", self.config.ports[side, "app"]), timeout=6) as raw:
            client.sock = self.context.wrap_socket(raw, server_hostname=host)
            try:
                client.request(method, path, body=data, headers=headers or {})
                response = client.getresponse()
                if (response.getheader("x-sova-side") != side
                        or response.getheader("x-sova-deployment") != self.digests[side]):
                    raise RuntimeError("Actual HTTPS workload identity differs")
                body = response.read(8193)
                if len(body) > 8192:
                    raise RuntimeError("Canary response exceeded its bound")
                return response.status, body
            finally:
                client.close()


class LocalEntry:
    """One loopback endpoint routing observed HTTPS responses to the current writer."""

    def __init__(self, apps, names, monitor=None):
        self.apps, self.names, self.monitor = apps, names, monitor
        self.side = "source"
        self.lock = Lock()
        entry = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def forward(self):
                if self.path != "/healthz" and self.path.split("?", 1)[0] != "/orders":
                    self.send_error(404)
                    return
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 <= length <= 4096:
                    self.send_error(413)
                    return
                payload = self.rfile.read(length) if length else None
                allowed = ("authorization", "x-qualification-tenant", "x-qualification-run", "idempotency-key", "content-type")
                headers = {name: self.headers[name] for name in allowed if name in self.headers}
                with entry.lock:
                    side = entry.side
                try:
                    if entry.monitor is not None and self.path.partition("?")[0] == "/orders" and "authorization" in headers:
                        status, body = entry.monitor.request(entry.apps.request, side, self.command, self.path,
                                                             kind="orders", data=payload, headers=headers)
                    else:
                        status, body = entry.apps.request(side, self.command, self.path, payload, headers)
                except (OSError, RuntimeError, http.client.HTTPException):
                    self.send_error(502)
                    return
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Sova-Side", side)
                self.end_headers()
                self.wfile.write(body)

            do_GET = forward
            do_POST = forward

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(self, method, path, *, headers=None, body=None):
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        try:
            client.request(method, path, headers=headers or {}, body=body)
            response = client.getresponse()
            returned_side = response.getheader("X-Sova-Side")
            if returned_side not in ("source", "target"):
                raise RuntimeError(f"Readback from the fixed entry is unavailable ({response.status})")
            return response.status, returned_side, json.loads(response.read(8193))
        finally:
            client.close()

    def get(self):
        status, side, body = self.request("GET", "/healthz")
        if status != 200 or body != {"application_id": self.apps.config.application, "side": side}:
            raise RuntimeError("Observed canary endpoint does not match the registered identity")
        return self.names["src" if side == "source" else "tgt"]

    def set(self, database):
        side = {self.names["src"]: "source", self.names["tgt"]: "target"}[database]
        status, _ = self.apps.request(side, "GET", "/healthz")
        if status != 200:
            raise RuntimeError("Candidate HTTPS workload is unavailable")
        with self.lock:
            self.side = side


def reconnect(config, side, database="postgres", role="postgres", *, autocommit=False):
    return psycopg.connect(config.cli_dsn(side, database, role), autocommit=autocommit)


def establish(config, report):
    names = config.names
    name_side = {value: "source" if key.startswith("src") else "target" for key, value in names.items()}
    report["database_identity"] = {}
    for side in ("source", "target"):
        with reconnect(config, side, autocommit=True) as admin:
            system, version, secure, prepared = admin.execute("""SELECT
             (SELECT system_identifier::text FROM pg_control_system()), current_setting('server_version'),
             (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()), current_setting('max_prepared_transactions')""").fetchone()
            if not secure or prepared != "0" or not version.startswith("17."):
                raise RuntimeError("Expected independently TLS-verified PostgreSQL 17 with prepared transactions disabled")
            report["database_identity"][side] = {"system": system, "version": version, "verified_tls": secure}
            for role, password in config.roles.items():
                admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD {}")
                              .format(sql.Identifier(role), sql.Literal(password)))
            database = names["src" if side == "source" else "tgt"]
            # Clone one owned database per side. On a busy VM this disk work
            # can exceed the normal bounded query budget used at cutover.
            admin.execute("SET statement_timeout TO '45s'")
            admin.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(database)))
            admin.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM PUBLIC").format(sql.Identifier(database)))
            if side == "source":
                admin.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(names["src"]), sql.Identifier(config.app)))
    if report["database_identity"]["source"]["system"] == report["database_identity"]["target"]["system"]:
        raise RuntimeError("Two independent PostgreSQL servers required")
    return name_side


def ordered_request(entry, config, key, *, side, lookup=False):
    headers = {"authorization": "Bearer " + config.token, "x-qualification-tenant": TENANT,
               "x-qualification-run": config.name, "idempotency-key": key, "content-type": "application/json"}
    url = f"/orders?customer=personal-canary&idempotency_key={key}" if lookup else "/orders"
    method = "GET" if lookup else "POST"
    data = None if lookup else b'{"customer":"personal-canary","amount":"17.25"}'
    status, actual_side, result = entry.request(method, url, headers=headers, body=data)
    if status not in (200, 201) or actual_side != side or result.get("idempotency_key") != key:
        error = result.get("error")
        raise RuntimeError(f"Business request failed at {side}: status={status}, reason={error!r}")
    return result


def database_order(config, side, key, *, create=False):
    database = config.names["src" if side == "source" else "tgt"]
    with reconnect(config, side, database, config.app) as conn:
        params = ("personal-canary", key)
        value = conn.execute("SELECT id, amount FROM orders WHERE customer=%s AND idempotency_key=%s", params).fetchone()
        if value is None and create:
            row = conn.execute("INSERT INTO orders VALUES (nextval('order_number_seq'), %s, %s, 17.25) RETURNING id", params).fetchone()
            conn.execute("INSERT INTO work_items VALUES (%s,%s,'done')", (row[0], row[0]))
            conn.execute("INSERT INTO idempotency_results VALUES (%s,%s,'confirmed')", params)
            return row[0]
        if value is None or str(value[1]) != "17.25":
            raise RuntimeError("Expected run-owned order and amount")
        return value[0]


def observe_http(report, action, *args, **kwargs):
    try:
        receipt = ordered_request(*args, **kwargs)
    except (OSError, RuntimeError, http.client.HTTPException) as error:
        report["http_checks"][action] = False
        report["http_refusals"][action] = str(error)
        return None
    report["http_checks"][action] = True
    return receipt


def perform(config, target_digest, report, *, providers=("gcp", "rke2"), strict_http=False, monitor=None):
    apps = Apps(config, target_digest)
    origin, destination = providers
    original_key, new_key = f"{origin}-before", f"{destination}-after"
    for side in ("source", "target"):
        deadline = time.monotonic() + 45
        while True:
            try:
                status, _ = apps.request(side, "GET", "/healthz")
                if status != 200:
                    raise RuntimeError("Expected actual app health")
                break
            except (OSError, http.client.HTTPException):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1)
    if monitor is not None:
        from direct_cloud_monitor import PROBE_COUNT

        for _ in range(PROBE_COUNT):
            for side in ("source", "target"):
                try:
                    monitor.request(apps.request, side, "GET", "/healthz", kind="health")
                except (OSError, RuntimeError, http.client.HTTPException):
                    pass
    name_side = establish(config, report)
    pool = ReusedConnections(lambda db: reconnect(config, name_side[db], db))
    try:
        business = {"names": config.names, "app": config.app, "batch": config.batch, "connect": pool,
                    "connect_as": lambda db, role: reconnect(config, name_side[db], db, role)}
        prepare(config.names, config.app, config.batch, pool, business["connect_as"], schema_on=tuple(name_side))
        with pool(config.names["src"]) as source:
            source.execute("SELECT setval('order_number_seq', 50)")
        with LocalEntry(apps, config.names, monitor) as entry:
            world = PostgresWorld(business)
            world._route = entry
            expected_start = config.names["src"]
            if entry.get() != expected_start or world.can_write("target", "app") or world.can_write("target", "other"):
                raise RuntimeError("Expected source routing with fenced target before handoff")
            def request(action, *args, **kwargs):
                receipt = observe_http(report, action, *args, **kwargs)
                if strict_http and receipt is None:
                    raise RuntimeError(f"Required HTTP business check failed: {action}")
                return receipt

            original = request("source_http_write", entry, config, original_key, side="source")
            if original is not None:
                replay = request("source_http_replay", entry, config, original_key, side="source")
                if original != replay:
                    report["http_checks"]["source_http_replay"] = False
            original_id = database_order(config, "source", original_key, create=original is None)
            report["checks"]["source_without_token_denied"] = entry.request("GET", f"/orders?customer=personal-canary&idempotency_key={original_key}")[0] == 401

            pause_started = {}
            report["observed_write_gate_window_ms"] = {}

            def step(factory, name, direction):
                at = time.monotonic()
                if name == "pause_admission":
                    pause_started[direction] = at
                adapter = factory()
                apply(adapter, name)
                if readback(factory(), name) != EffectStatus.APPLIED:
                    raise RuntimeError(f"Independent {direction} {name} readback is missing")
                if name == "commit_route":
                    if monitor is not None:
                        monitor.phase = "after_cutover" if direction == "forward" else "after_failback"
                    report["observed_write_gate_window_ms"][direction] = round(
                        (time.monotonic() - pause_started[direction]) * 1000, 3)
                report["steps"].append({"direction": direction, "action": name, "readback": "APPLIED",
                                        "elapsed_ms": round((time.monotonic() - at) * 1000, 3)})

            for action in SEQUENCES["offline-copy"]:
                step(world.adapter, action, "forward")
            report["checks"]["forward_data_and_sequences_equal"] = world.content("source") == world.content("target")
            report["checks"]["target_is_only_writer"] = (world.can_write("target", "app") and not world.can_write("target", "other")
                                                       and not world.can_write("source", "app") and not world.can_write("source", "other"))
            if not all(report["checks"].values()):
                raise RuntimeError("Forward acceptance checks failed")
            if entry.get() != config.names["tgt"] or database_order(config, "target", original_key) != original_id:
                raise RuntimeError("Target route or transferred order differs")
            looked_up = request("precutover_order_found_on_target", entry, config, original_key, side="target", lookup=True)
            if looked_up and looked_up["order_id"] != original_id:
                report["http_checks"]["precutover_order_found_on_target"] = False
            # An idempotent ON CONFLICT replay can consume a sequence value.
            # Compare against what PostgreSQL will issue, not the last row ID.
            with pool(config.names["tgt"]) as target:
                last, called = target.execute("SELECT last_value, is_called FROM order_number_seq").fetchone()
                increment = target.execute("SELECT seqincrement FROM pg_sequence WHERE seqrelid='order_number_seq'::regclass").fetchone()[0]
            next_order = last + increment if called else last
            report["target_next_order_before_write"] = next_order
            created = request(f"new_order_written_through_{destination}_app", entry, config, new_key, side="target")
            created_id = database_order(config, "target", new_key, create=created is None)
            if created_id != next_order or created_id <= original_id:
                raise RuntimeError("Sequence did not preserve the next business ID on the destination")
            report["checks"][f"new_order_written_by_registered_{destination}_writer"] = True
            for action in REVERSE:
                step(world.reverse_adapter, action, "failback")
            report["checks"]["reverse_data_and_sequences_equal"] = world.content("source") == world.content("target")
            report["checks"]["source_is_only_writer_after_failback"] = (world.can_write("source", "app") and not world.can_write("source", "other")
                                                                     and not world.can_write("target", "app") and not world.can_write("target", "other"))
            report["checks"][f"{destination}_order_preserved_on_{origin}"] = database_order(config, "source", new_key) == created_id
            if not all(report["checks"].values()):
                raise RuntimeError("Acceptance checks failed")
            report["orders"] = {"before": original_id, f"new_on_{destination}": created_id}
            report["database_route_passed"] = True
            returned = request(f"{destination}_order_found_through_{origin}_app_after_failback", entry, config, new_key, side="source", lookup=True)
            if returned and returned["order_id"] != created_id:
                report["http_checks"]["rke2_order_found_through_gcp_app_after_failback"] = False
            if not all(report["http_checks"].values()):
                raise RuntimeError("Database cutover passed, but HTTP application acceptance is incomplete")
    finally:
        pool.close()


def interrupted(_signal, _frame):
    raise InterruptedError("Trial interrupted")


def await_status(artifacts, phases):
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        path = artifacts / "status.json"
        status = json.loads(path.read_text()) if path.exists() else {}
        if status.get("phase") in ("CLEANING", "CLEANED", "CLEANUP_FAILED", "NOT_PROVISIONED"):
            raise RuntimeError("GCE provisioning did not finish")
        if status.get("phase") in phases:
            if status["project"] != PROJECT or status["zone"] != ZONE:
                raise RuntimeError("Unexpected GCE project or zone")
            return status
        time.sleep(3)
    raise RuntimeError("GCE readiness window expired")


def prepare_rke2_before_billing(config, target):
    apps = Apps(config, target["images"]["app"])
    deadline = time.monotonic() + 50
    while True:
        try:
            status, _ = apps.request("target", "GET", "/healthz")
            if status != 200:
                raise RuntimeError("Expected RKE2 HTTPS readiness")
            with reconnect(config, "target") as conn:
                if conn.execute("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone() != (True,):
                    raise RuntimeError("Expected verified PostgreSQL TLS on RKE2")
            return
        except (OSError, psycopg.OperationalError, http.client.HTTPException):
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    status = await_status(args.artifacts, {"INSTANCE_READY", "WAITING_FOR_RKE2"})
    directory = args.artifacts / "validation"
    directory.mkdir(mode=0o700, exist_ok=False)
    report = {"started_at": datetime.now(UTC).isoformat(), "project": PROJECT, "zone": ZONE,
              "run_id": status["run_id"], "checks": {}, "http_checks": {}, "http_refusals": {}, "steps": [],
              "scope": "GCE to personal RKE2 order canary; isolated test data; loopback qualification entry",
              "production_cutover": False, "continuous_service_qualified": False, "passed": False}
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        config = TrialConfig(directory, status["run_id"])
        with rke2(config) as target:
            report["target"] = target
            prepare_rke2_before_billing(config, target)
            report["onprem_confirmed_before_billing"] = status["phase"] == "WAITING_FOR_RKE2"
            (args.artifacts / "target-ready").touch(exist_ok=True)
            status = await_status(args.artifacts, {"INSTANCE_READY"})
            if status["run_id"] != config.run_id:
                raise RuntimeError("GCE run differs from the prepared destination")
            report["source_instance_id"] = status["instance_id"]
            report["source_workload_bundle"] = config.source_digest
            with gce(config, status):
                perform(config, target["images"]["app"].split("@", 1)[1], report)
        report["owned_rke2_namespace_deleted"] = target["namespace_deleted"]
        report["passed"] = True
    except Exception as error:
        report["error_type"] = type(error).__name__
        # Command errors may contain local paths. Keep detailed diagnostics local.
        (directory / "failure.txt").write_text(str(error))
        raise
    finally:
        report["completed_at"] = datetime.now(UTC).isoformat()
        save(directory / "result.json", report)
        (args.artifacts / "finish").touch(exist_ok=True)
    print(json.dumps({"passed": report["passed"], "checks": len(report["checks"]), "steps": len(report["steps"])}), flush=True)


if __name__ == "__main__":
    main()
