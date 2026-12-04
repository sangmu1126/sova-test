"""Run both direct-cloud workflow directions over two real local HTTPS/PG peers."""

from contextlib import contextmanager, ExitStack
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
from threading import Thread
import time
from uuid import uuid4

from psycopg.conninfo import make_conninfo
import psycopg
import uvicorn

from direct_cloud_monitor import DirectCloudMonitor, PROBE_COUNT
from gcp_rke2_canary import TENANT, TrialConfig
from gcp_trial_source import save
from qualify_aws_gcp import DIRECTIONS
from qualify_gcp_rke2 import perform, reconnect
from sova.qualification.order_runtime import create_app

POSTGRES_IMAGE = "sha256:0d938e975177bef9f1f61f3f9dbcf2e0aa0a139568f66d3415ed8892eb97f6ac"
ENTRY = """install -d -m 0700 -o postgres -g postgres /tmp/certs
install -m 0600 -o postgres -g postgres /tls/server-key.pem /tmp/certs/key.pem
install -m 0644 -o postgres -g postgres /tls/server.pem /tmp/certs/cert.pem
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/certs/cert.pem -c ssl_key_file=/tmp/certs/key.pem
"""


def docker(*args):
    return subprocess.check_output(("docker", *args), text=True, timeout=30).strip()


def write_files(root, files):
    root.mkdir(mode=0o700)
    for name, data in files.items():
        path = root / name
        path.write_bytes(data)
        path.chmod(0o600)


@contextmanager
def local_db(config, side):
    tls = config.directory / (side + "-db")
    _, cert, key = config.certs[side, "db"]
    write_files(tls, {"server.pem": cert, "server-key.pem": key,
                      "password": config.admin[side].encode()})
    name = f"sova-direct-local-{config.run_id}-{side}"
    port = config.ports[side, "db"]
    started = False
    try:
        container = docker("run", "--detach", "--rm", "--pull=never", "--name", name,
               "--label", f"sova.trial={config.run_id}", "--cpus", "1", "--memory", "384m",
               "--publish", f"127.0.0.1:{port}:5432", "--tmpfs", "/var/lib/postgresql/data",
               "--mount", f"type=bind,src={tls},dst=/tls,readonly", "-e", "POSTGRES_PASSWORD_FILE=/tls/password",
               "--entrypoint", "sh", POSTGRES_IMAGE, "-euc", ENTRY)
        started = True
        if not re.fullmatch(r"[a-f0-9]{64}", container):
            raise RuntimeError("Unexpected container identity")
        yield
    finally:
        if started:
            docker("stop", "--time=4", container)
            deadline = time.monotonic() + 15
            while docker("ps", "-aq", "--filter", f"id={container}"):
                if time.monotonic() >= deadline:
                    raise RuntimeError("Owned test database is still present")
                time.sleep(0.25)


@contextmanager
def local_app(config, side):
    root = config.directory / (side + "-app")
    files = config.app_files(side, config.source_digest)
    parts = {"host": config.certs[side, "db"][0], "hostaddr": "127.0.0.1", "port": config.ports[side, "db"],
             "dbname": config.names["src" if side == "source" else "tgt"], "user": config.app,
             "password": config.roles[config.app], "sslmode": "verify-full",
             "sslrootcert": str(root / "database-ca.pem"), "connect_timeout": 4}
    files["database.dsn"] = make_conninfo(**parts).encode()
    write_files(root, files)
    server = uvicorn.Server(uvicorn.Config(create_app(root), host="127.0.0.1", port=config.ports[side, "app"],
        ssl_certfile=str(root / "server.pem"), ssl_keyfile=str(root / "server-key.pem"),
        log_level="warning", access_log=False))
    thread = Thread(target=server.run, daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        if thread.is_alive():
            raise RuntimeError("Owned local HTTPS app did not stop")


def main(output):
    os.umask(0o077)
    output.mkdir(mode=0o700)
    for direction, providers in DIRECTIONS.items():
        report = {"execution": "local-native-https-and-postgresql", "direction": direction, "passed": False,
                  "checks": {}, "http_checks": {}, "http_refusals": {}, "steps": []}
        try:
            with tempfile.TemporaryDirectory(prefix="sova-direct-local-") as work:
                config = TrialConfig(Path(work), uuid4().hex[:12], scope="aws-gcp")
                with ExitStack() as stack:
                    for side in ("source", "target"):
                        stack.enter_context(local_db(config, side))
                        stack.enter_context(local_app(config, side))
                    for side in ("source", "target"):
                        until = time.monotonic() + 45
                        while True:
                            try:
                                with reconnect(config, side) as conn:
                                    conn.execute("SELECT 1")
                                break
                            except (OSError, psycopg.OperationalError):
                                if time.monotonic() >= until:
                                    raise
                                time.sleep(0.5)
                    monitor = DirectCloudMonitor(tenant=TENANT, application=config.application,
                                                 run_id=config.run_id, providers=providers, bundle=config.source_digest)
                    perform(config, config.source_digest, report, providers=providers, strict_http=True, monitor=monitor)
                    observation = monitor.snapshot(report["observed_write_gate_window_ms"])
                    assert observation["unreconciled_attempts"] == 0
                    health = [row for row in observation["windows"] if row["kind"] == "health"]
                    assert len(health) == 2 and all(row["responses"] == PROBE_COUNT for row in health)
                    orders = [row for row in observation["windows"] if row["kind"] == "orders"]
                    assert [(row["provider"], row["phase"], row["responses"]) for row in sorted(
                        orders, key=lambda row: ("before", "after_cutover", "after_failback").index(row["phase"])
                    )] == [(providers[0], "before", 2), (providers[1], "after_cutover", 2),
                           (providers[0], "after_failback", 1)]
                    save(output / (direction + "-monitoring.json"), observation)
            report["passed"] = True
        finally:
            save(output / (direction + ".json"), report)
        print(f"{direction}: {len(report['steps'])} effects, {len(report['http_checks'])} HTTP checks")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
