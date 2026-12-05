"""Opt-in EC2 host loss with a synchronous PostgreSQL standby in the Linux VM."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import time
from uuid import uuid4

import httpx
import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
import pytest

from postgres_business import Route
from qualification_orders import application, serve
from qualification_postgres import certificates

DIR = os.environ.get("SOVA_TEST_AWS_PG_FAILOVER_ARTIFACTS")
pytestmark = [pytest.mark.aws_live, pytest.mark.skipif(not DIR, reason="Personal EC2 failover is opt-in")]
ROLE = "sova_trial_replica"
APP = "sova_trial_standby"


def test_distinct_host_failover_preserves_remote_apply_transactions(tmp_path):
    from aws_direct_trial import AWSPeer, wait_for
    from aws_native_trial import aws_order_source

    prefix = "sova-cross-host-" + uuid4().hex[:12]
    root = Path(DIR).absolute()
    tmp_path.chmod(0o700)
    mount = ("--mount", f"type=bind,src={tmp_path},dst=/fixture,readonly")
    labels = ("--label", f"io.sova.cross-host-trial={prefix}")
    credential = tmp_path / "replication.pass"
    replica_password = secrets.token_urlsafe(32)
    tls = tmp_path / "source-ca.pem"
    (tmp_path / "local.conf").write_text("""listen_addresses = '0.0.0.0'
ssl = on
ssl_cert_file = '/trial/target.pem'
ssl_key_file = '/trial/target.key'
synchronous_standby_names = ''
""")
    (tmp_path / "local-hba.conf").write_text("""local all postgres peer
hostssl source_orders orders_user 0.0.0.0/0 scram-sha-256
""")
    http_tls = tmp_path / "https"
    http_tls.mkdir(mode=0o700)
    certificates(http_tls)

    def docker(*args, stdin=None, check=True, timeout=60):
        proc = subprocess.run(["docker", "--context", "desktop-linux", *args], input=stdin,
                              text=True, capture_output=True, timeout=timeout)
        if check:
            assert proc.returncode == 0, f"Isolated Docker operation failed: {args[:2]}"
        return proc

    def standby(statement, *, database="source_orders"):
        return docker("exec", "-i", "-u", "postgres", prefix, "psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
                      "-d", database, stdin=statement).stdout.strip()

    def owned_containers():
        return docker("ps", "-a", "--filter", f"label=io.sova.cross-host-trial={prefix}",
                      "--format", "{{.Names}}").stdout.splitlines()

    bootstrap = """install -d -m 0755 /trial
install -m 0644 /fixture/source-ca.pem /trial/source-ca.pem
install -o postgres -g postgres -m 0600 /fixture/replication.pass /trial/replication.pass
install -m 0644 /fixture/local.conf /trial/local.conf
install -m 0644 /fixture/local-hba.conf /trial/local-hba.conf
install -m 0644 /fixture/target.pem /trial/target.pem
install -o postgres -g postgres -m 0600 /fixture/target.key /trial/target.key
install -d -o postgres -g postgres -m 0700 /var/lib/postgresql/data
install -d -o postgres -g postgres -m 0775 /var/run/postgresql
ip=$(getent ahostsv4 host.docker.internal | awk 'NR == 1 { print $1 }')
test -n "$ip"
# Fetch the retained WAL over the backup connection. Streaming starts after the standby boots.
gosu postgres pg_basebackup -D /var/lib/postgresql/data -X fetch -R --checkpoint=fast --no-password --progress \
  -d "host=$1 hostaddr=$ip port=$2 user=sova_trial_replica application_name=sova_trial_standby sslmode=verify-full sslrootcert=/trial/source-ca.pem passfile=/trial/replication.pass connect_timeout=10"
exec gosu postgres postgres -D /var/lib/postgresql/data -c config_file=/trial/local.conf \
  -c hba_file=/trial/local-hba.conf -c wal_receiver_status_interval=1s
"""
    try:
        with ExitStack() as stack:
            token = secrets.token_urlsafe(40)
            source, record = stack.enter_context(aws_order_source(root, run=prefix, tenant="personal", token=token,
                                                                  allow_temporary_role=True, replication_trial=True))
            cloud = AWSPeer(root, record["run_id"], "default")
            peer, = cloud.instances()
            instance = record["instance"]
            assert peer["InstanceId"] == instance and peer["State"]["Name"] == "running"
            hostname = source.certs["source", "db"][0]
            port = source.ports["source", "db"]
            target_host, target_cert, target_key = source.certs["target", "db"]
            (tmp_path / "target.pem").write_bytes(target_cert)
            with os.fdopen(os.open(tmp_path / "target.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
                file.write(target_key)
            tls.write_bytes(source.ca_pem)
            with os.fdopen(os.open(credential, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                file.write(f"{hostname}:{port}:replication:{ROLE}:{replica_password}\n")
            with psycopg.connect(source.cli_dsn("source", "source_orders"), autocommit=True) as primary:
                assert primary.execute("SHOW server_version_num").fetchone()[0].startswith("17")
                primary.execute(sql.SQL("CREATE ROLE {} LOGIN REPLICATION PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE").format(
                    sql.Identifier(ROLE), sql.Literal(replica_password),
                ))
                docker("run", "-d", "--pull", "never", "--name", prefix, *labels, *mount,
                       "--publish", "127.0.0.1::5432",
                       "--entrypoint", "sh", "postgres:17", "-ec", bootstrap, "--", hostname, str(port))
                def standby_ready():
                    state = docker("inspect", "--format", "{{.State.Status}}", prefix).stdout.strip()
                    if state != "running":
                        raise RuntimeError("Owned standby stopped during initialization")
                    return docker("exec", "-u", "postgres", prefix, "pg_isready", check=False).returncode == 0

                try:
                    wait_for(standby_ready, bool, seconds=180)
                except (RuntimeError, AssertionError):
                    if owned_containers() == [prefix]:
                        log = docker("logs", "--tail", "20", prefix, check=False)
                        with os.fdopen(os.open(root / "standby-startup.log", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
                            f.write(log.stdout + log.stderr)
                    raise
                system_id = primary.execute("SELECT system_identifier::text FROM pg_control_system()").fetchone()[0]
                assert standby("SELECT system_identifier::text FROM pg_control_system()") == system_id
                assert standby("SELECT pg_is_in_recovery()") == "t"
                primary.execute("ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (sova_trial_standby)'")
                primary.execute("SELECT pg_reload_conf()")
                wait_for(lambda: primary.execute("""
                    SELECT r.sync_state,s.ssl FROM pg_stat_replication r JOIN pg_stat_ssl s USING (pid)
                    WHERE r.application_name=%s
                """, (APP,)).fetchall(), lambda rows: rows == [("sync", True)], seconds=30)
                primary.execute("ALTER ROLE orders_user IN DATABASE source_orders SET synchronous_commit = 'remote_apply'")
                port_mapping = docker("port", prefix, "5432/tcp").stdout.strip()
                assert re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", port_mapping)
                target_dsn = make_conninfo(source.cli_dsn("source", "source_orders", source.app),
                                           host=target_host, port=port_mapping.split(":")[1], connect_timeout=2)
                source_dsn = make_conninfo(source.cli_dsn("source", "source_orders", source.app), connect_timeout=2)
                route = Route("source")
                database_dsns = {"source": source_dsn, "target": target_dsn}

                def connect_as(side, role):
                    assert role == source.app
                    return psycopg.connect(database_dsns[side], target_session_attrs="read-write")

                with connect_as("source", source.app) as writer:
                    assert writer.execute("SHOW synchronous_commit").fetchone() == ("remote_apply",)
                with psycopg.connect(target_dsn) as reader:
                    assert reader.execute("SELECT pg_is_in_recovery(), ssl FROM pg_stat_ssl "
                                          "WHERE pid=pg_backend_pid()").fetchone() == (True, True)
                with pytest.raises(psycopg.OperationalError):
                    connect_as("target", source.app)
                app = application({"app": source.app, "connect_as": connect_as}, route,
                                  {"tenant_id": "personal", "run_id": prefix}, token)
                origin = stack.enter_context(serve(app, certificate=http_tls / "server/server.pem",
                                                   key=http_tls / "server/server-key.pem"))
                client = stack.enter_context(httpx.Client(base_url=origin, trust_env=False, timeout=5,
                    verify=ssl.create_default_context(cafile=str(http_tls / "ca.pem")),
                    headers={"authorization": "Bearer " + token, "x-qualification-tenant": "personal",
                             "x-qualification-run": prefix}))

                def submit(number):
                    return client.post("/orders", headers={"idempotency-key": f"trial-{number}"},
                                       json={"customer": "cloud-failover", "amount": "12.34"})

                receipts = []
                for n in range(1, 33):
                    response = submit(n)
                    assert response.status_code == 200
                    body = response.json()
                    assert body == {"order_id": n, "customer": "cloud-failover", "idempotency_key": f"trial-{n}",
                                    "amount": "12.34", "result": "confirmed"}
                    receipts.append(body)
                completed = [body["order_id"] for body in receipts]
                watermark = primary.execute("SELECT pg_current_wal_flush_lsn()::text").fetchone()[0]
                assert re.fullmatch(r"[0-9A-F]+/[0-9A-F]+", watermark)
            matching = """SELECT o.id FROM orders o JOIN work_items w ON w.order_id=o.id
                JOIN idempotency_results i USING(customer, idempotency_key)
                WHERE w.state='done' AND i.result='confirmed' ORDER BY o.id"""
            assert [int(row) for row in standby(matching).splitlines()] == completed
            assert standby(f"SELECT pg_last_wal_replay_lsn() >= '{watermark}'::pg_lsn") == "t"
            confirmed, = cloud.instances()
            assert confirmed["InstanceId"] == instance and confirmed["State"]["Name"] == "running"
            assert owned_containers() == [prefix]
            started = time.monotonic()
            cloud.ec2.terminate_instances(InstanceIds=[instance])

            def host_state():
                group, = cloud.ec2.describe_instances(InstanceIds=[instance])["Reservations"]
                live, = group["Instances"]
                assert live["InstanceId"] == instance
                return live["State"]["Name"]

            wait_for(host_state, lambda state: state == "terminated", seconds=150)
            fenced = time.monotonic()
            assert submit(33).status_code == 503
            rejected = time.monotonic()
            assert standby("SELECT pg_is_in_recovery()") == "t"
            assert standby("SELECT pg_promote(wait => true, wait_seconds => 15)") == "t"
            assert standby("SELECT pg_is_in_recovery()") == "f"
            observed = [int(row) for row in standby(matching).splitlines()]
            assert observed == completed
            route.set("target")
            first_read = client.get("/orders", params={"customer": "cloud-failover", "idempotency_key": "trial-1"})
            assert first_read.status_code == 200 and first_read.json() == receipts[0]
            read_seconds = round(time.monotonic() - started, 3)
            recovered = submit(33)
            assert recovered.status_code == 200
            recovered_order = recovered.json()
            new_id = recovered_order["order_id"]
            # PostgreSQL can replay a sequence value ahead of its last issued ID.
            assert type(new_id) is int and new_id > max(completed)
            assert recovered_order == {"order_id": new_id, "customer": "cloud-failover", "idempotency_key": "trial-33",
                                       "amount": "12.34", "result": "confirmed"}
            new_write_seconds = round(time.monotonic() - started, 3)
            repeated = submit(33)
            assert repeated.status_code == 200 and repeated.json() == recovered_order
            assert [int(row) for row in standby(matching).splitlines()] == completed + [new_id]
            record["failover"] = {"aws_primary_host_terminated": True, "physical_replication_tls": True,
                                  "synchronous_commit": "remote_apply", "acknowledged_orders": len(completed),
                                  "preserved_orders": len(observed), "new_https_write": True,
                                  "same_app_origin": True, "client_replayed_key_once": True,
                                  "http_503_before_promotion_seconds": round(rejected - started, 3),
                                  "fencing_seconds": round(fenced - started, 3),
                                  "existing_https_read_seconds": read_seconds,
                                  "new_https_write_seconds": new_write_seconds}
            print(json.dumps(record["failover"], sort_keys=True), flush=True)
    finally:
        if owned_containers() == [prefix]:
            docker("rm", "-f", "-v", prefix)
        credential.unlink(missing_ok=True)
        assert not owned_containers()
