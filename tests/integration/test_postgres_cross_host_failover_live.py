"""Opt-in EC2 host loss with a synchronous PostgreSQL standby in the Linux VM."""

import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
from uuid import uuid4

import psycopg
from psycopg import sql
import pytest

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
    (tmp_path / "local.conf").write_text("listen_addresses = ''\nssl = off\nsynchronous_standby_names = ''\n")
    (tmp_path / "local-hba.conf").write_text("local all postgres peer\n")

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
        with aws_order_source(root, run=prefix, tenant="personal", token=secrets.token_urlsafe(40),
                              allow_temporary_role=True, replication_trial=True) as (source, record):
            cloud = AWSPeer(root, record["run_id"], "default")
            peer, = cloud.instances()
            instance = record["instance"]
            assert peer["InstanceId"] == instance and peer["State"]["Name"] == "running"
            hostname = source.certs["source", "db"][0]
            port = source.ports["source", "db"]
            tls.write_bytes(source.ca_pem)
            with os.fdopen(os.open(credential, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                file.write(f"{hostname}:{port}:replication:{ROLE}:{replica_password}\n")
            with psycopg.connect(source.cli_dsn("source", "source_orders"), autocommit=True) as primary:
                assert primary.execute("SHOW server_version_num").fetchone()[0].startswith("17")
                primary.execute(sql.SQL("CREATE ROLE {} LOGIN REPLICATION PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE").format(
                    sql.Identifier(ROLE), sql.Literal(replica_password),
                ))
                docker("run", "-d", "--pull", "never", "--name", prefix, *labels, *mount,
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
                primary.execute("SET synchronous_commit = 'remote_apply'")
                completed = []
                for n in range(1, 33):
                    with primary.transaction():
                        primary.execute("INSERT INTO orders VALUES (%s, 'cloud-failover', %s, 12.34)", (n, f"trial-{n}"))
                        primary.execute("INSERT INTO work_items VALUES (%s,%s,'done')", (n, n))
                        primary.execute("INSERT INTO idempotency_results VALUES ('cloud-failover',%s,'confirmed')", (f"trial-{n}",))
                    completed.append(n)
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
            assert standby("SELECT pg_is_in_recovery()") == "t"
            assert standby("SELECT pg_promote(wait => true, wait_seconds => 15)") == "t"
            assert standby("SELECT pg_is_in_recovery()") == "f"
            observed = [int(row) for row in standby(matching).splitlines()]
            assert observed == completed
            assert standby("SET ROLE orders_user; INSERT INTO orders VALUES (100, 'cloud-failover', 'after-loss', 1) RETURNING id;") == "100"
            record["failover"] = {"aws_primary_host_terminated": True, "physical_replication_tls": True,
                                  "synchronous_commit": "remote_apply", "acknowledged_orders": len(completed),
                                  "preserved_orders": len(observed), "new_sql_write": True,
                                  "fencing_seconds": round(fenced - started, 3),
                                  "new_write_seconds": round(time.monotonic() - started, 3)}
            print(json.dumps(record["failover"], sort_keys=True), flush=True)
    finally:
        if owned_containers() == [prefix]:
            docker("rm", "-f", "-v", prefix)
        credential.unlink(missing_ok=True)
        assert not owned_containers()
