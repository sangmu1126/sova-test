"""Opt-in loss of a disposable PostgreSQL primary with a real synchronous standby."""

import hashlib
import json
import os
import secrets
import subprocess
import time
from uuid import uuid4

import pytest

from sova.qualification.order_schema import SCHEMA

pytestmark = pytest.mark.skipif(
    os.environ.get("SOVA_TEST_SYNC_FAILOVER") != "1",
    reason="Opt in to isolated local PostgreSQL synchronous failover",
)


def test_a_synchronous_standby_preserves_acknowledged_orders_after_primary_loss(tmp_path):
    tmp_path.chmod(0o700)
    prefix = "sova-sync-" + uuid4().hex[:10]
    primary, standby, network = (prefix + "-" + resource for resource in ("primary", "standby", "net"))
    labels = ("--label", f"io.sova.sync-trial={prefix}")
    primary_password = secrets.token_urlsafe(24)
    ca, key = tmp_path / "root.pem", tmp_path / "server.key"
    subprocess.run([
        "openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
        "-subj", "/CN=primary", "-addext", "subjectAltName=DNS:primary",
        "-keyout", key, "-out", ca,
    ], check=True, capture_output=True, timeout=10)
    key.chmod(0o600)
    (tmp_path / "hba.conf").write_text(
        "local all all trust\nhostssl replication trial_replicator all scram-sha-256\n"
    )
    password = tmp_path / "replicate.pass"
    password.touch(mode=0o600)
    password.write_text(f"primary:5432:replication:trial_replicator:{primary_password}\n")

    def docker(*args, stdin=None, check=True, timeout=30):
        call = subprocess.run(
            ["docker", "--context", "desktop-linux", *args], text=True, capture_output=True,
            timeout=timeout, input=stdin,
        )
        if check:
            assert call.returncode == 0, (args[:2], call.stderr[-2000:])
        return call

    def pg(node, statement):
        return docker("exec", "-u", "postgres", "-i", node, "psql", "-XAtq",
                      "-v", "ON_ERROR_STOP=1", stdin=statement).stdout.strip()

    def wait_for(probe, timeout=30):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if probe():
                return
            time.sleep(.2)
        pytest.fail("Disposable PostgreSQL replication did not reach its required state")

    def ready(node):
        address = ("-h", "127.0.0.1") if node == primary else ()
        return docker("exec", "-u", "postgres", node, "pg_isready", *address,
                      check=False).returncode == 0

    def owns(node):
        return docker("inspect", "--format", '{{index .Config.Labels "io.sova.sync-trial"}}',
                      node, check=False).stdout.strip() == prefix

    start = (
        "install -d -m 0755 /trial; "
        "install -o postgres -g postgres -m 0600 /fixture/server.key /trial/server.key; "
        "install -m 0644 /fixture/root.pem /trial/root.pem; "
        "install -m 0644 /fixture/hba.conf /trial/hba.conf; "
        "exec docker-entrypoint.sh postgres -c listen_addresses='*' -c ssl=on "
        "-c ssl_cert_file=/trial/root.pem -c ssl_key_file=/trial/server.key "
        "-c hba_file=/trial/hba.conf -c wal_level=replica"
    )
    replica = (
        "install -d -m 0755 /trial; install -m 0644 /fixture/root.pem /trial/root.pem; "
        "install -o postgres -g postgres -m 0600 /fixture/replicate.pass /trial/replicate.pass; "
        "install -d -o postgres -g postgres -m 0700 /var/lib/postgresql/data; "
        "gosu postgres pg_basebackup -D /var/lib/postgresql/data -X stream -R "
        "-d 'host=primary user=trial_replicator application_name=trial_standby "
        "sslmode=verify-full sslrootcert=/trial/root.pem passfile=/trial/replicate.pass connect_timeout=5'; "
        "exec gosu postgres postgres -c listen_addresses='' -c synchronous_standby_names='' "
        "-c wal_receiver_status_interval=1s"
    )
    mount = ("--mount", f"type=bind,src={tmp_path},dst=/fixture,readonly")
    try:
        docker("network", "create", "--internal", *labels, network)
        docker("run", "-d", "--pull", "never", "--name", primary, "--network", network,
               "--network-alias", "primary", *labels, *mount, "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
               "--entrypoint", "sh", "postgres:17", "-ec", start)
        wait_for(lambda: ready(primary))
        pg(primary, f"CREATE ROLE trial_replicator LOGIN REPLICATION PASSWORD '{primary_password}';\n"
           + SCHEMA)
        docker("run", "-d", "--pull", "never", "--name", standby, "--network", network,
               *labels, *mount, "--entrypoint", "sh", "postgres:17", "-ec", replica)
        wait_for(lambda: ready(standby), timeout=60)
        first = pg(primary, "SELECT system_identifier FROM pg_control_system();")
        assert pg(standby, "SELECT system_identifier FROM pg_control_system();") == first
        assert pg(standby, "SELECT pg_is_in_recovery();") == "t"
        pg(primary, "ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (trial_standby)';\n"
           "SELECT pg_reload_conf();")
        wait_for(lambda: pg(primary, """
            SELECT r.sync_state, s.ssl FROM pg_stat_replication r JOIN pg_stat_ssl s USING (pid)
            WHERE r.application_name = 'trial_standby';
        """) == "sync|t")

        commands = ["SET synchronous_commit = remote_apply;", "SET statement_timeout = '12s';"]
        for order in range(1, 33):
            commands.extend((
                "BEGIN;",
                f"INSERT INTO orders VALUES ({order}, 'failover', 'order-{order}', 12.34);",
                f"INSERT INTO work_items VALUES ({order}, {order}, 'done');",
                f"INSERT INTO idempotency_results VALUES ('failover', 'order-{order}', 'confirmed');",
                "COMMIT;",
                f"SELECT {order};",
            ))
        acknowledged = [int(row) for row in pg(primary, "\n".join(commands)).splitlines()]
        assert acknowledged == list(range(1, 33))
        watermark = pg(primary, "SELECT pg_current_wal_flush_lsn();")
        parts = watermark.split("/")
        assert len(parts) == 2 and all(value and set(value) <= set("0123456789ABCDEF") for value in parts)
        receipt_sql = """
            SELECT o.id FROM orders o JOIN work_items w ON w.order_id=o.id
            JOIN idempotency_results i USING(customer, idempotency_key)
            WHERE w.state='done' AND i.result='confirmed' ORDER BY o.id;
        """
        assert [int(row) for row in pg(standby, receipt_sql).splitlines()] == acknowledged
        wait_for(lambda: pg(standby, f"SELECT pg_last_wal_replay_lsn() >= '{watermark}'::pg_lsn;") == "t")

        assert owns(primary) and owns(standby)
        instance = docker("inspect", "--format", "{{.Id}}", primary).stdout.strip()
        started = time.monotonic()
        # Removal prevents the old test node from being restarted. Disposing of
        # a different process or accepting a failed status query is forbidden.
        docker("rm", "-f", "-v", instance)
        inventory = docker("ps", "-a", "--no-trunc", "--filter", f"label=io.sova.sync-trial={prefix}",
                           "--format", "{{.ID}}").stdout.splitlines()
        assert instance not in inventory and owns(standby)
        assert pg(standby, f"""SELECT (SELECT system_identifier::text FROM pg_control_system()) = '{first}'
                        AND pg_is_in_recovery() AND pg_last_wal_replay_lsn() >= '{watermark}'::pg_lsn;""") == "t"
        assert pg(standby, "SELECT pg_promote(wait => true, wait_seconds => 15);") == "t"
        assert pg(standby, "SELECT pg_is_in_recovery();") == "f"
        final = [int(row) for row in pg(standby, receipt_sql).splitlines()]
        assert final == acknowledged
        assert pg(standby, "INSERT INTO orders VALUES (100, 'failover', 'new-after-loss', 1) RETURNING id;") == "100"
        recovery_seconds = round(time.monotonic() - started, 3)
        assert recovery_seconds <= 30
        print(json.dumps({"acknowledged": len(acknowledged), "preserved": len(final),
                          "duplicate": len(final) - len(set(final)), "second_writer": False,
                          "rto_seconds": recovery_seconds, "observed_keyset_digest": hashlib.sha256(
                              ",".join(map(str, final)).encode("ascii")).hexdigest()}))
    finally:
        for resource in (standby, primary):
            if owns(resource):
                docker("rm", "-f", "-v", resource)
        owned_networks = docker("network", "ls", "--filter", f"label=io.sova.sync-trial={prefix}",
                                "--format", "{{.Name}}").stdout.splitlines()
        if network in owned_networks:
            docker("network", "rm", network)
        assert not docker("ps", "-a", "--filter", f"label=io.sova.sync-trial={prefix}",
                          "--format", "{{.ID}}").stdout.strip()
