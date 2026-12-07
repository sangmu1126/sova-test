"""Qualify the independent intake through three native, fixture-owned TLS PostgreSQL servers."""

from argparse import ArgumentParser
from contextlib import ExitStack
from importlib.metadata import Distribution, version
from datetime import UTC, datetime
from hashlib import file_digest, sha256
import json
import os
import platform
import re
from pathlib import Path
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import psycopg
from psycopg.conninfo import make_conninfo

from qualification_postgres import ClockWatch, INTAKE_LOAD_PROFILES, certificates

repo = Path(__file__).resolve().parents[1]


def checked_inputs(args):
    binaries = args.postgres_bin.resolve(strict=True)
    expected = (("postgres", args.postgres_sha256), ("initdb", args.initdb_sha256))
    for name, fingerprint in expected:
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ValueError("Exact PostgreSQL and initdb binary digests required")
        with (binaries / name).open("rb") as executable:
            if file_digest(executable, "sha256").hexdigest() != fingerprint:
                raise ValueError(
                    f"Local {name} digest differs from the approved binary"
                )
    security = args.security_source.resolve(strict=True)
    pool = args.pool_source.resolve(strict=True) if args.pool_source else None
    pool_versions = (
        tuple(
            dist.version
            for dist in Distribution.discover(name="psycopg-pool", path=[str(pool)])
        )
        if pool
        else (version("psycopg-pool"),)
    )
    if not (security / "sova_security").is_dir() or pool_versions != ("3.3.3",):
        raise ValueError(
            "Pinned Sova security source and [intake-pool] dependencies required"
        )
    return binaries, security, pool


def start(root, side, stack, *, pg, output, env, stopped, transport_denials):
    directory = root / side
    directory.mkdir(mode=0o700)
    certificates(directory)
    conf = directory / "server/pg_hba.conf"
    conf.write_text(
        "local all all trust\nhostnossl all all 127.0.0.1/32 reject\n"
        "hostssl all all 127.0.0.1/32 trust clientcert=verify-ca\n"
    )
    data = directory / "pgdata"
    log = stack.enter_context((output / f"{side}-init.log").open("w"))
    subprocess.run(
        [
            str(pg / "initdb"),
            "-D",
            str(data),
            "-U",
            "postgres",
            "--no-locale",
            "--encoding=UTF8",
            "--auth-local=trust",
            "--auth-host=reject",
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
        env=env,
        check=True,
        timeout=45,
    )
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    label = "sova-persistence-test" if side == "control" else f"sova-intake-{side}"
    options = {
        "listen_addresses": "127.0.0.1",
        "port": str(port),
        "unix_socket_directories": str(directory),
        "cluster_name": label,
        "ssl": "on",
        "ssl_min_protocol_version": "TLSv1.2",
        "ssl_cert_file": str(directory / "server/server.pem"),
        "ssl_key_file": str(directory / "server/server-key.pem"),
        "ssl_ca_file": str(directory / "ca.pem"),
        "hba_file": str(conf),
        "wal_level": "logical",
        "max_prepared_transactions": "10",
        "shared_buffers": "48MB",
        "max_connections": "28",
    }
    cmd = [str(pg / "postgres"), "-D", str(data)]
    for key, value in options.items():
        cmd.extend(("-c", f"{key}={value}"))
    log = stack.enter_context((output / f"{side}-database.log").open("w"))
    proc = subprocess.Popen(
        cmd, stdout=log, stderr=subprocess.STDOUT, env=env, stdin=subprocess.DEVNULL
    )

    def stop():
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(5)
        stopped[side] = proc.poll() is not None

    stack.callback(stop)
    params = dict(
        host="localhost",
        hostaddr="127.0.0.1",
        port=port,
        user="postgres",
        dbname="postgres",
        sslmode="verify-full",
        connect_timeout=2,
        sslrootcert=str(directory / "ca.pem"),
        sslcert=str(directory / "client.pem"),
        sslkey=str(directory / "client-key.pem"),
    )
    deadline = monotonic() + 25
    while proc.poll() is None:
        try:
            with psycopg.connect(make_conninfo(**params), autocommit=True) as admin:
                assert admin.execute(
                    "SELECT current_setting('cluster_name'), ssl FROM pg_stat_ssl "
                    "WHERE pid=pg_backend_pid()"
                ).fetchone() == (label, True)
                assert admin.execute("SELECT current_setting('fsync')").fetchone() == (
                    "on",
                )
                if side == "control":
                    admin.execute("CREATE DATABASE sova_test")
                    params["dbname"] = "sova_test"
                break
        except psycopg.OperationalError:
            if monotonic() >= deadline:
                raise
            sleep(0.15)
    else:
        raise RuntimeError("Owned PostgreSQL did not start")
    dsn = make_conninfo(**params)
    try:
        with psycopg.connect(dsn, sslcert="", sslkey=""):
            raise RuntimeError("Unregistered client passed mTLS")
    except psycopg.OperationalError:
        transport_denials[side] = True
    return dsn


# The workload spawns dispatcher and client processes. Terminate the test's
# private process group on timeout or interruption before stopping its DBs.
def run_test(command, env, log):
    with subprocess.Popen(
        command,
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    ) as proc:
        try:
            return proc.wait(timeout=270)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5)


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-bin", type=Path, required=True)
    parser.add_argument("--postgres-sha256", required=True)
    parser.add_argument("--initdb-sha256", required=True)
    parser.add_argument("--security-source", type=Path, required=True)
    parser.add_argument(
        "--pool-source",
        type=Path,
        help="Exact locked pool package directory, if installed separately",
    )
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--profile", choices=("moderate", "high"), default="high")
    parser.add_argument("--split-status-pool", action="store_true",
                        help="Reserve four admission and four status connections instead of sharing eight")
    parser.add_argument("--parallel-intake-clients", action="store_true",
                        help="Split the same arrival schedule between two process-local event loops")
    args = parser.parse_args(argv)
    pg, security_source, pool_source = checked_inputs(args)
    output = args.artifacts.resolve()
    output.mkdir(mode=0o700)
    os.umask(0o077)
    env = {
        key: value
        for key, value in os.environ.items()
        if key in ("PATH", "HOME", "LANG", "LC_ALL")
    }
    env["PATH"] = str(pg) + ":" + env.get("PATH", "/usr/bin:/bin")
    stopped, transport_denials = {}, {}
    report = {
        "runtime": "three independent PostgreSQL processes sharing one host",
        "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
        "architecture": platform.machine(),
        "host_os": platform.system(),
        "split_status_pool": args.split_status_pool,
        "parallel_intake_clients": args.parallel_intake_clients,
        "cloud_resources_created": False,
        "qualification_issued": False,
        "started_at": datetime.now(UTC).isoformat(),
        "postgres_binary_sha256": args.postgres_sha256,
        "initdb_binary_sha256": args.initdb_sha256,
        "postgres_version": subprocess.check_output(
            [str(pg / "postgres"), "--version"], text=True, env=env
        ).strip(),
        "stopped": stopped,
        "missing_client_certificate_denied": transport_denials,
    }
    sources = [repo / "tests" / path for path in (
        "qualification_native_postgres.py", "qualification_postgres.py", "qualification_source_integrity.py",
        "integration/test_order_intake.py", "qualification_intake_client.py", "handoff_drive.py",
    )]
    sources.extend(sorted(path for path in (repo / "src/sova").rglob("*") if path.suffix in {".py", ".sql"}))
    report["sources_sha256"] = {
        str(path.relative_to(repo)): sha256(path.read_bytes()).hexdigest() for path in sources
    }

    def interrupt(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, interrupt)
    try:
        with (
            TemporaryDirectory(prefix="sova-qualification-pg-", dir="/tmp") as temp,
            ExitStack() as stack,
        ):
            root = Path(temp)
            servers = {
                side: start(
                    root,
                    side,
                    stack,
                    pg=pg,
                    output=output,
                    env=env,
                    stopped=stopped,
                    transport_denials=transport_denials,
                )
                for side in ("control", "source", "target")
            }
            local = env | {
                "AWS_EC2_METADATA_DISABLED": "true",
                "PYTHONPATH": os.pathsep.join(
                    map(
                        str,
                        (
                            repo / "src",
                            security_source,
                            *((pool_source,) if pool_source else ()),
                        ),
                    )
                ),
                "SOVA_TEST_POSTGRES_DSN": servers["control"],
                "SOVA_TEST_ORDER_INDEPENDENT_SOURCE_DSN": servers["source"],
                "SOVA_TEST_ORDER_INDEPENDENT_TARGET_DSN": servers["target"],
                "SOVA_TEST_POSTGRES_REPLICATION_CONNINFO": servers["source"],
                "SOVA_TEST_QUALIFICATION_ARTIFACTS": str(output),
                "SOVA_TEST_INDEPENDENT_DISPATCHERS": "1",
                "SOVA_TEST_INTAKE_ADMIN_POOL": "1",
                "SOVA_TEST_INTAKE_CONTROL_POOL": "1",
                "SOVA_TEST_CONTROL_POOL_PINNED": "1",
                "SOVA_TEST_INTAKE_STORE_POOL": "1",
                "SOVA_TEST_SPLIT_STATUS_POOL": "1" if args.split_status_pool else "0",
                "SOVA_TEST_INDEPENDENT_INTAKE_CLIENT": "1",
                "SOVA_TEST_PARALLEL_INTAKE_CLIENTS": "1" if args.parallel_intake_clients else "0",
                "SOVA_TEST_INTAKE_LOAD_PROFILE": args.profile,
            }
            monitor = ClockWatch(servers["control"])
            monitor.start()
            try:
                with (output / "pytest.log").open("w") as log:
                    test = [
                        sys.executable,
                        "-m",
                        "pytest",
                        "-q",
                        "--tb=short",
                        "-p",
                        "no:cacheprovider",
                        "tests/integration/test_order_intake.py",
                        "-k",
                        "logical-independent-servers or status_pool_saturation",
                        "--junitxml=" + str(output / "results.xml"),
                    ]
                    report["pytest_exit_code"] = run_test(test, local, log)
            finally:
                report["clock_checks"] = monitor.stop()
        report["database_files_removed"] = not root.exists()
        result = output / "durable-order-independent-arrivals.json"
        if result.is_file():
            raw = result.read_bytes()
            proof = json.loads(raw)
            count, _ = INTAKE_LOAD_PROFILES[args.profile]
            report["business_report_sha256"] = sha256(raw).hexdigest()
            report["met_example_budgets"] = bool(
                report["pytest_exit_code"] == 0
                and report["clock_checks"]["passed"]
                and report["database_files_removed"]
                and all(stopped.values())
                and len(stopped) == 3
                and proof["client_processes"] == (2 if args.parallel_intake_clients else 1)
                and proof["offered_schedule_met"]
                and proof["first_attempt_accepted"] == proof["confirmed"] == count
                and proof["matching_receipt_ids"]
                and proof["matching_committed_amounts"]
                and proof["accepted_while_old_writer_fenced"]
                and proof["example_contract"]["write_pause_budget_met"]
                and proof["example_contract"]["all_client_completions_within_budget"]
            )
    finally:
        from qualification_source_integrity import changed_sources

        changes = changed_sources(repo, report["sources_sha256"])
        report["source_changes_detected"] = changes
        if changes:
            report["met_example_budgets"] = False
        (output / "run.json").write_text(json.dumps(report, indent=2) + "\n")
    return 0 if report.get("met_example_budgets") else 1


if __name__ == "__main__":
    os.chdir(repo)
    raise SystemExit(main())
