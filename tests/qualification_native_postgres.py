"""Run selected Sova qualification suites against fixture-owned native TLS PostgreSQL."""

from argparse import ArgumentParser
from contextlib import ExitStack
from importlib.metadata import Distribution, version
from datetime import UTC, datetime
from hashlib import file_digest, sha256
import json
import os
import platform
import re
import shlex
from pathlib import Path
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from uuid import uuid4
from xml.etree.ElementTree import ParseError, parse

import psycopg
from psycopg.conninfo import make_conninfo

from qualification_postgres import ClockWatch, INTAKE_LOAD_PROFILES, certificates, remove_owned_workspace_identity
from qualification_source_integrity import changed_sources, record_sources

repo = Path(__file__).resolve().parents[1]
CORE_TESTS = (
    "tests/integration/test_postgres_handoff_execution.py",
    "tests/integration/test_postgres_migration_programs.py",
    "tests/integration/test_migration_phase_runner.py",
    "tests/integration/test_postgres_security_patch.py",
    "tests/integration/test_workload_telemetry_postgres.py",
    "tests/integration/test_postgres_platform_sessions.py",
    "tests/integration/test_hosted_ai_text.py",
    "tests/unit/test_operational_reads.py",
    "tests/unit/test_prometheus_samples.py",
)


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
    label, database = {
        "control": ("sova-persistence-test", "sova_test"),
        "consultation-target": ("sova-persistence-target-test", "sova_target_test"),
    }.get(side, (f"sova-intake-{side}", None))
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
                if database is not None:
                    admin.execute(psycopg.sql.SQL("CREATE DATABASE {}").format(psycopg.sql.Identifier(database)))
                    params["dbname"] = database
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
def run_test(command, env, log, *, timeout):
    with subprocess.Popen(
        command,
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    ) as proc:
        try:
            return proc.wait(timeout=timeout)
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
    parser.add_argument("--suite",
                        choices=("intake", "intake-status", "authority", "journey", "history", "ai-upgrade", "ai-model",
                                 "core", "scanned-runtime", "platform-sessions", "platform-exit", "recovery",
                                 "alert-delivery", "independence", "attachment-rotation", "ai-transport",
                                 "consultation", "consultation-transition", "program", "collector"),
                        default="intake")
    parser.add_argument("--split-status-pool", action="store_true",
                        help="Reserve four admission and four status connections instead of sharing eight")
    parser.add_argument("--batch-intake-status", action="store_true",
                        help="Collect pending confirmations through the bounded status endpoint")
    parser.add_argument("--prewarm-intake-writers", action="store_true",
                        help="Measure established HTTPS writers after a health read on each test client")
    clients = parser.add_mutually_exclusive_group()
    clients.add_argument("--parallel-intake-clients", action="store_true",
                         help="Split the same arrival schedule between two process-local event loops")
    clients.add_argument("--intake-clients", type=int, choices=(1, 2, 4),
                         help="Split the same arrival schedule without increasing total HTTP connections")
    parser.add_argument("--journey-case", choices=("complete", "unknown", "failback"))
    parser.add_argument("--browser-tools", type=Path)
    parser.add_argument("--browser-executable", type=Path)
    parser.add_argument("--browser-node", type=Path)
    parser.add_argument("--scanner-runtime", type=Path)
    parser.add_argument("--scanner-tool", type=Path)
    parser.add_argument("--alert-runtime", type=Path)
    parser.add_argument("--local-model-config", type=Path)
    parser.add_argument("--openbao-sha256")
    args = parser.parse_args(argv)
    if args.prewarm_intake_writers and args.suite != "intake":
        parser.error("Writer prewarming applies only to the intake suite")
    intake_clients = args.intake_clients or (2 if args.parallel_intake_clients else 1)
    pg, security_source, pool_source = checked_inputs(args)
    suite_env, identity_owner, suite_timeout = {}, None, 270
    storage_ca = None
    if args.suite == "intake":
        tests = ("tests/integration/test_order_intake.py",)
        selector = ("logical-independent-servers or status_pool_saturation or pooled_intake_checks "
                    "or role_bound_durable_intake or status_batch or conflicting_role_defaults "
                    "or scope_policy_upgrade or preserves_the_case or http_accepts_while or restart_recovers")
    elif args.suite == "intake-status":
        tests, selector = ("tests/integration/test_order_intake.py",), "status_batch or scope_policy_upgrade or preserves_the_case"
    elif args.suite == "consultation":
        tests, selector = ("tests/integration/test_consultation_workload.py",
                           "tests/integration/test_consultation_management.py"), None
    elif args.suite == "platform-sessions":
        tests, selector = ("tests/integration/test_postgres_platform_sessions.py",
                           "tests/unit/test_platform_lockout.py"), None
    elif args.suite == "recovery":
        tests = ("tests/integration/test_postgres_physical_recovery_worker.py",
                 "tests/integration/test_physical_recovery_settlement.py", "tests/integration/test_recovery_status.py")
        selector, suite_timeout = None, 420
    elif args.suite == "independence":
        tests = (
            "tests/integration/test_postgres_handoff_execution.py",
            "tests/unit/test_exit_readiness.py",
            "tests/unit/test_handoff_readiness.py",
        )
        selector = None
    elif args.suite in ("attachment-rotation", "consultation-transition"):
        keys = ("SOVA_TEST_S3_ENDPOINTS", "SOVA_TEST_S3_ROOT", "SOVA_TEST_S3_WRITERS",
                "SOVA_TEST_OPENBAO_BINARY")
        suite_env = {key: os.environ.get(key, "") for key in keys}
        openbao = Path(suite_env["SOVA_TEST_OPENBAO_BINARY"])
        storage_endpoint = re.fullmatch(r"(https?)://127\.0\.0\.1:([0-9]{1,5})", suite_env[keys[0]])
        if (not all(suite_env.values()) or storage_endpoint is None
                or not 1 <= int(storage_endpoint[2]) <= 65535
                or not openbao.is_absolute() or not openbao.is_file()
                or not re.fullmatch(r"[a-f0-9]{64}", args.openbao_sha256 or "")):
            parser.error("Encrypted attachment tests require a run-owned loopback store and pinned native OpenBao")
        if storage_endpoint[1] == "https":
            storage_ca = Path(os.environ.get("SOVA_TEST_S3_CA_FILE", ""))
            if not storage_ca.is_absolute() or not storage_ca.is_file():
                parser.error("Direct HTTPS storage requires an absolute SOVA_TEST_S3_CA_FILE")
            suite_env["SOVA_TEST_S3_CA_FILE"] = str(storage_ca)
        with openbao.open("rb") as executable:
            if file_digest(executable, "sha256").hexdigest() != args.openbao_sha256:
                parser.error("OpenBao binary differs from the qualification pin")
        suite_env["SOVA_TEST_AGENT_MTLS"] = "1"
        if args.suite == "attachment-rotation":
            tests = ("tests/integration/test_onprem_object_encryption.py",)
            selector, suite_timeout = ("storage_credentials_rotate_without_restarting or "
                                       "consultation_attachment_api_remains_usable or "
                                       "consultation_http_uses_encrypted_destination or "
                                       "unauthorized_storage_principal_and_wrong_cert_hostname"), 420
            if storage_ca is None:
                selector += " or conditional_conflict_only_reads_the_existing_real_encrypted_attachment"
        else:
            tests, selector, suite_timeout = ("tests/integration/test_consultation_data_transition.py",), None, 420
    elif args.suite == "ai-transport":
        tests = ("tests/integration/test_hosted_ai_text.py", "tests/unit/test_ai_local_route.py")
        selector = ("not local_dispatch_reaches_the_registered_model_once "
                    "and not local_model_quality_for_synthetic_ticket_classification")
    elif args.suite in ("alert-delivery", "collector"):
        if (not args.alert_runtime or not args.alert_runtime.is_file()
                or os.environ.get("DOCKER_CONTEXT") != "desktop-linux"):
            parser.error("Observability qualification requires local Docker and exact runtime image registrations")
        bindings = json.loads(args.alert_runtime.read_text())
        if (type(bindings) is not dict or set(bindings) != {"prometheus", "alertmanager", "haproxy", "python", "collector"}
                or any(type(value) is not str or not re.fullmatch(r"(?:[a-z0-9./_-]+@)?sha256:[0-9a-f]{64}", value)
                       for value in bindings.values())):
            parser.error("Observability qualification requires all five pinned local image registrations")
        tests, suite_timeout = ("tests/integration/test_otel_collector_runtime.py",), 720
        suite_env = {"DOCKER_CONTEXT": "desktop-linux", "SOVA_TEST_COLLECTOR": "1"}
        if args.suite == "collector":
            selector = "test_real_collector_tls_auth_scope_and_minimal_projection"
            suite_env.update(SOVA_TEST_COLLECTOR_IMAGE=bindings["collector"],
                             SOVA_TEST_PROMETHEUS_IMAGE=bindings["prometheus"], SOVA_TEST_OTLP_POSTGRES="1")
        else:
            selector = "test_actual_database_login_failure_alerts or test_actual_attachment_unavailability_alerts"
            suite_env["SOVA_TEST_LOCAL_ALERT_RUNTIME"] = str(args.alert_runtime.resolve())
    elif args.suite == "platform-exit":
        tests, selector, suite_timeout = ("tests/integration/test_platform_exit.py",), None, 660
        keys = ("SOVA_TEST_KUBECONFIG", "SOVA_TEST_KUBE_CONTEXT", "SOVA_TEST_KEYCLOAK_URLS",
                "SOVA_TEST_KEYCLOAK_ADMIN", "SOVA_TEST_S3_ENDPOINTS", "SOVA_TEST_S3_ROOT",
                "SOVA_TEST_S3_WRITERS", "SOVA_TEST_S3_PLATFORM", "SOVA_TEST_PLATFORM_EXIT_APP_IMAGE")
        suite_env = {key: os.environ.get(key, "") for key in keys}
        local_context = re.fullmatch(r"kind-sova-exit-([a-f0-9]{12})", suite_env["SOVA_TEST_KUBE_CONTEXT"])
        local_url = r"http://127\.0\.0\.1:[0-9]{1,5}"
        if (not all(suite_env.values())
                or local_context is None
                or not Path(suite_env["SOVA_TEST_KUBECONFIG"]).is_file()
                or suite_env["SOVA_TEST_PLATFORM_EXIT_APP_IMAGE"] !=
                    "sova-qualification.local/platform-exit:" + local_context[1]
                or not re.fullmatch(f"{local_url},{local_url}", suite_env["SOVA_TEST_KEYCLOAK_URLS"])
                or not re.fullmatch(local_url, suite_env["SOVA_TEST_S3_ENDPOINTS"])):
            parser.error("Platform exit requires the run-owned local kind, Keycloak and storage settings")
        suite_env["SOVA_TEST_POSTGRES_EXEC"] = shlex.join((sys.executable, str(repo / "tests/qualification_pg_tools.py")))
        suite_env["SOVA_TEST_PLATFORM_EXIT_PLACEMENT_FIXTURE"] = "1"
    elif args.suite == "ai-upgrade":
        tests, selector = ("tests/integration/test_ai_dispatch_schema_upgrade.py",), None
    elif args.suite == "ai-model":
        if not args.local_model_config or not args.local_model_config.is_file():
            parser.error("AI model qualification requires an explicit local HTTPS test registration")
        tests, selector = ("tests/integration/test_hosted_ai_text.py",), "local_dispatch_reaches_the_registered_model_once"
        suite_env = {"SOVA_TEST_LOCAL_MODEL_CONFIG": str(args.local_model_config.resolve())}
    elif args.suite == "core":
        tests, selector, suite_timeout = CORE_TESTS, None, 480
    elif args.suite == "program":
        tests = ("tests/integration/test_native_program_observation.py", "tests/integration/test_service_worker.py")
        selector = "test_native_readiness or test_opted_in_worker_requires_current_and_causal_program_evidence"
        suite_timeout = 420
    elif args.suite == "scanned-runtime":
        if (not args.scanner_runtime or not args.scanner_runtime.is_dir() or not args.scanner_tool
                or not args.scanner_tool.is_file() or os.environ.get("DOCKER_CONTEXT") != "desktop-linux"):
            parser.error("Scanned runtime requires explicit local Docker, owned kind assets and a scanner binary")
        tests = ("tests/integration/test_postgres_security_patch.py",)
        selector, suite_timeout = "scanner_backed_kubernetes_remediation", 750
        suite_env = {"DOCKER_CONTEXT": "desktop-linux", "SOVA_TEST_CONTROL_POOL_PINNED": "1",
                     "SOVA_TEST_LOCAL_SCANNED_RUNTIME": str(args.scanner_runtime.resolve()),
                     "SOVA_TEST_LOCAL_TRIVY": str(args.scanner_tool.resolve())}
    elif args.suite == "authority":
        tests, selector = ("tests/integration/test_s3_authority_witness.py",), None
        keys = ("SOVA_TEST_S3_ENDPOINTS", "SOVA_TEST_S3_ROOT", "SOVA_TEST_S3_WRITERS")
        suite_env = {key: os.environ.get(key, "") for key in keys}
        if (not all(suite_env.values()) or not re.fullmatch(r"https?://127\.0\.0\.1:[0-9]{1,5}", suite_env[keys[0]])):
            parser.error("Authority requires a single run-owned loopback object store")
        if ca_file := os.environ.get("SOVA_TEST_S3_CA_FILE"):
            suite_env["SOVA_TEST_S3_CA_FILE"] = ca_file
    else:
        from qualification_workspace_oidc import OPTIMIZED_IMAGE

        if ((args.suite == "journey") != bool(args.journey_case)
                or not args.browser_tools or not args.browser_node or not args.browser_executable
                or not all(path.is_absolute() and path.is_file() for path in (
                    args.browser_tools / "node_modules/playwright-core/index.mjs", args.browser_node, args.browser_executable))
                or not (repo / "console/dist/workspace/index.html").is_file()
                or os.environ.get("DOCKER_CONTEXT") != "desktop-linux"):
            parser.error("Browser qualification requires a built console, local Docker, exact browser tooling, "
                         "and --journey-case for the journey suite only")
        if args.suite == "journey":
            tests, selector = ("tests/integration/test_workspace_user_journey.py",), args.journey_case
            identity_owner = "workspace-journey-" + uuid4().hex
        else:
            tests, selector = ("tests/integration/test_workspace_change_history_browser.py",), None
            identity_owner = "change-history-" + uuid4().hex
        suite_timeout = 750
        suite_env = {"DOCKER_CONTEXT": "desktop-linux", "SOVA_TEST_WORKSPACE_JOURNEY_OWNER": identity_owner,
                     "SOVA_TEST_JOURNEY_KEYCLOAK_IMAGE": OPTIMIZED_IMAGE, "SOVA_TEST_JOURNEY_IDENTITY_SETUP": "realm-import",
                     "SOVA_TEST_RECOVERY_BROWSER_TOOLS": str(args.browser_tools),
                     "SOVA_TEST_RECOVERY_BROWSER_EXECUTABLE": str(args.browser_executable),
                     "SOVA_TEST_RECOVERY_BROWSER_NODE": str(args.browser_node)}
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
        "suite": args.suite,
        "case": args.journey_case,
        "runtime": "three independent PostgreSQL processes sharing one host" if args.suite in ("intake", "program")
        else "one PostgreSQL server with isolated fixture databases on the host",
        "architecture": platform.machine(),
        "host_os": platform.system(),
        "split_status_pool": args.split_status_pool,
        "parallel_intake_clients": intake_clients > 1,
        "intake_client_processes": intake_clients if args.suite == "intake" else None,
        "batch_intake_status": args.batch_intake_status if args.suite == "intake" else None,
        "prewarm_intake_writers": args.prewarm_intake_writers if args.suite == "intake" else None,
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
    generated = []
    if args.suite in ("attachment-rotation", "consultation-transition"):
        report["s3_tls_path"] = "direct" if storage_ca is not None else "relay"
        if storage_ca is not None:
            with storage_ca.open("rb") as trust:
                report["s3_trust_sha256"] = file_digest(trust, "sha256").hexdigest()
    if identity_owner:
        report["identity_owner"] = identity_owner
        with args.browser_executable.open("rb") as executable:
            report["browser_executable_sha256"] = file_digest(executable, "sha256").hexdigest()
        report["browser_driver_lock_sha256"] = sha256((args.browser_tools / "package-lock.json").read_bytes()).hexdigest()
    sources = [repo / "tests" / path for path in (
        "qualification_native_postgres.py", "qualification_postgres.py", "qualification_source_integrity.py",
        "qualification_intake_client.py", "handoff_drive.py",
    )]
    sources.extend(repo / test for test in tests)
    if args.suite == "core":
        sources.extend(repo / "tests" / path for path in (
            "security_patch_support.py", "oidc_fixture.py", "ai_quality_samples.py",
        ))
    if args.suite in ("core", "platform-sessions", "platform-exit"):
        sources.append(repo / "tests" / "platform_exit_support.py")
    if args.suite == "platform-exit":
        sources.extend(repo / "tests" / path for path in (
            "qualification_pg_tools.py", "postgres_fixtures.py", "postgres_business.py", "kind_support.py",
            "keycloak_fixtures.py", "s3_fixtures.py",
        ))
    if args.suite == "recovery":
        sources.extend(repo / "tests" / path for path in (
            "postgres_fixtures.py", "postgres_business.py", "qualification_fixture_clock.py",
            "qualification_orders.py", "security_patch_support.py",
        ))
    if args.suite in ("core", "independence"):
        sources.extend(repo / path for path in (
            "src/sova/application/exit_readiness.py", "src/sova/domain/exit_readiness.py",
            "src/sova/service/control_plane.py", "src/sova/service/api.py",
            "src/sova/adapters/postgres_handoff_authority.py",
            "tests/handoff_support.py", "tests/postgres_fixtures.py",
        ))
    if args.suite == "program":
        sources.extend(repo / path for path in (
            "src/sova/qualification/client_completion.py", "src/sova/qualification/http_orders.py",
            "src/sova/service/program_observation.py", "src/sova/service/worker.py",
            "src/sova/adapters/postgres_migration_programs.py", "tests/qualification_orders.py",
            "tests/integration/test_order_intake.py", "tests/postgres_business.py",
        ))
    if args.suite == "attachment-rotation":
        report["openbao_sha256"] = args.openbao_sha256
        sources.extend(repo / path for path in (
            "tests/integration/test_consultation_workload.py", "tests/postgres_fixtures.py", "tests/s3_fixtures.py",
            "examples/consultation/schema.sql",
        ))
        sources.extend(sorted((repo / "examples/consultation").glob("*.py")))
    if args.suite == "consultation":
        sources.extend(sorted((repo / "examples/consultation").glob("*.py")))
        sources.append(repo / "tests/postgres_fixtures.py")
    if args.suite == "consultation-transition":
        report["openbao_sha256"] = args.openbao_sha256
        sources.extend(sorted((repo / "examples/consultation").glob("*.py")))
        sources.extend(repo / "tests" / name for name in (
            "postgres_fixtures.py", "replication_support.py", "s3_fixtures.py",
            "integration/test_onprem_object_encryption.py",
        ))
        sources.append(repo / "examples/consultation/schema.sql")
    if args.suite in ("ai-transport", "ai-model"):
        sources.extend(repo / path for path in (
            "src/sova/adapters/ai_text_routes.py", "src/sova/service/ai_text.py",
            "tests/postgres_fixtures.py", "tests/ai_quality_samples.py",
        ))
    if args.suite in ("alert-delivery", "collector"):
        sources.extend(repo / "tests" / path for path in (
            "postgres_fixtures.py", "qualification_alert_delivery.py", "qualification_alert_receiver.py",
            "integration/otel_metrics_backend.py",
        ))
        sources.extend(sorted((repo / "examples/consultation").glob("*.py")))
        sources.extend(sorted((repo / "deploy/observability/metrics").glob("*")))
        report["alert_runtime_sha256"] = sha256(args.alert_runtime.read_bytes()).hexdigest()
    if args.suite == "scanned-runtime":
        sources.extend(repo / "tests" / path for path in (
            "qualification_kind_scanner.py", "qualification_kind_harbor.py", "qualification_pool.py",
            "postgres_fixtures.py", "security_patch_support.py",
        ))
    sources.extend(sorted(path for path in (repo / "src/sova").rglob("*") if path.suffix in {".py", ".sql"}))
    if identity_owner:
        sources.extend([repo / "tests" / path for path in (
            "contract_world.py", "qualification_workspace_oidc.py", "qualification_imported_identity.py",
            "qualification_runtime.py", "qualification_workspace_browser.mjs", "qualification_service.py", "qualification_worker.py",
        )])
        if args.suite == "history":
            sources.append(repo / "tests/qualification_change_history_browser.mjs")
        generated.extend(sorted(path for path in (repo / "console/dist").rglob("*") if path.is_file()))
    report.update(record_sources(repo, sources, generated))

    def interrupt(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, interrupt)
    try:
        with (
            TemporaryDirectory(prefix="sova-qualification-pg-", dir="/tmp") as temp,
            ExitStack() as stack,
        ):
            root = Path(temp)
            sides = {
                "intake": ("control", "source", "target"),
                "program": ("control", "source", "target"),
                "consultation-transition": ("control", "consultation-target"),
            }.get(args.suite, ("control",))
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
                for side in sides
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
                "SOVA_TEST_QUALIFICATION_ARTIFACTS": str(output),
            } | suite_env
            if args.suite == "program":
                local.update(SOVA_TEST_PROGRAM_INDEPENDENT="1",
                             SOVA_TEST_ORDER_INDEPENDENT_SOURCE_DSN=servers["source"],
                             SOVA_TEST_ORDER_INDEPENDENT_TARGET_DSN=servers["target"],
                             SOVA_TEST_POSTGRES_REPLICATION_CONNINFO=servers["source"])
            if args.suite == "intake":
                local.update(SOVA_TEST_ORDER_INDEPENDENT_SOURCE_DSN=servers["source"],
                             SOVA_TEST_ORDER_INDEPENDENT_TARGET_DSN=servers["target"],
                             SOVA_TEST_POSTGRES_REPLICATION_CONNINFO=servers["source"],
                             SOVA_TEST_INDEPENDENT_DISPATCHERS="1", SOVA_TEST_INTAKE_ADMIN_POOL="1",
                             SOVA_TEST_INTAKE_CONTROL_POOL="1", SOVA_TEST_CONTROL_POOL_PINNED="1",
                             SOVA_TEST_INTAKE_STORE_POOL="1", SOVA_TEST_INDEPENDENT_INTAKE_CLIENT="1",
                             SOVA_TEST_SPLIT_STATUS_POOL="1" if args.split_status_pool else "0",
                             SOVA_TEST_BATCH_INTAKE_STATUS="1" if args.batch_intake_status else "0",
                             SOVA_TEST_PREWARM_INTAKE_WRITERS="1" if args.prewarm_intake_writers else "0",
                             SOVA_TEST_INTAKE_CLIENT_PROCESSES=str(intake_clients),
                             SOVA_TEST_INTAKE_LOAD_PROFILE=args.profile)
            target_monitor = None
            if args.suite == "consultation-transition":
                target = servers["consultation-target"]
                local.update(SOVA_TEST_SECOND_POSTGRES_DSN=target,
                             SOVA_TEST_POSTGRES_TLS_ROOT=str(root / "control"),
                             SOVA_TEST_NATIVE_CONSULTATION_REPLICATION="1")
            monitor = ClockWatch(servers["control"])
            monitor.start()
            try:
                if args.suite == "consultation-transition":
                    observer = ClockWatch(target)
                    observer.start()
                    target_monitor = observer
                with (output / "pytest.log").open("w") as log:
                    test = [
                        sys.executable,
                        "-m",
                        "pytest",
                        "-q",
                        "--tb=short",
                        "-p",
                        "no:cacheprovider",
                        *tests,
                        *(["-k", selector] if selector else []),
                        "--junitxml=" + str(output / "results.xml"),
                    ]
                    report["pytest_exit_code"] = run_test(test, local, log, timeout=suite_timeout)
            finally:
                try:
                    if target_monitor is not None:
                        report["target_clock_checks"] = target_monitor.stop()
                finally:
                    report["clock_checks"] = monitor.stop()
        report["database_files_removed"] = not root.exists()
        result_file = output / "results.xml"
        test_fields = ("tests", "skipped", "failures", "errors")
        counts = dict.fromkeys(test_fields, 0)
        try:
            testsuite = parse(result_file).find("testsuite")
            if testsuite is not None:
                counts = {key: int(testsuite.get(key, "0")) for key in test_fields}
        except (OSError, ParseError, ValueError):
            pass
        report["test_counts"] = counts
        report["passed"] = (report["pytest_exit_code"] == 0 and report["clock_checks"]["passed"]
                            and counts["tests"] > counts["skipped"] and not (counts["failures"] or counts["errors"])
                            and report["database_files_removed"] and stopped == transport_denials
                            and set(stopped) == set(sides) and all(stopped.values()))
        if identity_owner and report["passed"]:
            if args.suite == "journey":
                case = f"workspace-user-journey-{args.journey_case}"
                journey = json.loads((output / f"{case}.json").read_text())
                browser_verified = journey["browser"].get("plan_workload_map_visible") is True
            else:
                case = "workspace-change-history"
                history = json.loads((output / "change-history-browser/result.json").read_text())
                browser_verified = (history["scoped_billing_visible"] is True and history["fixture_billing_exports"] is True
                                    and history["provider_rate_capture_visible"] is True and history["fixture_public_rates"] is True)
            identity = json.loads((output / f"{case}-identity.json").read_text())
            report["passed"] = (browser_verified and identity["run_id"].startswith("sova-journey-oidc-")
                                and identity.get("authorization_form_ready") is True
                                and identity["container_removed"] and identity["network_removed"])
        if args.suite == "program" and report["passed"]:
            client_report = output / "independent-program-client-report.json"
            observation = json.loads((output / "independent-program-client-observation.json").read_text())
            report["program_client_report_sha256"] = sha256(client_report.read_bytes()).hexdigest()
            report["passed"] = (counts["tests"] == 4 and counts["skipped"] == 0
                                and observation["report_sha256"] == report["program_client_report_sha256"]
                                and observation["scheduled"] == observation["first_attempt_accepted"]
                                == observation["client_confirmed"] == observation["database_reconciled"] == 2)
        if args.suite == "ai-upgrade":
            evidence = output / "ai-dispatch-schema-upgrade.json"
            report["passed"] = report["passed"] and evidence.is_file()
            if evidence.is_file():
                report["ai_schema_upgrade_sha256"] = sha256(evidence.read_bytes()).hexdigest()
        if args.suite == "attachment-rotation":
            expected_tests = 5 if storage_ca is None else 4
            report["passed"] = report["passed"] and counts["tests"] == expected_tests and counts["skipped"] == 0
        if args.suite == "platform-exit":
            evidence = output / "customer-operations-after-platform-exit.json"
            report["passed"] = report["passed"] and evidence.is_file()
            if evidence.is_file():
                recorded = json.loads(evidence.read_bytes())
                report["passed"] = (report["passed"] and recorded["profiles"].get("PLATFORM_EXIT_VERIFIED") == "PASS"
                                    and recorded["profiles"].get("PROVIDER_EXIT_VERIFIED") == "UNKNOWN"
                                    and recorded.get("placement_evidence_fixture_only") is True
                                    and recorded.get("physical_residency_verified") is False
                                    and recorded.get("production_qualification_issued") is False
                                    and recorded.get("observation", {}).get("platform_rechecked") is True)
                report["platform_exit_sha256"] = sha256(evidence.read_bytes()).hexdigest()
        if args.suite == "consultation-transition":
            evidence = output / "encrypted-consultation-transition.json"
            report["passed"] = (report["passed"] and counts == {"tests": 3, "skipped": 0, "failures": 0, "errors": 0}
                                and report["target_clock_checks"]["passed"] and evidence.is_file())
            if evidence.is_file():
                report["encrypted_consultation_transition_sha256"] = sha256(evidence.read_bytes()).hexdigest()
        if args.suite == "alert-delivery":
            receipts = {}
            for key, label in (("database", "application"), ("attachment", "attachment")):
                evidence = output / (label + "-alert-delivery") / "qualification.json"
                if evidence.is_file():
                    raw = evidence.read_bytes()
                    recorded = json.loads(raw)
                    if (recorded.get("network_removed") is True and recorded.get("containers_removed") is True
                            and recorded.get("delivery") == [["firing", 503], ["firing", 204], ["resolved", 204]]):
                        receipts[key] = sha256(raw).hexdigest()
            report["alert_receipts_sha256"] = receipts
            report["passed"] = report["passed"] and set(receipts) == {"database", "attachment"}
            if sha256(args.alert_runtime.read_bytes()).hexdigest() != report["alert_runtime_sha256"]:
                report["passed"] = False
        if args.suite == "collector" and report["passed"]:
            receipts = ("sampled-metric-restart.json", "collector-credential-rotation.json",
                        "collector-persisted-health.json")
            report["collector_receipts_sha256"] = {
                name: sha256((output / name).read_bytes()).hexdigest() for name in receipts if (output / name).is_file()
            }
            report["passed"] = (counts["tests"] == 2 and counts["skipped"] == 0
                                and len(report["collector_receipts_sha256"]) == len(receipts)
                                and sha256(args.alert_runtime.read_bytes()).hexdigest() == report["alert_runtime_sha256"])
        if args.suite == "ai-model":
            evidence = output / "local-model-dispatch.json"
            report["passed"] = report["passed"] and evidence.is_file()
            if evidence.is_file():
                recorded = json.loads(evidence.read_bytes())
                report["passed"] = (report["passed"] and recorded.get("reservation_count") == 1
                                    and recorded.get("block_before_dispatch") is True
                                    and recorded.get("duplicate_http_status") == 409)
                report["local_model_dispatch_sha256"] = sha256(evidence.read_bytes()).hexdigest()
        if args.suite == "scanned-runtime":
            evidence = output / "scanner-backed-kind-remediation.json"
            report["passed"] = report["passed"] and evidence.is_file()
            if evidence.is_file():
                recorded = json.loads(evidence.read_bytes())
                disposition = recorded.get("disposition")
                report["scanner_runtime_disposition"] = disposition
                if disposition == "incomplete_assessment_blocked":
                    valid = (recorded["before"]["counts"]["UNKNOWN"] > 0 and all(recorded.get(key) is False for key in (
                        "plan_created", "operation_queued", "candidate_executed",
                    )))
                else:
                    valid = disposition == "remediation_applied" and all(recorded.get(key) is True for key in (
                        "effective_approval_required", "vulnerable_rollback_refused",
                    ))
                report["passed"] = report["passed"] and valid and recorded.get("actual_http_bytes_verified") is True
                report["scanner_runtime_sha256"] = sha256(evidence.read_bytes()).hexdigest()
        result = output / "durable-order-independent-arrivals.json"
        if args.suite == "intake" and result.is_file():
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
                and proof["client_processes"] == intake_clients
                and proof["writer_health_reads_before_offers"] == (intake_clients if args.prewarm_intake_writers else 0)
                and proof.get("batch_status", False) is args.batch_intake_status
                and proof["offered_schedule_met"]
                and proof["first_attempt_accepted"] == proof["confirmed"] == count
                and proof["matching_receipt_ids"]
                and proof["matching_committed_amounts"]
                and proof["accepted_while_old_writer_fenced"]
                and proof["example_contract"]["write_pause_budget_met"]
                and proof["example_contract"]["all_client_completions_within_budget"]
            )
    except BaseException as error:
        # A successful pytest exit is insufficient when required proof is
        # missing, malformed, or could not be checked by the supervisor.
        report["passed"] = False
        if args.suite == "intake":
            report["met_example_budgets"] = False
        report["supervisor_failure_type"] = type(error).__name__
        raise
    finally:
        if identity_owner:
            try:
                report["orphaned_identity_removed"] = remove_owned_workspace_identity(identity_owner)
            except (RuntimeError, ValueError, KeyError, subprocess.CalledProcessError):
                report["identity_cleanup_failed"] = True
                report["passed"] = False
        changes = changed_sources(repo, report["sources_sha256"], report["source_links_sha256"])
        report["source_changes_detected"] = changes
        if changes or report["source_checkout_mismatches"]:
            report["met_example_budgets"] = False
            report["passed"] = False
        if storage_ca is not None:
            try:
                with storage_ca.open("rb") as trust:
                    trust_unchanged = file_digest(trust, "sha256").hexdigest() == report["s3_trust_sha256"]
            except OSError:
                trust_unchanged = False
            report["s3_trust_unchanged"] = trust_unchanged
            report["passed"] = report["passed"] and trust_unchanged
        (output / "run.json").write_text(json.dumps(report, indent=2) + "\n")
    passed = report.get("met_example_budgets") if args.suite == "intake" else report.get("passed")
    return 0 if passed else 1


if __name__ == "__main__":
    os.chdir(repo)
    raise SystemExit(main())
