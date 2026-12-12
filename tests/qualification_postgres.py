"""Run MQ-02/MQ-03 against a run-owned PostgreSQL container with verified TLS.

Uses an explicitly selected cached image ID and leaves the shared kind
environment and kubeconfig alone. The optional physical recovery trial uses
disposable personal AWS resources. All database state and certificates are
disposable. This is isolation for testing, not a
production PostgreSQL deployment. Test roles share a run-owned TLS client
certificate; individual customer workload authentication is not qualified.
"""

import argparse
from datetime import UTC, datetime, timedelta
import ipaddress
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from uuid import uuid4
from xml.etree import ElementTree

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import psycopg
from psycopg.conninfo import make_conninfo

from qualification_source_integrity import changed_sources

INTAKE_LOAD_PROFILES = {
    "baseline": (120, 0.75),
    "moderate": (360, 0.25),
    "high": (720, 0.125),
}


def certificates(directory, *, valid_until=None, peer_hostname=None):
    now = datetime.now(UTC)
    expires = valid_until or now + timedelta(days=1)
    if expires.tzinfo is None or not now < expires <= now + timedelta(days=1):
        raise ValueError("Bounded timezone-aware test certificate deadline required")
    server_input = directory / "server"
    server_input.mkdir(mode=0o700)
    addresses = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    if peer_hostname:
        addresses.append(x509.DNSName(peer_hostname))
    ca_key, server_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Sova MQ-02 disposable test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=1)).not_valid_after(expires)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    server = (x509.CertificateBuilder()
              .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
              .issuer_name(ca_name).public_key(server_key.public_key())
              .serial_number(x509.random_serial_number())
              .not_valid_before(now - timedelta(minutes=1)).not_valid_after(expires)
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(x509.SubjectAlternativeName(addresses), critical=False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
              .sign(ca_key, hashes.SHA256()))
    client_key = ec.generate_private_key(ec.SECP256R1())
    client = (x509.CertificateBuilder()
              .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mq02-client")]))
              .issuer_name(ca_name).public_key(client_key.public_key())
              .serial_number(x509.random_serial_number())
              .not_valid_before(now - timedelta(minutes=1)).not_valid_after(expires)
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
              .sign(ca_key, hashes.SHA256()))
    (directory / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (server_input / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (server_input / "server.pem").write_bytes(server.public_bytes(serialization.Encoding.PEM))
    (directory / "client.pem").write_bytes(client.public_bytes(serialization.Encoding.PEM))
    for name, key in (("server-key.pem", server_key), ("client-key.pem", client_key)):
        dest = server_input if name.startswith("server") else directory
        fd = os.open(dest / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    (server_input / "pg_hba.conf").write_text(
        "local all all trust\nhostssl all all 0.0.0.0/0 trust clientcert=verify-ca\n"
        "hostssl all all ::0/0 trust clientcert=verify-ca\n")


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.PIPE).strip()


def remove_owned_workspace_identity(owner):
    label = "sova.journey.parent"
    selector = "label=" + label + "=" + owner
    removed = {"containers": 0, "networks": 0}
    for container in docker("ps", "-aq", "--no-trunc", "--filter", selector).splitlines():
        details = json.loads(docker("inspect", container))[0]
        labels = details["Config"]["Labels"]
        name = labels.get("sova.journey", "")
        if (details["Id"] != container or labels.get(label) != owner
                or not re.fullmatch(r"sova-journey-oidc-[a-f0-9]{32}", name)
                or details["Name"] != "/" + name):
            raise RuntimeError("Refusing to remove an unrelated identity container")
        docker("rm", "-f", container)
        removed["containers"] += 1
    for network in docker("network", "ls", "-q", "--no-trunc", "--filter", selector).splitlines():
        details = json.loads(docker("network", "inspect", network))[0]
        labels = details["Labels"]
        name = labels.get("sova.journey", "")
        if (details["Id"] != network or labels.get(label) != owner
                or not re.fullmatch(r"sova-journey-oidc-[a-f0-9]{32}", name)
                or details["Name"] != name or details["Containers"]):
            raise RuntimeError("Refusing to remove an invalid or occupied identity network")
        docker("network", "rm", network)
        removed["networks"] += 1
    if (docker("ps", "-aq", "--filter", selector) or docker("network", "ls", "-q", "--filter", selector)):
        raise RuntimeError("The browser test's identity resources were not removed")
    return removed


class ClockWatch:
    """Observe host/DB drift without changing either clock or validity rules."""

    def __init__(self, dsn):
        self.dsn, self.samples = dsn, []
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.watch, daemon=True)

    def sample(self, phase="periodic"):
        before, started, stage = datetime.now(UTC), time.monotonic(), "connect"
        try:
            with psycopg.connect(self.dsn) as conn:
                stage = "query"
                database = conn.execute("SELECT clock_timestamp()").fetchone()[0]
                stage = "close"
            stage = "validate"
            after = datetime.now(UTC)
            # A DB timestamp within the real round trip needs no inferred offset.
            lower_bound = max(0.0, (before - database).total_seconds(), (database - after).total_seconds())
        except Exception as error:
            # Class names must come from the driver, not an arbitrary exception
            # subclass. Never record messages, repr, args, DSNs, diag or pgconn.
            known = {value: name for module in (psycopg, psycopg.errors)
                     for name, value in vars(module).items()
                     if isinstance(value, type) and issubclass(value, psycopg.Error)}
            category = known.get(type(error), "PsycopgError" if isinstance(error, psycopg.Error)
                                 else "UnexpectedSamplerError")
            state = getattr(error, "sqlstate", None) if type(error) in known else None
            self.samples.append({"error": "clock_sample_failed", "phase": phase, "stage": stage,
                "host_before": before.isoformat(), "host_after": datetime.now(UTC).isoformat(),
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
                "exception_class": category,
                "sqlstate": state if isinstance(state, str) and re.fullmatch(r"[0-9A-Z]{5}", state) else None})
            raise
        self.samples.append({"host_before": before.isoformat(), "database": database.isoformat(),
                             "host_after": after.isoformat(), "skew_lower_bound_seconds": lower_bound,
                             "phase": phase, "elapsed_ms": round((time.monotonic() - started) * 1000, 3)})

    def watch(self):
        while not self.done.wait(0.5):
            try:
                self.sample()
            except psycopg.Error:
                pass  # The failed observation is already retained; next fixed-cadence sample is independent.
            except Exception:
                self.done.set()  # Never silently lose a background sampler and report prior observations as complete.

    def start(self):
        self.sample("start")
        if self.samples[-1]["skew_lower_bound_seconds"] > 1:
            raise RuntimeError("Dedicated DB and host clocks differ by more than one second")
        self.thread.start()

    def stop(self):
        self.done.set()
        if self.thread.is_alive():
            self.thread.join(timeout=5)
        stopped = not self.thread.is_alive()
        if not stopped:
            self.samples.append({"error": "clock_sampler_still_running", "phase": "stop",
                                 "host_observed_at": datetime.now(UTC).isoformat()})
        else:
            try:
                self.sample("stop")
            except Exception:
                pass  # Preserve final observation failure in the report instead of losing clock_checks.
        return {"version": 2, "max_allowed_skew_seconds": 1, "samples": self.samples,
                "sampling_interval_seconds": 0.5, "stop_join_seconds": 5, "thread_stopped": stopped,
                "sampling_failure_count": sum("error" in s for s in self.samples),
                "passed": stopped and bool(self.samples) and
                    all("error" not in s and s["skew_lower_bound_seconds"] <= 1 for s in self.samples)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Full cached sha256 image ID; no tag or automatic pull")
    parser.add_argument("--security-source", type=Path, required=True)
    parser.add_argument("--pool-source", type=Path, help="Pinned psycopg_pool source for explicitly pooled trials")
    parser.add_argument("--artifacts", type=Path, required=True, help="New private output directory")
    parser.add_argument("--suite", choices=("requests", "arrivals", "intake", "ai", "protection", "telemetry", "security-patch", "service", "runtime", "worker", "startup", "pods", "pod-http", "authority", "bootstrap", "clocks", "backpressure", "restore", "timing", "profile", "pool", "pool-lifecycle", "settlement", "physical-recovery", "control-restore", "journey", "history", "phase"), default="requests",
                        help="MQ-02, service, runtime API, or worker process/fault qualification checks")
    parser.add_argument("--local-model-config", "--local-vllm-config", dest="local_model_config", type=Path,
                        help="Private route configuration for a run-owned loopback model endpoint")
    parser.add_argument("--local-model-quality", action="store_true", help="Opt in to the local synthetic quality threshold")
    parser.add_argument("--local-model-multilingual", action="store_true", help="Select the 54-case local multilingual quality profile")
    parser.add_argument("--local-object-witness", action="store_true",
                        help="Exercise Object Lock and authority restore against a disposable loopback store")
    parser.add_argument("--local-alert-runtime", type=Path,
                        help="Pinned images for an owned application, Collector and alert delivery trial")
    parser.add_argument("--local-harbor-runtime", type=Path,
                        help="Private assets for a run-owned kind deployment and a fresh Harbor trial")
    parser.add_argument("--local-scanned-runtime", type=Path,
                        help="Private assets for a run-owned kind deployment with two real scanner observations")
    parser.add_argument("--local-trivy", type=Path, help="Pinned offline scanner executable")
    parser.add_argument("--independent-business", "--intake-independent", dest="independent_business", action="store_true",
                        help="Use three disposable PostgreSQL servers for order admission or an API-driven failback")
    parser.add_argument("--independent-dispatchers", action="store_true",
                        help="Launch two worker processes with distinct database logins for order arrivals")
    parser.add_argument("--intake-admin-pool", action="store_true",
                        help="Use the production PostgreSQL catalog's administrative connection pool for isolated order arrivals")
    parser.add_argument("--intake-control-pool", action="store_true",
                        help="Reuse tenant-scoped control-plane sessions in addition to the handoff admin pool")
    parser.add_argument("--intake-load-profile", choices=INTAKE_LOAD_PROFILES,
                        help="Select a fixed offered load for the isolated logical order intake test")
    parser.add_argument("--intake-store-pool", action="store_true",
                        help="Use the pinned connection pool for independent durable acceptance and dispatch")
    parser.add_argument("--independent-intake-client", action="store_true",
                        help="Separate the offered-load scheduler from the HTTP servers and worker")
    parser.add_argument("--case-filter", help="Select a named case within the suite; the run records the selection")
    parser.add_argument("--aws-recovery-artifacts", type=Path,
                        help="Opt in to one disposable personal AWS host failure using a new private directory")
    parser.add_argument("--aws-recovery-lose-promotion-reply", action="store_true",
                        help="Also exercise read-only takeover after a promotion response is lost")
    parser.add_argument("--aws-recovery-signed-settlement", action="store_true",
                        help="Use an independent signed observation for the lost reply trial")
    parser.add_argument("--aws-recovery-service-process", action="store_true",
                        help="Run the packaged recovery consumer in independent processes")
    parser.add_argument("--http-mode", choices=("cold_deferred", "prepared_deferred", "prepared_bounded", "ready_deferred", "ready_bounded", "ready_backpressure"))
    parser.add_argument("--browser-tools", type=Path)
    parser.add_argument("--browser-executable", type=Path)
    parser.add_argument("--browser-node", type=Path)
    parser.add_argument("--keycloak-image", help="Exact cached Keycloak image ID, required only for journey")
    args = parser.parse_args()
    if args.case_filter and (args.suite not in {"arrivals", "intake", "authority", "security-patch", "telemetry", "service", "phase", "journey"}
                             or not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", args.case_filter)):
        parser.error("Case filtering requires a named case in a supported suite")
    if args.local_model_config and (args.suite != "ai" or not args.local_model_config.is_file()):
        parser.error("A local model configuration file requires the AI suite")
    if args.local_model_quality and not args.local_model_config:
        parser.error("Model quality requires an explicitly registered local model")
    if args.local_model_multilingual and not args.local_model_quality:
        parser.error("Multilingual quality requires the explicit model quality trial")
    if args.local_alert_runtime and (args.suite != "telemetry" or not args.local_alert_runtime.is_file()
                                     or args.case_filter not in
                                     {"actual_database_login_failure_alerts", "actual_attachment_unavailability_alerts"}):
        parser.error("Local alert delivery requires the dedicated telemetry case and image file")
    if args.local_harbor_runtime and (args.suite != "security-patch" or not args.local_harbor_runtime.is_dir()):
        parser.error("An explicit local Harbor runtime directory requires the security-patch suite")
    if args.local_harbor_runtime and not args.pool_source:
        parser.error("Local Harbor runtime requires the pinned control database pool")
    if args.local_scanned_runtime or args.local_trivy:
        if (not args.local_scanned_runtime or not args.local_scanned_runtime.is_dir() or not args.local_trivy
                or not args.local_trivy.is_file() or not args.pool_source or args.local_harbor_runtime
                or args.suite != "security-patch"
                or args.case_filter != "scanner_backed_kubernetes_remediation"):
            parser.error("Scanner-backed remediation requires an owned runtime, pinned scanner and pool, and its exact case")
    if args.independent_business and args.suite not in {"intake", "service"}:
        parser.error("Independent business servers require the intake or service suite")
    if (args.independent_dispatchers or args.intake_admin_pool) and (
        not args.independent_business or args.suite != "intake"
        or args.case_filter != "logical-independent-servers"
    ):
        parser.error("Independent workers and administrative pooling require the isolated logical order intake case")
    if args.intake_control_pool and not args.intake_admin_pool:
        parser.error("The control pool comparison requires the administrative pool")
    if args.intake_load_profile and not (args.independent_dispatchers and args.intake_control_pool):
        parser.error("Fixed-load comparison requires the independent workers and both connection pools")
    if args.intake_store_pool and not (args.intake_load_profile and args.pool_source):
        parser.error("Pooled intake requires an explicit load profile and the pinned pool source")
    if args.independent_intake_client and not args.intake_load_profile:
        parser.error("Independent client scheduling requires an explicit offered-load profile")
    witness_env = {}
    if args.local_object_witness:
        names = ("SOVA_TEST_S3_ENDPOINTS", "SOVA_TEST_S3_ROOT", "SOVA_TEST_S3_WRITERS")
        witness_env = {key: os.environ.get(key, "") for key in names}
        endpoint = witness_env[names[0]]
        if (args.suite != "authority" or args.case_filter != "test_s3_authority_witness"
                or not re.fullmatch(r"https?://127\.0\.0\.1:[0-9]{1,5}", endpoint)
                or not all(witness_env.values())):
            parser.error("Object Lock requires the isolated authority test file and one registered loopback store")
        if ca_file := os.environ.get("SOVA_TEST_S3_CA_FILE"):
            witness_env["SOVA_TEST_S3_CA_FILE"] = ca_file
    browser_options = (args.browser_tools, args.browser_executable, args.browser_node)
    if any(browser_options):
        if not all(browser_options) or args.suite not in ('settlement', 'journey', 'history'):
            parser.error('Browser options must be supplied together for settlement or journey')
        if (not all(p.is_absolute() for p in browser_options)
                or not args.browser_executable.is_file() or not args.browser_node.is_file()
                or not (args.browser_tools/'node_modules/playwright-core/index.mjs').is_file()):
            parser.error('Explicit local browser driver, executable and node required')
    if args.suite in {"journey", "history"}:
        from qualification_workspace_oidc import IMAGE as KEYCLOAK_IMAGE, OPTIMIZED_IMAGE

        accepted_images = {OPTIMIZED_IMAGE} if args.suite == "history" else {KEYCLOAK_IMAGE, OPTIMIZED_IMAGE}
        if not all(browser_options) or args.keycloak_image not in accepted_images:
            parser.error("Browser qualification requires explicit tools and a pinned native Keycloak image")
    elif args.keycloak_image:
        parser.error('Identity container is used only by the journey suite')
    if args.http_mode and args.suite != "pod-http":
        parser.error("HTTP comparison mode requires --suite pod-http")
    if args.aws_recovery_artifacts and (args.suite != "physical-recovery" or args.aws_recovery_artifacts.exists()
            or args.aws_recovery_artifacts.resolve() == args.artifacts.resolve()):
        parser.error("AWS recovery requires the physical-recovery suite and a separate new private directory")
    if args.aws_recovery_lose_promotion_reply and not args.aws_recovery_artifacts:
        parser.error("Losing a promotion reply requires the disposable AWS recovery trial")
    if args.aws_recovery_signed_settlement and not args.aws_recovery_lose_promotion_reply:
        parser.error("Signed settlement requires the lost promotion reply trial")
    if args.aws_recovery_service_process and (
            not args.aws_recovery_artifacts or args.aws_recovery_lose_promotion_reply):
        parser.error("The service-process recovery trial requires its own disposable AWS run")
    if args.suite in ('pool', 'pool-lifecycle') and args.pool_source is None:
        parser.error('The pool suites require --pool-source')
    if (args.pool_source and args.suite not in ('pool', 'pool-lifecycle', 'arrivals', 'intake')
            and not (args.local_harbor_runtime or args.local_scanned_runtime)):
        parser.error('The pool source is only used by pool suites, arrivals and live Harbor runtime')
    if args.pool_source and not (args.pool_source / 'psycopg_pool-3.3.3.dist-info/METADATA').is_file():
        parser.error('Pinned psycopg_pool 3.3.3 installation required')
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", args.image):
        parser.error("An exact cached image ID is required")
    if not (args.security_source / "sova_security").is_dir():
        parser.error("The pinned security source's src directory is required")
    root = Path(__file__).resolve().parents[1]
    args.artifacts.mkdir(parents=True, mode=0o700, exist_ok=False)
    run = {"requests": "mq02-", "arrivals": "order-arrivals-", "intake": "order-intake-", "ai": "ai-dispatch-", "protection": "protection-parity-", "telemetry": "workload-telemetry-", "security-patch": "security-patch-", "service": "mq03-", "runtime": "mq03-runtime-",
           "worker": "mq04-worker-", "startup": "worker-startup-", "pods": "worker-pods-", "pod-http": "worker-http-", "authority": "authority-read-", "bootstrap": "database-bootstrap-", "clocks": "clock-observation-", "backpressure": "lookup-backpressure-", "restore": "restore-snapshot-", "timing": "cutover-timing-", "profile": "worker-profile-", "pool": "control-pool-", "pool-lifecycle": "pool-lifecycle-", "settlement": "effect-settlement-", "physical-recovery": "physical-recovery-", "control-restore": "control-restore-", "journey": "workspace-journey-", "history": "change-history-", "phase": "migration-phase-"}[args.suite] + uuid4().hex
    container, network = "sova-" + run, "sova-network-" + run
    report = {"run_id": run, "image_id": args.image, "shared_environment_used": False,
              "qualification_issued": False, "network_created": False, "container_created": False,
              "suite": args.suite, "http_mode": args.http_mode, "case_filter": args.case_filter}
    if args.intake_load_profile:
        report["intake_load_profile"] = args.intake_load_profile
        report["intake_store_pool"] = args.intake_store_pool
        report["independent_intake_client"] = args.independent_intake_client
    # The worker regression fixtures leave their many tiny databases for the
    # run-owned container to dispose of. Account for template DBs and WAL, not
    # only business rows; never reset a shared database to make room.
    if args.suite in ("service", "runtime", "worker", "startup"):
        # The expanded native handoff/failback regressions retain their many
        # tiny DBs until owned-container cleanup. The measured 384 MiB filled.
        data_mib, memory_mib = 2048, 2560
    else:
        data_mib, memory_mib = (1024, 1536) if args.suite == "restore" else (384, 512)
    report.update(data_tmpfs_mib=data_mib, container_memory_mib=memory_mib)
    report["source_commit"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    report["security_source_commit"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=args.security_source, text=True).strip()
    if report["security_source_commit"] != "27e6e85514a7cbb3e43d216464b72d9bd78f3fcf":
        parser.error("The security producer differs from the pinned qualification source")
    measured_sources = [*sorted((root / "src/sova/qualification").glob("*.py")),
                        root / "tests/oidc_fixture.py",
                        root / "tests/unit/test_request_qualification.py",
                        root / "tests/unit/test_order_canary_runtime.py",
                        root / "tests/integration/test_order_http_handoff.py",
                        root / "tests/qualification_orders.py", Path(__file__).resolve(),
                        root / "examples/qualification/orders-http-postgres-v1.json"]
    tests = ["tests/unit/test_request_qualification.py", "tests/unit/test_order_canary_runtime.py",
             "tests/integration/test_order_http_handoff.py"]
    if args.suite == "intake":
        measured_sources.append(root / "tests/qualification_intake_client.py")
        tests = ["tests/integration/test_order_intake.py", "tests/unit/test_order_gateway.py",
                 "tests/integration/test_postgres_real_handoff.py::test_final_sequence_check_includes_the_first_unissued_value"]
        measured_sources.extend([*(root / test.split("::", 1)[0] for test in tests), root / "tests/handoff_drive.py",
                                 root / "tests/handoff_support.py", root / "tests/postgres_business.py",
                                 root / "src/sova/adapters/postgres_offline_copy.py",
                                 root / "src/sova/adapters/postgres_sequences.py",
                                 root / "src/sova/adapters/sql/postgres_order_intake_v1.sql"])
        if args.independent_business:
            measured_sources.extend([root / "src/sova/adapters/postgres_logical_replication.py",
                                     root / "tests/qualification_fixture_placement.py"])
    if args.suite == "arrivals":
        tests = ["tests/integration/test_order_arrivals.py"]
        measured_sources.extend([root / tests[-1], root / "tests/handoff_drive.py", root / "tests/handoff_support.py",
                                 root / "tests/postgres_business.py", root / "tests/qualification_pool.py",
                                 root / "src/sova/adapters/postgres_handoff_probes.py",
                                 root / "src/sova/adapters/postgres_logical_replication.py"])
    if args.suite == "ai":
        tests = ["tests/integration/test_hosted_ai_text.py", "tests/security/unit/test_ai_residency.py",
                 "tests/unit/test_azure_arm_inventory.py"]
        measured_sources.extend([*(root / test for test in tests), root / "src/sova/adapters/ai_text_routes.py",
                                 root / "src/sova/adapters/postgres_ai_dispatch.py", root / "src/sova/service/ai_text.py",
                                 root / "src/sova/adapters/azure_text.py", root / "src/sova/adapters/azure_arm_inventory.py",
                                 root / "src/sova/interfaces/azure_inventory.py"])
    if args.suite == "phase":
        tests = ["tests/unit/test_migration_program.py", "tests/integration/test_postgres_migration_programs.py",
                 "tests/integration/test_migration_phase_runner.py"]
        measured_sources.extend([*(root / test for test in tests), root / "tests/postgres_fixtures.py",
                                 root / "src/sova/adapters/postgres_migration_programs.py",
                                 root / "tests/ai_quality_samples.py",
                                 root / "src/sova/domain/migration_program.py",
                                 root / "src/sova/application/migration_readiness.py",
                                 root / "src/sova/application/migration_phase_runner.py",
                                 root / "src/sova/application/stored_migration_phases.py",
                                 root / "src/sova/application/plans.py"])
    if args.suite == "telemetry":
        tests = ["tests/unit/test_otel_collector.py", "tests/unit/test_prometheus_samples.py",
                 "tests/integration/test_otel_collector_runtime.py",
                 "tests/integration/test_workload_telemetry_postgres.py"]
        measured_sources.extend([*(root / test for test in tests), root / "tests/postgres_fixtures.py",
                                 root / "src/sova/adapters/otlp_projection.py",
                                 root / "src/sova/adapters/postgres_workload_telemetry.py",
                                 root / "src/sova/adapters/otel_collector.py",
                                 root / "src/sova/service/telemetry_ingress.py",
                                 root / "src/sova/service/operational_reads.py",
                                 root / "src/sova/service/prometheus_samples.py",
                                 root / "tests/integration/otel_metrics_backend.py",
                                 root / "deploy/observability/metrics/prometheus.yml",
                                 root / "deploy/observability/metrics/web.yml",
                                 root / "src/sova/adapters/sql/postgres_workload_telemetry_v1.sql",
                                 root / "src/sova/adapters/sql/postgres_workload_telemetry_v2.sql"])
        if args.local_alert_runtime:
            measured_sources.extend([root / "tests/qualification_alert_delivery.py",
                                     root / "tests/qualification_alert_receiver.py",
                                     *sorted((root / "examples/consultation").glob("*.py")),
                                     *sorted((root / "deploy/observability/metrics").glob("*.yml")),
                                     root / "deploy/observability/metrics/haproxy.cfg"])
    if args.suite == "security-patch":
        tests = ["tests/unit/test_sandbox_artifacts.py", "tests/integration/test_security_patch_execution.py",
                 "tests/integration/test_postgres_security_patch.py"]
        measured_sources.extend([*(root / test for test in tests),
                                 root / "src/sova/application/harbor_patch_admission.py",
                                 root / "src/sova/application/sandbox_admission.py",
                                 root / "src/sova/adapters/harbor_evidence_registry.py",
                                 root / "src/sova/adapters/postgres_registrations.py",
                                 root / "src/sova/adapters/registration/registry_codec.py",
                                 root / "src/sova/adapters/sandbox/harbor.py",
                                 root / "src/sova/adapters/sandbox/oci_image.py",
                                 root / "src/sova/adapters/sql/postgres_harbor_patch_registration_v1.sql",
                                 root / "src/sova/domain/sandbox_artifacts.py",
                                 root / "src/sova/service/control_plane.py", root / "src/sova/service/schema.py",
                                 root / "tests/security_patch_support.py"])
        if args.local_harbor_runtime or args.local_scanned_runtime:
            measured_sources.extend([root / "tests/qualification_kind_harbor.py",
                                     root / "tests/qualification_pool.py",
                                     root / "src/sova/adapters/sandbox/trivy_image.py",
                                     root / "src/sova/adapters/kubernetes/image_patch.py",
                                     root / "src/sova/adapters/kubernetes/image_patch_runtime.py"])
        if args.local_scanned_runtime:
            measured_sources.append(root / "tests/qualification_kind_scanner.py")
    if args.suite == "protection":
        tests = ["tests/integration/test_live_postgres_protection_parity.py",
                 "tests/security/integration/test_postgres_protection_parity.py",
                 "tests/integration/test_postgres_tls_protection_probe.py"]
        measured_sources.extend([*(root / test for test in tests), root / "tests/postgres_fixtures.py",
                                 root / "src/sova/adapters/tls_protection_probe.py"])
    if args.suite in ("service", "runtime", "worker", "startup"):
        tests.extend(("tests/integration/test_service_api.py",
                      "tests/integration/test_workspace_api.py",
                      "tests/unit/test_workspace_boundaries.py",
                      "tests/unit/test_database_writer_credentials.py",
                      "tests/integration/test_service_control_plane.py",
                      "tests/integration/test_native_program_observation.py",
                      "tests/integration/test_order_service_journey.py",
                      "tests/integration/test_service_worker.py",
                      "tests/integration/test_verifier_grant_impact.py",
                      "tests/integration/test_postgres_real_handoff.py",
                      "tests/integration/test_postgres_change_feed.py",
                      "tests/security/integration/test_postgres_verifier_registry.py"))
        measured_sources.extend([*sorted((root / "src/sova/service").glob("*.py")),
                                 root / "tests/qualification_service.py",
                                 root / "tests/contract_world.py", root / "tests/control_plane_support.py",
                                 root / "tests/handoff_support.py", root / "tests/handoff_drive.py",
                                 root / "tests/qualification_fixture_placement.py", root / "tests/qualification_fixture_clock.py",
                                 root / "tests/worker_crash_child.py",
                                 root / "tests/integration/test_postgres_logical_replication.py",
                                 root / "tests/qualification_worker.py",
                                 root / "src/sova/adapters/sql/postgres_verifier_grant_impact_v1.sql",
                                 root / "src/sova/adapters/sql/postgres_program_observation_v1.sql",
                                 *(root / test for test in tests[2:])])
        if args.independent_business:
            measured_sources.extend([root / "tests/integration/test_order_intake.py", root / "tests/postgres_business.py",
                                     root / "src/sova/adapters/postgres_logical_replication.py"])
    if args.suite in ("runtime", "worker", "startup"):
        tests.append("tests/integration/test_service_runtime_journey.py")
        measured_sources.extend([root / "tests/qualification_runtime.py", root / tests[-1]])
    if args.suite in ("worker", "startup"):
        tests.append("tests/integration/test_worker_process_journey.py")
        measured_sources.extend([root / "tests/qualification_worker.py", root / tests[-1]])
    if args.suite == "startup":
        startup_tests = ["tests/unit/test_worker_startup.py",
                         "tests/integration/test_worker_startup_postgres.py"]
        startup_tests.extend("tests/unit/test_service_deployment.py::" + name for name in (
            "test_secrets_are_read_from_mounted_files_never_from_the_environment",
            "test_the_jwks_is_fetched_over_https_except_for_a_loopback_test_issuer",
            "test_a_workers_owner_id_names_its_pod_and_is_new_at_every_start",
            "test_owner_ids_that_name_no_pod_are_never_proved_gone"))
        tests.extend(startup_tests)
        measured_sources.extend(root / test.split("::", 1)[0] for test in startup_tests)
    if args.suite in ("pods", "pod-http"):
        tests = ["tests/integration/test_worker_pod_journey.py"]
        measured_sources.extend([root / "tests/qualification_pods.py", root / tests[0],
                                 root / "tests/qualification_service.py", root / "tests/qualification_diagnostics.py", root / "tests/contract_world.py",
                                 root / "tests/control_plane_support.py", root / "tests/postgres_fixtures.py",
                                 root / "tests/postgres_business.py", root / "tests/handoff_drive.py",
                                 *sorted((root / "src/sova/service").glob("*.py"))])
        if args.suite == "pod-http":
            tests = ["tests/integration/test_worker_pod_http_journey.py"]
            measured_sources.extend([root / tests[0], root / "tests/qualification_timing.py", root / "tests/qualification_pod_http.py",
                                     root / "tests/qualification_order_pod.py", root / "tests/qualification_load_client.py",
                                     root / "examples/qualification/orders-pod-https-postgres-v1.json"])
            if args.http_mode:
                measured_sources.append(root / "examples/qualification" / ("orders-lookup-backpressure-v4.json"
                    if args.http_mode == "ready_backpressure" else "orders-ready-target-v3.json"
                    if args.http_mode.startswith("ready_") else "orders-pod-https-comparison-v2.json"))
    if args.suite == "authority":
        tests = ["tests/integration/test_authority_read_concurrency.py",
                 "tests/integration/test_postgres_handoff_authority.py",
                 "tests/integration/test_postgres_probe_views.py",
                 "tests/integration/test_s3_authority_witness.py",
                 "tests/unit/test_authority_witness.py",
                 "tests/unit/test_file_witness_concurrency.py",
                 "tests/integration/test_qualification_diagnostics.py",
                 "tests/integration/test_postgres_failback.py",
                 "tests/integration/test_postgres_handoff_escalation.py",
                 "tests/integration/test_postgres_handoff_audit_retention.py"]
        measured_sources.extend([*(root / t for t in tests), root / "tests/handoff_support.py",
                                 root / "src/sova/adapters/postgres_handoff_authority.py",
                                 root / "src/sova/adapters/postgres_handoff_probes.py",
                                 root / "src/sova/adapters/postgres_execution.py",
                                 root / "src/sova/adapters/file_authority_witness.py",
                                 root / "src/sova/adapters/s3_authority_witness.py",
                                 root / "tests/qualification_diagnostics.py"])
    if args.suite == "bootstrap":
        tests = ["tests/integration/test_database_bootstrap.py",
                 "tests/integration/test_order_service_journey.py"]
        measured_sources.extend([*(root / t for t in tests), root / "tests/qualification_service.py",
                                 root / "tests/qualification_diagnostics.py", root / "tests/postgres_business.py",
                                 root / "tests/contract_world.py", root / "tests/control_plane_support.py"])
    if args.suite == "clocks":
        tests = ["tests/unit/test_qualification_clock.py", "tests/integration/test_clock_observation_postgres.py"]
        measured_sources.extend(root / t for t in tests)
    if args.suite == "backpressure":
        tests = ["tests/unit/test_lookup_backpressure_config.py", "tests/integration/test_order_lookup_backpressure.py",
                 "tests/integration/test_lookup_backpressure_tcp.py", "tests/unit/test_bounded_orders.py",
                 "tests/unit/test_pod_http_metrics.py", "tests/integration/test_bounded_order_http.py"]
        measured_sources.extend([*(root / t for t in tests), root / "tests/qualification_orders.py",
                                 root / "tests/qualification_load_client.py", root / "tests/postgres_fixtures.py",
                                 root / "tests/postgres_business.py"])
    if args.suite == "restore":
        tests = ["tests/integration/test_restore_snapshot_concurrency.py"]
        tests.extend("tests/integration/test_postgres_real_handoff.py::" + t for t in [
            "test_data_really_moves_and_authority_really_changes",
            "test_failback_brings_back_writes_made_on_the_target",
            "test_a_measured_pause_over_budget_requires_failback",
            "test_independence_is_measured_with_the_source_really_unreachable",
            "test_equal_content_in_a_different_row_order_is_equal"])
        measured_sources.extend([*(root / t.split('::', 1)[0] for t in tests),
            root / "src/sova/adapters/postgres_handoff_probes.py", root / "tests/handoff_drive.py",
            root / "tests/postgres_business.py"])
    if args.suite == "timing":
        tests = ['tests/unit/test_qualification_timing.py', 'tests/integration/test_cutover_timing_postgres.py']
        measured_sources.extend([*(root / t for t in tests), root / 'tests/qualification_timing.py',
            root / 'tests/qualification_service.py', root / 'tests/contract_world.py',
            root / 'tests/control_plane_support.py', root / 'tests/handoff_drive.py',
            root / 'tests/postgres_business.py'])
    if args.suite == "profile":
        tests = ['tests/unit/test_qualification_profile.py', 'tests/integration/test_worker_profile_postgres.py']
        measured_sources.extend([*(root / t for t in tests), root / 'tests/qualification_profile.py',
            root / 'tests/qualification_timing.py', root / 'tests/qualification_service.py',
            root / 'tests/contract_world.py', root / 'tests/control_plane_support.py',
            root / 'tests/handoff_drive.py', root / 'tests/postgres_fixtures.py', root / 'tests/postgres_business.py',
            *sorted((root / 'src/sova').rglob('*.py'))])
    if args.suite in ('pool', 'pool-lifecycle'):
        tests = ['tests/integration/test_control_pool_postgres.py']
        measured_sources.extend([root / tests[0], root / 'tests/qualification_pool.py',
            root / 'tests/qualification_timing.py', root / 'tests/qualification_service.py',
            root / 'tests/contract_world.py', root / 'tests/control_plane_support.py',
            root / 'tests/handoff_drive.py', root / 'tests/postgres_fixtures.py', root / 'tests/postgres_business.py',
            root / 'examples/qualification/control-pool-requirements.txt',
            *sorted((root / 'src/sova').rglob('*.py'))])
        if args.suite == 'pool-lifecycle':
            tests.append('tests/integration/test_pool_lifecycle_faults.py')
            measured_sources.extend([root / tests[-1], root / 'tests/qualification_pool_child.py',
                                     root / 'tests/qualification_pool_relay.py'])
    if args.pool_source:
        report['external_pool_source_sha256'] = {str(p.relative_to(args.pool_source)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted((args.pool_source / 'psycopg_pool').glob('*.py'))}
    if args.suite == 'settlement':
        tests = ['tests/integration/test_effect_settlement_recovery.py',
                 'tests/integration/test_worker_process_journey.py',
                 'tests/integration/test_recovery_status.py']
        measured_sources.extend([*(root / t for t in tests), root / 'tests/qualification_settlement.py',
            root / 'demo/native_status_bridge.py',
            root / 'tests/qualification_recovery_browser.py', root / 'tests/qualification_recovery_browser.mjs',
            root / 'demo/security_console.py', root / 'demo/operator_auth.py', root / 'demo/console_web.py',
            root / 'tests/qualification_worker.py', root / 'tests/qualification_runtime.py',
            root / 'tests/qualification_service.py', root / 'tests/qualification_pool_relay.py',
            root / 'tests/postgres_fixtures.py', root / 'tests/postgres_business.py',
            root / 'tests/contract_world.py', root / 'tests/control_plane_support.py', root / 'tests/handoff_drive.py',
            *sorted((root / 'src/sova').rglob('*.py'))])
        if args.browser_tools:
            measured_sources.extend(sorted((root/'console/dist').rglob('*.*')))
            report['browser_driver_lock_sha256'] = hashlib.sha256((args.browser_tools/'package-lock.json').read_bytes()).hexdigest()
            report['browser_executable_sha256'] = hashlib.sha256(args.browser_executable.read_bytes()).hexdigest()
    if args.suite == "physical-recovery":
        tests = ["tests/integration/test_postgres_physical_recovery_worker.py", "tests/integration/test_postgres_execution.py",
                 "tests/integration/test_lifecycle_plans.py", "tests/integration/test_operation_delivery.py",
                 "tests/integration/test_physical_recovery_settlement.py",
                 "tests/integration/test_physical_recovery_observer.py",
                 "tests/unit/test_postgres_physical_recovery.py", "tests/unit/test_sqs_operations.py"]
        measured_sources.extend([*(root / test for test in tests), root / "tests/postgres_fixtures.py",
                                 root / "tests/qualification_fixture_clock.py",
                                 root / "src/sova/service/physical_recovery.py",
                                 root / "src/sova/service/physical_recovery_delivery.py",
                                 root / "src/sova/service/physical_recovery_settlement.py",
                                 root / "src/sova/service/physical_recovery_observer.py",
                                 root / "src/sova/adapters/postgres_recovery_barrier.py",
                                 root / "src/sova/service/quiescence.py",
                                 root / "src/sova/application/execution_recovery.py",
                                 root / "src/sova/adapters/postgres_physical_recovery.py",
                                 root / "src/sova/adapters/postgres_physical_recovery_route.py",
                                 root / "src/sova/adapters/postgres_security_routes.py",
                                 root / "src/sova/adapters/sqs_operations.py",
                                 root / "src/sova/application/operation_delivery.py",
                                 root / "src/sova/service/schema.py",
                                 root / "src/sova/adapters/postgres_effects.py", root / "src/sova/application/plans.py"])
        if args.aws_recovery_artifacts:
            tests.append("tests/integration/test_postgres_cross_host_failover_live.py")
            measured_sources.extend([root / tests[-1], root / "infra/personal-journey/aws_native_trial.py",
                                     root / "infra/personal-journey/aws_direct_trial.py",
                                     root / "infra/personal-journey/aws_recovery_queue.py",
                                     root / "infra/personal-journey/aws_recovery_queue_roles.py",
                                     root / "src/sova/application/outbox.py",
                                     root / "src/sova/qualification/order_app.py",
                                     root / "infra/personal-journey/gcp_rke2_canary.py"])
        if args.aws_recovery_service_process:
            measured_sources.extend([root / "tests/qualification_physical_recovery_process.py",
                                     root / "src/sova/service/physical_recovery_runtime.py",
                                     root / "src/sova/service/main.py"])
    if args.suite == "control-restore":
        tests = ["tests/integration/test_control_database_restore.py",
                 "tests/integration/test_postgres_authority_rollback.py"]
        measured_sources.extend([*(root / test for test in tests), root / "tests/handoff_support.py",
                                 root / "tests/authority_restore_support.py",
                                 root / "src/sova/adapters/postgres_handoff_authority.py",
                                 root / "src/sova/adapters/file_authority_witness.py",
                                 root / "src/sova/domain/handoff_authority.py",
                                 root / "src/sova/application/handoff_coordinator.py",
                                 root / "src/sova/service/control_plane.py"])
    if args.suite == 'history':
        tests = ['tests/integration/test_workspace_change_history.py',
                 'tests/integration/test_workspace_change_history_browser.py',
                 'tests/unit/test_change_history_cursor.py']
        measured_sources.extend([*(root / test for test in tests),
            root / 'tests/qualification_change_history_browser.mjs',
            root / 'tests/integration/test_workspace_api.py',
            root / 'tests/integration/test_service_api.py',
            root / 'tests/integration/test_service_control_plane.py',
            root / 'tests/qualification_workspace_oidc.py',
            root / 'tests/qualification_imported_identity.py',
            root / 'tests/qualification_runtime.py', root / 'tests/qualification_service.py',
            root / 'tests/postgres_fixtures.py', root / 'tests/postgres_business.py',
            *sorted((root / 'src/sova').rglob('*.py')),
            *sorted((root / 'console/src/workspace').glob('*.*')),
            *sorted((root / 'console/dist').rglob('*.*'))])
        report['browser_driver_lock_sha256'] = hashlib.sha256((args.browser_tools/'package-lock.json').read_bytes()).hexdigest()
        report['browser_executable_sha256'] = hashlib.sha256(args.browser_executable.read_bytes()).hexdigest()
    if args.suite == 'journey':
        tests = ['tests/integration/test_workspace_user_journey.py']
        measured_sources.extend([root / tests[0], root / 'tests/qualification_workspace_oidc.py',
            root / 'tests/qualification_workspace_browser.mjs', root / 'tests/keycloak_fixtures.py',
            root / 'tests/qualification_runtime.py', root / 'tests/qualification_service.py',
            root / 'tests/qualification_worker.py', root / 'tests/postgres_fixtures.py',
            root / 'tests/postgres_business.py', root / 'tests/contract_world.py',
            root / 'tests/control_plane_support.py', root / 'tests/handoff_drive.py',
            *sorted((root / 'src/sova').rglob('*.py')),
            *sorted((root / 'console/dist').rglob('*.*'))])
        report['keycloak_image_id'] = args.keycloak_image
        report['browser_driver_lock_sha256'] = hashlib.sha256((args.browser_tools/'package-lock.json').read_bytes()).hexdigest()
        report['browser_executable_sha256'] = hashlib.sha256(args.browser_executable.read_bytes()).hexdigest()
    report["test_files"] = tests
    measured_sources.extend((root / "tests/qualification_postgres.py",
                             root / "tests/qualification_source_integrity.py",
                             *sorted((root / "src/sova").rglob("*.py")),
                             *sorted((root / "src/sova").rglob("*.sql"))))
    report["working_tree_sources_sha256"] = {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in dict.fromkeys(measured_sources)}
    network_created = container_attempted = restore_attempted = source_attempted = False
    restore_container = container + "-target"
    source_container = container + "-business-source"

    def interrupted(signum, frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, interrupted)
    code = 1
    try:
        info = json.loads(docker("image", "inspect", args.image))[0]
        report["architecture"] = info["Architecture"]
        with tempfile.TemporaryDirectory(prefix="sova-mq02-tls-") as temp:
            tls = Path(temp)
            fixture_names = ("source-db.sova.test", "target-db.sova.test") if args.suite == "protection" else (None, None)
            certificates(tls, peer_hostname=fixture_names[0])
            docker("network", "create", "--label", "sova.qualification=" + run, network)
            network_created = report["network_created"] = True
            report["network_mode"] = "run-owned bridge; published on loopback only"
            report["client_authentication"] = "run-owned TLS certificate shared by fixture roles"
            wrapper = ("install -d -m 0700 -o postgres -g postgres /run/sova-tls; "
                       "cp /sova-input/ca.pem /sova-input/server.pem /sova-input/server-key.pem "
                       "/sova-input/pg_hba.conf /run/sova-tls/; "
                       "chown postgres:postgres /run/sova-tls/*; "
                       "chmod 0600 /run/sova-tls/server-key.pem; "
                       'exec docker-entrypoint.sh "$@"')
            if args.suite == "arrivals":
                # The disposable cluster has both business databases. Exercise
                # its replication sender over TLS, even on loopback.
                for name in ("client.pem", "client-key.pem"):
                    (tls / "server" / name).write_bytes((tls / name).read_bytes())
                    (tls / "server" / name).chmod(0o600)
                wrapper = wrapper.replace('exec docker-entrypoint.sh "$@"',
                    'install -m 0600 -o postgres -g postgres /sova-input/client.pem '
                    '/sova-input/client-key.pem /run/sova-tls/; exec docker-entrypoint.sh "$@"')
            def start_database(name, cluster_name, database, directory, *, alias=None, source_certs=False):
                entry = wrapper
                if source_certs:
                    # Only the subscriber receives the replica login's source-CA files.
                    entry = entry.replace('exec docker-entrypoint.sh "$@"',
                        'install -m 0600 -o postgres -g postgres /sova-input/source-ca.pem '
                        '/sova-input/source-client.pem /sova-input/source-client-key.pem /run/sova-tls/; '
                        'exec docker-entrypoint.sh "$@"')
                docker("run", "--detach", "--name", name, "--label", "sova.qualification=" + run,
                       "--network", network, *(["--network-alias", alias] if alias else []),
                       "--publish", "127.0.0.1::5432", "--memory", f"{memory_mib}m", "--cpus", "1",
                       "--pids-limit", "128", "--security-opt", "no-new-privileges",
                       "--tmpfs", f"/var/lib/postgresql/data:rw,nosuid,size={data_mib}m",
                       "--tmpfs", "/run/sova-tls:rw,noexec,nosuid,size=1m",
                       "--mount", f"type=bind,src={directory / 'server'},dst=/sova-input,readonly",
                       "--env", "POSTGRES_DB=" + database, "--env", "POSTGRES_HOST_AUTH_METHOD=trust",
                       "--entrypoint", "sh", args.image, "-ec", entry, "qualification",
                       "postgres", "-c", "cluster_name=" + cluster_name, "-c", "ssl=on",
                       "-c", "ssl_cert_file=/run/sova-tls/server.pem", "-c", "ssl_key_file=/run/sova-tls/server-key.pem",
                       "-c", "ssl_ca_file=/run/sova-tls/ca.pem", "-c", "hba_file=/run/sova-tls/pg_hba.conf",
                       "-c", "wal_level=logical", "-c", "max_prepared_transactions=10")
                port = docker("port", name, "5432/tcp")
                if not re.fullmatch(r"127\.0\.0\.1:[0-9]+", port):
                    raise RuntimeError("The test database must bind one loopback address")
                return make_conninfo(host="localhost", hostaddr="127.0.0.1", port=port.split(":")[1],
                                     user="postgres", dbname=database, connect_timeout=2,
                                     sslmode="verify-full", sslrootcert=str(directory / "ca.pem"),
                                     sslcert=str(directory / "client.pem"), sslkey=str(directory / "client-key.pem"))

            container_attempted = True
            dsn = start_database(container, "sova-persistence-test", "sova_test", tls)
            report["container_created"] = True
            startup_seconds = 120 if args.local_model_config else 45
            report["postgres_startup_budget_seconds"] = startup_seconds
            deadline = time.monotonic() + startup_seconds
            while True:
                try:
                    with psycopg.connect(dsn) as conn:
                        identity = conn.execute("SELECT current_setting('cluster_name'),current_database(),"
                                                "current_setting('server_version'),"
                                                "(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone()
                        if identity[:2] != ("sova-persistence-test", "sova_test") or identity[3] is not True:
                            raise RuntimeError("Wrong database identity or TLS")
                        report["postgres_version"], report["verified_tls"] = identity[2], True
                        break
                except psycopg.OperationalError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Dedicated PostgreSQL did not become ready") from None
                    time.sleep(0.2)
            try:
                with psycopg.connect(dsn, sslcert="", sslkey=""):
                    raise RuntimeError("A client without the run certificate was accepted")
            except psycopg.OperationalError:
                report["missing_client_certificate_denied"] = True
            with psycopg.connect(dsn) as conn:
                assert conn.execute("SELECT 1").fetchone() == (1,)
            env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL")}
            env.update(PYTHONPATH=str(root / "src") + os.pathsep + str(args.security_source.resolve()),
                       AWS_EC2_METADATA_DISABLED="true", SOVA_TEST_POSTGRES_DSN=dsn,
                       SOVA_TEST_QUALIFICATION_ARTIFACTS=str(args.artifacts.resolve()))
            if args.suite in ("journey", "history"):
                env["SOVA_TEST_WORKSPACE_JOURNEY_OWNER"] = run
                if "DOCKER_CONTEXT" in os.environ:
                    env["DOCKER_CONTEXT"] = os.environ["DOCKER_CONTEXT"]
            env.update(witness_env)
            if args.independent_business:
                source_tls, target_tls = tls / "business-source", tls / "business-target"
                source_tls.mkdir(mode=0o700)
                target_tls.mkdir(mode=0o700)
                peer = "orders-source.sova.test"
                certificates(source_tls, peer_hostname=peer)
                certificates(target_tls)
                for name in ("ca.pem", "client.pem", "client-key.pem"):
                    copied = target_tls / "server" / ("source-" + name)
                    copied.write_bytes((source_tls / name).read_bytes())
                    copied.chmod(0o600)
                source_attempted = True
                source_dsn = start_database(source_container, "sova-intake-source", "sova_intake_source", source_tls, alias=peer)
                restore_attempted = True
                target_dsn = start_database(restore_container, "sova-intake-target", "sova_intake_target", target_tls,
                                            source_certs=True)
                env.update(SOVA_TEST_ORDER_INDEPENDENT_SOURCE_DSN=source_dsn, SOVA_TEST_ORDER_INDEPENDENT_TARGET_DSN=target_dsn,
                           SOVA_TEST_ORDER_INDEPENDENT_RUN=run, SOVA_TEST_ORDER_INDEPENDENT_SOURCE_CONTAINER=source_container,
                           DOCKER_CONTEXT=os.environ.get("DOCKER_CONTEXT", ""),
                           SOVA_TEST_POSTGRES_REPLICATION_CONNINFO=make_conninfo(host=peer, port=5432, connect_timeout=3,
                               sslmode="verify-full", sslrootcert="/run/sova-tls/source-ca.pem",
                               sslcert="/run/sova-tls/source-client.pem", sslkey="/run/sova-tls/source-client-key.pem"))
            if args.suite == "arrivals":
                env["SOVA_TEST_POSTGRES_REPLICATION_CONNINFO"] = make_conninfo(
                    host="localhost", hostaddr="127.0.0.1", user="postgres", connect_timeout=2,
                    sslmode="verify-full", sslrootcert="/run/sova-tls/ca.pem",
                    sslcert="/run/sova-tls/client.pem", sslkey="/run/sova-tls/client-key.pem")
            if args.suite in ("control-restore", "protection"):
                restore_tls = tls / "restore"
                restore_tls.mkdir(mode=0o700)
                certificates(restore_tls, peer_hostname=fixture_names[1])
                restore_attempted = True
                restored_dsn = start_database(restore_container, "sova-persistence-target-test", "sova_target_test", restore_tls)
                deadline = time.monotonic() + 45
                while True:
                    try:
                        with psycopg.connect(restored_dsn) as conn:
                            assert conn.execute("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone() == (True,)
                        break
                    except psycopg.OperationalError:
                        if time.monotonic() >= deadline:
                            raise RuntimeError("Dedicated restore database did not become ready") from None
                        time.sleep(.2)
                env.update(SOVA_TEST_SECOND_POSTGRES_DSN=restored_dsn, SOVA_TEST_CONTROL_SOURCE_CONTAINER=container,
                           SOVA_TEST_CONTROL_RESTORE_CONTAINER=restore_container, SOVA_TEST_CONTROL_RUN=run,
                           SOVA_TEST_CONTROL_DOCKER_CONTEXT=os.environ.get("DOCKER_CONTEXT", ""))
                if args.suite == "protection":
                    env["SOVA_TEST_LIVE_PROTECTION"] = "1"
            if args.suite == "telemetry":
                env.update(SOVA_TEST_COLLECTOR="1", SOVA_TEST_OTLP_POSTGRES="1",
                           DOCKER_CONTEXT=os.environ.get("DOCKER_CONTEXT", ""))
                if "SOVA_TEST_COLLECTOR_IMAGE" in os.environ:
                    env["SOVA_TEST_COLLECTOR_IMAGE"] = os.environ["SOVA_TEST_COLLECTOR_IMAGE"]
                if "SOVA_TEST_PROMETHEUS_IMAGE" in os.environ:
                    env["SOVA_TEST_PROMETHEUS_IMAGE"] = os.environ["SOVA_TEST_PROMETHEUS_IMAGE"]
            if args.pool_source:
                env['PYTHONPATH'] += os.pathsep + str(args.pool_source.resolve())
                env["SOVA_TEST_CONTROL_POOL_PINNED"] = "1"
            if args.aws_recovery_artifacts:
                env["PYTHONPATH"] += os.pathsep + str(root / "infra/personal-journey")
                env["SOVA_TEST_AWS_PG_FAILOVER_ARTIFACTS"] = str(args.aws_recovery_artifacts.resolve())
                if args.aws_recovery_lose_promotion_reply:
                    env["SOVA_TEST_AWS_PG_FAILOVER_LOST_REPLY"] = "1"
                if args.aws_recovery_signed_settlement:
                    env["SOVA_TEST_AWS_PG_FAILOVER_SIGNED_SETTLEMENT"] = "1"
                if args.aws_recovery_service_process:
                    env["SOVA_TEST_AWS_PG_FAILOVER_SERVICE"] = "1"
            if args.browser_tools:
                env.update(SOVA_TEST_RECOVERY_BROWSER_TOOLS=str(args.browser_tools),
                           SOVA_TEST_RECOVERY_BROWSER_EXECUTABLE=str(args.browser_executable),
                           SOVA_TEST_RECOVERY_BROWSER_NODE=str(args.browser_node))
            if args.keycloak_image:
                env['SOVA_TEST_JOURNEY_KEYCLOAK_IMAGE'] = args.keycloak_image
            if args.suite in {"history", "journey"} and args.keycloak_image == OPTIMIZED_IMAGE:
                env["SOVA_TEST_JOURNEY_IDENTITY_SETUP"] = "realm-import"
            if args.local_model_config:
                env["SOVA_TEST_LOCAL_MODEL_CONFIG"] = str(args.local_model_config.resolve())
            if args.local_model_quality:
                env["SOVA_TEST_LOCAL_MODEL_QUALITY"] = "1"
            if args.local_model_multilingual:
                env["SOVA_TEST_LOCAL_MODEL_MULTILINGUAL"] = "1"
            if args.local_alert_runtime:
                env["SOVA_TEST_LOCAL_ALERT_RUNTIME"] = str(args.local_alert_runtime.resolve())
            if args.independent_dispatchers:
                env["SOVA_TEST_INDEPENDENT_DISPATCHERS"] = "1"
            if args.intake_admin_pool:
                env["SOVA_TEST_INTAKE_ADMIN_POOL"] = "1"
            if args.intake_control_pool:
                env["SOVA_TEST_INTAKE_CONTROL_POOL"] = "1"
            if args.intake_load_profile:
                env["SOVA_TEST_INTAKE_LOAD_PROFILE"] = args.intake_load_profile
            if args.intake_store_pool:
                env["SOVA_TEST_INTAKE_STORE_POOL"] = "1"
            if args.independent_intake_client:
                env["SOVA_TEST_INDEPENDENT_INTAKE_CLIENT"] = "1"
            if args.local_harbor_runtime:
                env.update(SOVA_TEST_LOCAL_HARBOR_RUNTIME=str(args.local_harbor_runtime.resolve()),
                           DOCKER_CONTEXT=os.environ.get("DOCKER_CONTEXT", ""))
            if args.local_scanned_runtime:
                env.update(SOVA_TEST_LOCAL_SCANNED_RUNTIME=str(args.local_scanned_runtime.resolve()),
                           SOVA_TEST_LOCAL_TRIVY=str(args.local_trivy.resolve()),
                           DOCKER_CONTEXT=os.environ.get("DOCKER_CONTEXT", ""))
            if args.suite in ("pods", "pod-http"):
                env.update(SOVA_TEST_QUALIFICATION_RUN=run,
                           SOVA_TEST_QUALIFICATION_DOCKER_NETWORK=network,
                           SOVA_TEST_QUALIFICATION_PG_CONTAINER=container,
                           SOVA_TEST_QUALIFICATION_SECURITY_SOURCE=str(args.security_source.resolve().parent))
                if args.http_mode:
                    env["SOVA_TEST_HTTP_MODE"] = args.http_mode
            clocks = ClockWatch(dsn)
            try:
                clocks.start()
                code = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                                       *(["-s"] if args.suite in ("pods", "pod-http") or args.aws_recovery_artifacts else []), *tests,
                                       *(["-k", args.case_filter, "--tb=short"] if args.case_filter else []),
                                       *(["--tb=short"] if args.aws_recovery_artifacts else []),
                                       "--junitxml=" + str(args.artifacts.resolve() / "results.xml")],
                                      cwd=root, env=env, check=False).returncode
                report["pytest_exit_code"] = code
                if code == 0 and args.local_alert_runtime:
                    attachment = args.case_filter == "actual_attachment_unavailability_alerts"
                    directory = "attachment-alert-delivery" if attachment else "application-alert-delivery"
                    artifact = args.artifacts / directory / "qualification.json"
                    raw = artifact.read_bytes()
                    result = json.loads(raw)
                    if (result.get("source_samples") != "application-http-through-collector"
                            or not all(result.get(key) is True for key in (
                                "scoped_api_firing_seen", "containers_removed", "network_removed"))):
                        raise RuntimeError("No application-bound notification and cleanup evidence")
                    key = "attachment_alert_evidence_sha256" if attachment else "application_alert_evidence_sha256"
                    report[key] = hashlib.sha256(raw).hexdigest()
                if code == 0 and args.local_harbor_runtime:
                    artifact = args.artifacts / "approved-kind-restoration.json"
                    raw = artifact.read_bytes()
                    restored = json.loads(raw)
                    if (restored.get("production_qualification_issued") is not False
                            or not all(restored.get(key) is True for key in (
                                "independent_approval_required", "previous_effect_retained",
                                "restored_http_bytes_confirmed", "verified_previous_image_scan",
                            ))):
                        raise RuntimeError("Missing independently approved restoration evidence")
                    report["kind_restoration_evidence_sha256"] = hashlib.sha256(raw).hexdigest()
                if code == 0 and args.independent_business and args.suite == "intake":
                    files = {
                        "durable-order-independent.json": ("three_distinct_servers", "logical_replication_tls",
                            "source_unavailable", "post_source_stop_confirmed", "independent_order_readback"),
                        "durable-order-independent-arrivals.json": ("independent_business_servers",
                            "matching_receipt_ids", "matching_committed_amounts", "accepted_while_old_writer_fenced"),
                    }
                    evidence = {}
                    for filename, required in files.items():
                        path = args.artifacts / filename
                        if path.is_file():
                            raw = path.read_bytes()
                            outcomes = json.loads(raw)
                            if args.independent_dispatchers and (outcomes.get("independent_dispatch_processes") != 2
                                                                 or outcomes.get("dispatcher_processes_cleaned_up") is not True):
                                raise RuntimeError("The independent order workers were not exercised and cleaned up")
                            if args.intake_admin_pool and outcomes.get("handoff_admin_pool") is not True:
                                raise RuntimeError("The administrative connection pool was not exercised")
                            if args.intake_control_pool and outcomes.get("handoff_control_pool") is not True:
                                raise RuntimeError("The tenant-scoped control plane connection pool was not exercised")
                            if args.intake_load_profile and (
                                outcomes.get("load_profile") != args.intake_load_profile
                                or outcomes.get("scheduled") != INTAKE_LOAD_PROFILES[args.intake_load_profile][0]
                                or outcomes.get("offered_schedule_met") is not True
                            ):
                                raise RuntimeError("The requested independent offered load was not exercised")
                            if args.intake_store_pool and (
                                outcomes.get("pooled_dispatch_processes") != 2
                                or not 0 < outcomes.get("intake_db_connections_opened", 0) < outcomes.get("scheduled", 0)
                            ):
                                raise RuntimeError("The requested pooled intake and dispatch were not observed")
                            if args.independent_intake_client and outcomes.get("separate_client_process") is not True:
                                raise RuntimeError("The offered-load client was not independently scheduled")
                            if (not all(outcomes.get(key) is True for key in required)
                                    or outcomes.get("handoff_state", outcomes.get("cutover_state")) != "HANDOFF_COMPLETE"):
                                raise RuntimeError(f"Independent intake evidence failed checks: {filename}")
                            evidence[filename] = hashlib.sha256(raw).hexdigest()
                    if not evidence or (not args.case_filter and len(evidence) != len(files)):
                        raise RuntimeError("Independent intake did not record the requested observations")
                    report["independent_intake_evidence_sha256"] = evidence
                if code == 0 and args.independent_business and args.suite == "service":
                    raw = (args.artifacts / "service-handoff-and-failback-independent.json").read_bytes()
                    outcomes = json.loads(raw)
                    if (outcomes["independent_business_servers"] is not True
                            or outcomes["returned_status"]["state"] != "HANDOFF_COMPLETE"
                            or outcomes["measurement"]["data_integrity"] != "SATISFIED"
                            or outcomes["measurement"]["counts"]["confirmed_requests"] != 4):
                        raise RuntimeError("Independent failback was not reconciled to the original database")
                    report["independent_failback_evidence_sha256"] = hashlib.sha256(raw).hexdigest()
                if code == 0 and args.local_harbor_runtime:
                    raw = (args.artifacts / "harbor-kind-promotion.json").read_bytes()
                    observations = json.loads(raw)
                    if not all(observations.get(key) is True for key in (
                            "exact_http_bytes_confirmed", "signed_guard_admitted", "execution_recorded",
                            "bound_independent_dependency_scan")):
                        raise RuntimeError("Harbor trial did not prove its actual Kubernetes promotion")
                    report["local_harbor_runtime_sha256"] = hashlib.sha256(raw).hexdigest()
                if code == 0 and args.local_scanned_runtime:
                    raw = (args.artifacts / "scanner-backed-kind-remediation.json").read_bytes()
                    observed = json.loads(raw)
                    if (observed["before"]["counts"]["HIGH"] < 1 or observed["post_rollout_findings"] != 0
                            or observed["production_qualification_issued"] is not False
                            or not all(observed.get(key) is True for key in (
                                "effective_approval_required", "vulnerable_rollback_refused", "actual_http_bytes_verified",
                            ))):
                        raise RuntimeError("Missing runtime qualification and rejected rollback")
                    report["scanner_backed_remediation_sha256"] = hashlib.sha256(raw).hexdigest()
                if code == 0 and args.local_object_witness:
                    result = ElementTree.parse(args.artifacts / "results.xml")
                    completed = [test.get("name") for test in result.findall(".//testcase")
                                 if all(test.find(outcome) is None for outcome in ("skipped", "failure", "error"))]
                    if "test_a_restored_authority_database_is_caught_by_the_locked_witness" not in completed:
                        raise RuntimeError("Object Lock run did not execute the database restore control")
                    report["object_lock_restore_control_checked"] = True
                if code == 0 and args.suite == "control-restore":
                    raw = (args.artifacts / "control-restore.json").read_bytes()
                    restored = json.loads(raw)
                    if not all(restored.get(key) is True for key in (
                            "restored_separate_cluster", "restored_plan_and_approval", "stale_original_denied",
                            "previously_issued_effect_denied",
                            "restored_execution_lease_expired",
                            "restored_commands_denied_before_evidence", "reconciled_with_fresh_signed_evidence",
                    )):
                        raise RuntimeError("Control restore completed without all recovery observations")
                    report["control_restore_artifact_sha256"] = hashlib.sha256(raw).hexdigest()
                if code == 0 and args.aws_recovery_artifacts:
                    raw = (args.aws_recovery_artifacts / "result.json").read_bytes()
                    recovery = json.loads(raw)
                    failover = recovery.get("failover", {})
                    if (not all(recovery.get(key) is True for key in (
                                "aws_cleanup_verified", "sqs_cleanup_verified", "sqs_roles_cleanup_verified",
                                "sqs_roles_isolated",
                            )) or recovery.get("sqs_runtime_permission_denials") != 3
                            or not all(failover.get(key) is True for key in (
                                "verified_recovery_evidence_from_postgres", "sqs_outbox_deferred_before_fence",
                                "sqs_duplicate_acknowledged", "postgres_bound_https_route",
                            ))):
                        raise RuntimeError("AWS recovery run did not complete and clean its real resources")
                    if args.aws_recovery_lose_promotion_reply and not all(failover.get(key) is True for key in (
                            "lost_promotion_reply", "mutation_blocked_before_settlement", "original_receipt_recovered",
                    )):
                        raise RuntimeError("AWS recovery run did not prove lost-reply settlement")
                    if args.aws_recovery_signed_settlement and not failover.get("independent_settlement_readback"):
                        raise RuntimeError("AWS recovery did not prove independent settlement validation")
                    if args.aws_recovery_service_process and (
                        failover.get("service_processes") != 3 or not failover.get("service_duplicate_acknowledged")
                    ):
                        raise RuntimeError("AWS recovery did not prove service restart and duplicate delivery")
                    report["aws_recovery_artifact_sha256"] = hashlib.sha256(raw).hexdigest()
                report["database_filesystem_usage"] = docker(
                    "exec", container, "df", "-k", "/var/lib/postgresql/data").splitlines()
                if code:
                    logs = subprocess.run(["docker", "logs", "--tail", "200", container],
                                          capture_output=True, text=True)
                    (args.artifacts / "postgres-test-failure.log").write_text(logs.stdout + logs.stderr)
            finally:
                report["clock_checks"] = clocks.stop()
            if not report["clock_checks"]["passed"]:
                report["environment_error"] = "host_database_clock_skew_or_sample_failure"
                code = 1
    except BaseException as error:
        report["failure_type"] = type(error).__name__
        if container_attempted:
            state = subprocess.run(["docker", "inspect", container], capture_output=True, text=True)
            if state.returncode == 0:
                actual = json.loads(state.stdout)[0]
                report["container_state"] = {k: actual["State"][k] for k in ("Status", "ExitCode", "OOMKilled")}
                report["port_bindings"] = actual["NetworkSettings"].get("Ports")
            logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
            (args.artifacts / "postgres-setup.log").write_text(logs.stdout + logs.stderr)
        raise
    finally:
        # Names alone are not authority to delete anything.
        for attempted, name, key in ((container_attempted, container, "container_removed"),
                                     (source_attempted, source_container, "business_source_container_removed"),
                                     (restore_attempted, restore_container, "restore_container_removed")):
            if not attempted:
                continue
            found = subprocess.run(["docker", "inspect", name], text=True, capture_output=True)
            if found.returncode == 0:
                actual = json.loads(found.stdout)[0]
                if actual["Config"].get("Labels", {}).get("sova.qualification") != run:
                    raise RuntimeError("Refusing to remove an unowned container")
                docker("rm", "--force", name)
                report[key] = True
        if network_created:
            actual = json.loads(docker("network", "inspect", network))[0]
            if actual.get("Labels", {}).get("sova.qualification") != run:
                raise RuntimeError("Refusing to remove an unowned network")
            docker("network", "rm", network)
            report["network_removed"] = True
        if args.suite in ("journey", "history"):
            try:
                report["orphaned_identity_removed"] = remove_owned_workspace_identity(run)
            except (RuntimeError, subprocess.CalledProcessError, ValueError, KeyError):
                report["identity_cleanup_failed"] = True
                code = 1
        changed = changed_sources(root, report["working_tree_sources_sha256"])
        report["source_changes_detected"] = changed
        if changed:
            code = 1
        (args.artifacts / "run.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
