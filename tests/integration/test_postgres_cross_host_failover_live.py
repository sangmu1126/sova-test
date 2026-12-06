"""Opt-in EC2 host loss with a synchronous PostgreSQL standby in the Linux VM."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
from threading import Event
import time
from types import SimpleNamespace
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.responses import JSONResponse
import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
import pytest

from qualification_fixture_clock import observed_database_time
from qualification_orders import application, serve
from qualification_physical_recovery_process import RecoveryService
from qualification_postgres import certificates
from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_physical_recovery import (
    PROMOTE, ROUTE, PhysicalRecoveryBinding, ec2_is_terminated,
    promote_registered_standby, read_standby_state,
)
from sova.adapters.postgres_physical_recovery_route import (
    PhysicalRecoveryRouteRegistration, PostgresPhysicalRecoveryRoute,
)
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_security_routes import PostgresSecurityRoutes
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.application.operation_delivery import SQSPhaseWorker
from sova.application.outbox import OutboxRelay
from sova.domain.contracts import ContractError, ResourceScope, canonical_json
from sova.domain.evidence import EvidenceRecord, RevisionSet, VerificationResult
from sova.domain.execution import pending_digest
from sova.domain.operations import OperationRequest
from sova.domain.plans import LifecyclePlan, PlanApproval, PlanPurpose
from sova.domain.signed_evidence import VerifierTrust
from sova.domain.verifier_registry import VerifierTrustChange
from sova.qualification.bounded_orders import BoundedOrderClient, CompletionBudget
from sova.qualification.requests import OrderIntent, RequestJournal
from sova.service.physical_recovery import PhysicalRecoveryWorker, RegisteredPhysicalRecovery
from sova.service.physical_recovery_delivery import PhysicalRecoveryDelivery
from sova.service.physical_recovery_settlement import VERIFIER as SETTLEMENT_VERIFIER, SignedPhysicalRecoverySettlement
from sova.service.quiescence import KubernetesWorkerQuiescence
from sova.service.schema import grant_recovery_route_writer

DIR = os.environ.get("SOVA_TEST_AWS_PG_FAILOVER_ARTIFACTS")
LOSE_REPLY = os.environ.get("SOVA_TEST_AWS_PG_FAILOVER_LOST_REPLY") == "1"
USE_SERVICE = os.environ.get("SOVA_TEST_AWS_PG_FAILOVER_SERVICE") == "1"
SIGNED_SETTLEMENT = os.environ.get("SOVA_TEST_AWS_PG_FAILOVER_SIGNED_SETTLEMENT") == "1"
pytestmark = [pytest.mark.aws_live, pytest.mark.skipif(not DIR, reason="Personal EC2 failover is opt-in")]
ROLE = "sova_trial_replica"
APP = "sova_trial_standby"
RECOVERY_ACTOR = "sova_trial_recovery"
CLIENTS = 8
# Give cold startup and independent verification more time without increasing
# the caller's 30-second deadline or its ceiling of 16 HTTP operations.
LONGER_RETRY_SPACING = USE_SERVICE or SIGNED_SETTLEMENT
CLIENT_BUDGET = CompletionBudget(
    seconds=30, max_attempts=16, attempt_seconds=4, backoff_seconds=.2,
    max_backoff_seconds=1.5 if LONGER_RETRY_SPACING else .8,
    retry_floor_seconds=1.25 if LONGER_RETRY_SPACING else .2,
)


def test_distinct_host_failover_preserves_remote_apply_transactions(tmp_path, postgres_database):
    from aws_direct_trial import ACCOUNT, REGION, AWSPeer, wait_for
    from aws_native_trial import aws_order_source
    from aws_recovery_queue import recovery_queue

    prefix = "sova-cross-host-" + uuid4().hex[:12]
    root = Path(DIR).absolute()
    tmp_path.chmod(0o700)
    mount = ("--mount", f"type=bind,src={tmp_path},dst=/fixture,readonly")
    labels = ("--label", f"io.sova.cross-host-trial={prefix}")
    credential = tmp_path / "replication.pass"
    replica_password = secrets.token_urlsafe(32)
    recovery_password = secrets.token_urlsafe(32)
    tls = tmp_path / "source-ca.pem"
    (tmp_path / "local.conf").write_text("""listen_addresses = '0.0.0.0'
ssl = on
ssl_cert_file = '/trial/target.pem'
ssl_key_file = '/trial/target.key'
synchronous_standby_names = ''
""")
    (tmp_path / "local-hba.conf").write_text(f"""local all postgres peer
hostssl source_orders orders_user 0.0.0.0/0 scram-sha-256
hostssl source_orders {RECOVERY_ACTOR} 0.0.0.0/0 scram-sha-256
""")
    http_tls = tmp_path / "https"
    http_tls.mkdir(mode=0o700)
    certificates(http_tls)
    route_scope = ResourceScope("personal", prefix, "entry", prefix + "-route")
    route_reader_role = "recovery_reader_" + uuid4().hex
    route_writer_role = "recovery_writer_" + uuid4().hex
    ledger_dsn, ledger_role = postgres_database

    def ledger_connect():
        return psycopg.connect(ledger_dsn, user=ledger_role)

    with psycopg.connect(ledger_dsn, autocommit=True) as admin:
        for role in (route_reader_role, route_writer_role):
            admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT").format(
                sql.Identifier(role)))
        reader = sql.Identifier(route_reader_role)
        admin.execute(sql.SQL("GRANT USAGE ON SCHEMA sova_control TO {}").format(reader))
        admin.execute(sql.SQL("GRANT SELECT ON sova_control.security_routes TO {}").format(reader))
        grant_recovery_route_writer(admin, route_writer_role)
    route_store = PostgresSecurityRoutes(ledger_connect, tenant_id="personal")
    route_read_store = PostgresSecurityRoutes(lambda: psycopg.connect(ledger_dsn, user=route_reader_role), tenant_id="personal")
    route_write_store = PostgresSecurityRoutes(lambda: psycopg.connect(ledger_dsn, user=route_writer_role), tenant_id="personal")
    route_registration = PhysicalRecoveryRouteRegistration(route_scope, "aws", "onprem", 1)
    before_route = route_store.register(prefix, route_scope.resource_id, route_registration.source_environment)
    assert before_route == {"environment_id": "aws", "revision": 1, "plan_digest": None}
    bound_reader = None

    def active_database():
        if bound_reader is not None:
            return bound_reader.selection()
        if route_read_store.get(prefix, route_scope.resource_id) == before_route:
            return "source"
        return None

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
            publishing_transport, consuming_transport = stack.enter_context(
                recovery_queue(cloud, record, observe_ec2=USE_SERVICE))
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
                primary.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE").format(
                    sql.Identifier(RECOVERY_ACTOR), sql.Literal(recovery_password),
                ))
                primary.execute(sql.SQL("GRANT CONNECT ON DATABASE source_orders TO {}").format(sql.Identifier(RECOVERY_ACTOR)))
                primary.execute(sql.SQL("GRANT EXECUTE ON FUNCTION pg_control_system(), pg_control_checkpoint(), "
                                        "pg_promote(boolean, integer) TO {}").format(sql.Identifier(RECOVERY_ACTOR)))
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
                recovery_dsn = make_conninfo(target_dsn, user=RECOVERY_ACTOR, password=recovery_password)
                source_dsn = make_conninfo(source.cli_dsn("source", "source_orders", source.app), connect_timeout=2)
                database_dsns = {"source": source_dsn, "target": target_dsn}

                def connect_as(side, role):
                    assert role == source.app
                    if side not in database_dsns:
                        raise psycopg.OperationalError("No admitted writer route")
                    return psycopg.connect(database_dsns[side], target_session_attrs="read-write")

                with connect_as("source", source.app) as writer:
                    assert writer.execute("SHOW synchronous_commit").fetchone() == ("remote_apply",)
                with psycopg.connect(target_dsn) as reader:
                    assert reader.execute("SELECT pg_is_in_recovery(), ssl FROM pg_stat_ssl "
                                          "WHERE pid=pg_backend_pid()").fetchone() == (True, True)
                with pytest.raises(psycopg.OperationalError):
                    connect_as("target", source.app)
                app = application({"app": source.app, "connect_as": connect_as}, SimpleNamespace(get=active_database),
                                  {"tenant_id": "personal", "run_id": prefix}, token)

                @app.get("/ready")
                def writer_readiness():
                    try:
                        selected = active_database()
                        with connect_as(selected, source.app) as conn:
                            ready, = conn.execute("SELECT NOT pg_is_in_recovery() AND NOT "
                                                  "(current_setting('transaction_read_only')::boolean)").fetchone()
                    except psycopg.Error:
                        ready = False
                    if not ready:
                        return JSONResponse({}, status_code=503)
                    return JSONResponse({}, headers={"x-sova-side": selected})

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

            binding_scope = ResourceScope("personal", prefix, "onprem", prefix + "-db")
            with psycopg.connect(recovery_dsn) as conn:
                before = read_standby_state(conn)
            binding = PhysicalRecoveryBinding(binding_scope, route_scope, ACCOUNT, REGION, instance,
                                              system_id, before.timeline, watermark)
            until = datetime.now(UTC) + timedelta(minutes=5)
            binding_revision = binding.steps[0].expected_revision
            plan = LifecyclePlan("db-recovery", "personal", prefix, "recovery-planner", PlanPurpose.RECOVERY,
                RevisionSet(binding_revision, route_registration.fingerprint, binding_revision, binding_revision),
                until, binding.steps, (binding.obligation,), source.source_digest.removeprefix("sha256:"),
                "Personal EC2 outage qualification")
            def observe_route():
                response = client.get("/ready")
                return response.headers.get("x-sova-side") if response.status_code == 200 else None

            bound_reader = PostgresPhysicalRecoveryRoute(route_read_store, binding, plan, route_registration,
                                                         observe=observe_route)
            route = PostgresPhysicalRecoveryRoute(route_write_store, binding, plan, route_registration,
                                                  observe=observe_route)

            repo = PostgresLifecycleRepository(ledger_connect, tenant_id="personal")
            repo.save_plan(plan)
            approval_id = "recovery-approval"
            approval = PlanApproval(plan.fingerprint, "recovery-approver", plan.purpose, until)
            repo.save_approval(prefix, plan.plan_id, approval_id, approval)
            operations = PostgresOperationRepository(repo)
            op = "recovery-operation"
            operations.submit(OperationRequest("personal", prefix, op, plan.plan_id, plan.fingerprint, approval_id, 1,
                                               "recovery-operator", prefix))
            promotions = []
            prior_uid = str(uuid4())
            prior_owner = f"recovery-first.{prior_uid}.abcd1234"
            prior_task_ended = Event()
            provider_returned = Event()

            def state():
                with psycopg.connect(recovery_dsn) as conn:
                    return read_standby_state(conn)

            def promote_once():
                promotions.append(True)
                with psycopg.connect(recovery_dsn, autocommit=True) as conn:
                    promoted = promote_registered_standby(conn, binding, database="source_orders", role=RECOVERY_ACTOR)
                if LOSE_REPLY and promoted:
                    provider_returned.set()
                    raise TimeoutError("Trial discarded the reply after real PostgreSQL promotion")
                return promoted

            def ready():
                with connect_as("target", source.app) as conn:
                    return conn.execute("SELECT NOT pg_is_in_recovery() AND NOT "
                                        "(current_setting('transaction_read_only')::boolean)").fetchone()[0]

            signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="recovery-observer", key_id="trial-key")

            def authenticate_approval(current_plan, current_approval):
                if (current_plan, current_approval) != (plan, approval):
                    raise ContractError("Unexpected recovery approval")

            def register(tenant, app_id):
                if (tenant, app_id) == ("personal", prefix):
                    return RegisteredPhysicalRecovery(binding, lambda: ec2_is_terminated(cloud.ec2, binding),
                                                      state, promote_once, route, ready)

            def remote_settled(**observed):
                return (observed["owner_id"] == prior_owner and prior_task_ended.is_set() and provider_returned.is_set()
                        and ec2_is_terminated(cloud.ec2, binding) and state().in_recovery is False)

            quiescence = KubernetesWorkerQuiescence(
                pod_running=lambda name, uid: not prior_task_ended.is_set()
                if (name, uid) == ("recovery-first", prior_uid) else None,
                requests_settled=remote_settled, clock=repo.clock,
            ) if LOSE_REPLY else None
            if SIGNED_SETTLEMENT:
                settlement_signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(),
                    issuer_id="settlement-observer", key_id="settlement-test-key")
                quiescence = SignedPhysicalRecoverySettlement(repo, plan=plan, scope=binding.standby,
                    operation_id=op, issuer_id=settlement_signer.issuer_id, public_key=settlement_signer.public_key_hex)
            worker = PhysicalRecoveryWorker(repo, registration_for=register, evidence_issuer=signer.issuer_id,
                authenticate_approval=authenticate_approval, governance_guard=lambda _plan, _now: until,
                quiescence=quiescence)
            consumer = SQSPhaseWorker(consuming_transport, PhysicalRecoveryDelivery(worker), defer_seconds=5)
            relay = OutboxRelay(operations, publishing_transport)
            event = operations.get_event(prefix, op)
            sent = relay.publish_one(prefix, "recovery-relay")
            assert sent.event_id == event.event_id
            assert relay.publish_one(prefix, "recovery-relay") is None
            if USE_SERVICE:
                service = RecoveryService(tmp_path / "worker-process", binding=binding, route=route_registration,
                    queue=consuming_transport.registration, plan=plan, operation=op, approval=approval_id,
                    issuer=signer.issuer_id, credentials=consuming_transport.client._request_signer._credentials.get_frozen_credentials(),
                    ledger=make_conninfo(ledger_dsn, user=ledger_role),
                    routing=make_conninfo(ledger_dsn, user=route_writer_role), standby=recovery_dsn,
                    application=target_dsn, origin=origin, ca=(http_tls / "ca.pem").read_text(), token=token)
                stack.callback(service.clear_private_inputs)
                with service.launch() as process:
                    process.wait_for_outcome("waiting_for_terminal_fence")
                    process.check_ready()
                assert process.process.returncode == 0
            else:
                pending = consumer.poll_once(owner_id="recovery-worker", wait_seconds=8)
                assert not pending.acknowledge and pending.status == "waiting_for_terminal_fence"
            assert not promotions and route.get() == "source"
            started = time.monotonic()
            cloud.ec2.terminate_instances(InstanceIds=[instance])
            wait_for(lambda: ec2_is_terminated(cloud.ec2, binding), bool, seconds=150)
            fenced = time.monotonic()
            assert route.selection() == "source" and route.get() is None
            observation = binding.check_standby(state(), in_recovery=True)
            observed_at = observed_database_time(ledger_connect)
            facts = {"fence": "terminated", "binding": binding_revision, **asdict(observation)}
            artifact = PostgresEvidenceObservations(ledger_connect, tenant_id="personal").record(
                prefix, binding.obligation.obligation_id, facts)
            evidence = EvidenceRecord("fence-and-wal", binding.obligation.obligation_id, binding.standby,
                plan.revisions, binding.obligation.verifier_version, observed_at, until, VerificationResult.PASS,
                "recovery-observation", artifact)
            envelope = signer.sign(evidence, issued_at=observed_at)
            trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (binding.standby,),
                                  (binding.obligation.verifier_version,), observed_at, until)
            PostgresVerifierRegistry(ledger_connect, tenant_id="personal", application_id=prefix).publish(
                VerifierTrustChange("personal", prefix, 1, trust, "observer-requester", "observer-approver",
                                    "Independent recovery verifier for one test", observed_at, until))
            PostgresSignedEvidence(ledger_connect, tenant_id="personal").save_envelope(envelope)
            if LOSE_REPLY:
                with ThreadPoolExecutor(max_workers=1) as prior:
                    uncertain = prior.submit(consumer.poll_once, owner_id=prior_owner, wait_seconds=20).result(timeout=35)
                prior_task_ended.set()
                assert not uncertain.acknowledge and uncertain.status == "waiting_for_effect_reconciliation"
                assert len(promotions) == 1 and state().in_recovery is False and route.selection() == "source"

                def previous_effect():
                    with repo.transaction() as conn:
                        return conn.execute("""SELECT fingerprint,status FROM sova_control.effects
                            WHERE application_id=%s AND command_document->>'step_id'=%s""", (prefix, PROMOTE)).fetchone()

                original_fingerprint, status = previous_effect()
                assert status == "unknown"
                waiting = consumer.poll_once(owner_id="too-early-worker", wait_seconds=20)
                assert not waiting.acknowledge and waiting.status == "waiting_for_worker"
                assert route.selection() == "source" and previous_effect() == (original_fingerprint, "unknown")

                def expired():
                    with repo.transaction() as conn:
                        return conn.execute("""SELECT valid_until<=clock_timestamp() FROM sova_control.app_execution
                            WHERE application_id=%s AND owner_id=%s""", (prefix, prior_owner)).fetchone() == (True,)

                wait_for(expired, bool, seconds=100)
                assert provider_returned.is_set() and prior_task_ended.is_set()
                if SIGNED_SETTLEMENT:
                    unsigned = consumer.poll_once(owner_id="before-settlement-signature", wait_seconds=20)
                    assert not unsigned.acknowledge and unsigned.status == "waiting_for_effect_reconciliation"
                    assert previous_effect() == (original_fingerprint, "unknown") and route.selection() == "source"
                    with repo.transaction() as conn:
                        owner, epoch = conn.execute("""SELECT owner_id,epoch FROM sova_control.app_execution
                            WHERE application_id=%s AND operation_id=%s""", (prefix, op)).fetchone()
                    assert remote_settled(owner_id=owner)
                    settlement_artifact = PostgresEvidenceObservations(ledger_connect, tenant_id="personal").record(
                        prefix, quiescence.obligation, {"operation_id": op, "owner_id": owner, "epoch": epoch,
                            "plan_digest": plan.fingerprint, "pending_effects_digest": pending_digest((original_fingerprint,)),
                            "previous_worker_stopped": prior_task_ended.is_set(), "remote_requests_settled": provider_returned.is_set()})
                    at = observed_database_time(ledger_connect)
                    settlement_trust = VerifierTrust(settlement_signer.issuer_id, settlement_signer.key_id,
                        settlement_signer.public_key_hex, (binding.standby,), (SETTLEMENT_VERIFIER,), at, until)
                    PostgresVerifierRegistry(ledger_connect, tenant_id="personal", application_id=prefix).publish(
                        VerifierTrustChange("personal", prefix, 1, settlement_trust, "settlement-requester",
                            "settlement-approver", "Pin the independent verifier for the lost reply trial", at, until))
                    settlement = EvidenceRecord("previous-mutation-settled", quiescence.obligation, binding.standby,
                        plan.revisions, SETTLEMENT_VERIFIER, at, until, VerificationResult.PASS, "settled-effect", settlement_artifact)
                    PostgresSignedEvidence(ledger_connect, tenant_id="personal").save_envelope(settlement_signer.sign(settlement, issued_at=at))

            initial_rejected = set()
            all_rejected = Event()
            budget = CLIENT_BUDGET

            def client_wave():
                async def run():
                    profile = sha256(canonical_json({"budget": asdict(budget), "clients": CLIENTS}).encode()).hexdigest()
                    journal = RequestJournal.create(root / "recovery-clients.sqlite", run_id=prefix,
                                                    tenant_id="personal", profile_digest=profile)

                    def observe(attempt):
                        if attempt["sequence"] == 1 and attempt["status"] == 503:
                            initial_rejected.add(attempt["request_id"])
                            if len(initial_rejected) == CLIENTS:
                                all_rejected.set()

                    try:
                        async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=str(http_tls / "ca.pem")),
                                                     trust_env=False) as connection:
                            bounded = BoundedOrderClient(origin, bearer_token=token, journal=journal, client=connection,
                                                         budget=budget, observer=observe)
                            return await asyncio.gather(*(bounded.complete(OrderIntent(
                                f"trial-{n}", "cloud-failover", f"trial-{n}", "12.34",
                            )) for n in range(33, 33 + CLIENTS)))
                    finally:
                        journal.close()

                return asyncio.run(run())

            with ThreadPoolExecutor(max_workers=1) as client_pool:
                clients = client_pool.submit(client_wave)
                assert all_rejected.wait(10), "Each independent client's first request must observe the outage"
                rejected = time.monotonic()
                if USE_SERVICE:
                    with service.launch() as process:
                        process.wait_for_outcome("recovery_effects_confirmed")
                        process.check_ready()
                        route_seconds = round(time.monotonic() - started, 3)
                        results = clients.result(timeout=30)
                    assert process.process.returncode == 0
                else:
                    outcome = consumer.poll_once(owner_id="recovery-worker", wait_seconds=20)
                    assert outcome.acknowledge and outcome.status == "recovery_effects_confirmed"
                    assert set(outcome.result["receipts"]) == {PROMOTE, ROUTE}
                    if LOSE_REPLY:
                        assert outcome.result["receipts"][PROMOTE] == original_fingerprint
                        assert previous_effect() == (original_fingerprint, "confirmed_applied")
                    assert len(promotions) == 1
                    route_seconds = round(time.monotonic() - started, 3)
                    results = clients.result(timeout=30)
            assert route.get() == "target"
            assert route_read_store.get(prefix, route_scope.resource_id) == {
                "environment_id": "onprem", "revision": 2, "plan_digest": plan.fingerprint,
            }
            resent = publishing_transport.publish(event)
            assert resent.event_id == sent.event_id and resent.message_id != sent.message_id
            if USE_SERVICE:
                with service.launch() as process:
                    process.wait_for_outcome("recovery_effects_confirmed")
                assert process.process.returncode == 0
                with repo.transaction() as conn:
                    applied = conn.execute("""SELECT command_document->>'step_id',fingerprint FROM sova_control.effects
                        WHERE application_id=%s AND operation_id=%s AND status='confirmed_applied'""", (prefix, op)).fetchall()
                    assert {row[0] for row in applied} == {PROMOTE, ROUTE}
                    promotion, = (fingerprint for step, fingerprint in applied if step == PROMOTE)
                    mutation_attempts, = conn.execute("""SELECT count(*) FROM sova_control.effect_events events
                        JOIN sova_control.effects effects USING (tenant_id,application_id,idempotency_key)
                        WHERE effects.application_id=%s AND effects.fingerprint=%s AND events.status='in_flight'""",
                        (prefix, promotion)).fetchone()
                assert mutation_attempts == 1
            else:
                duplicate = consumer.poll_once(owner_id="replacement-recovery-worker", wait_seconds=8)
                assert duplicate == outcome and len(promotions) == 1
                mutation_attempts = len(promotions)
            record["client_budget_result"] = {"seconds": budget.seconds, "max_attempts": budget.max_attempts,
                                              "retry_floor_seconds": budget.retry_floor_seconds,
                                              "confirmed": sum(row["result"] == "CONFIRMED" for row in results),
                                              "total": len(results)}
            assert len(results) == CLIENTS and all(row["result"] == "CONFIRMED" for row in results)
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
            observed = standby(matching.replace("SELECT o.id", "SELECT o.id || ':' || o.idempotency_key")).splitlines()
            expected_keys = {f"trial-{i}" for i in range(1, 33 + CLIENTS)}
            assert len(observed) == len(expected_keys) and {row.split(":")[1] for row in observed} == expected_keys
            assert [int(row.split(":")[0]) for row in observed[:32]] == completed
            record["failover"] = {"aws_primary_host_terminated": True, "physical_replication_tls": True,
                                  "synchronous_commit": "remote_apply", "acknowledged_orders": len(completed),
                                  "preserved_orders": len(completed), "recovered_concurrent_orders": CLIENTS,
                                  "initial_503_clients": len(initial_rejected), "final_client_failures": 0,
                                  "verified_recovery_evidence_from_postgres": True,
                                  "client_max_completion_ms": max(row["elapsed_ms"] for row in results),
                                  "promotion_mutations": mutation_attempts,
                                  "sqs_outbox_deferred_before_fence": True, "sqs_duplicate_acknowledged": True,
                                  "postgres_bound_https_route": True,
                                  "same_app_origin": True, "client_replayed_key_once": True,
                                  "first_client_wave_503_seconds": round(rejected - started, 3),
                                  "fencing_seconds": round(fenced - started, 3),
                                  "route_readback_seconds": route_seconds,
                                  "existing_https_read_seconds": read_seconds,
                                  "repeat_https_write_seconds": new_write_seconds}
            if LOSE_REPLY:
                record["failover"].update(lost_promotion_reply=True, mutation_blocked_before_settlement=True,
                                          original_receipt_recovered=True)
            if SIGNED_SETTLEMENT:
                record["failover"]["independent_settlement_readback"] = True
            if USE_SERVICE:
                record["failover"].update(service_processes=service.processes, service_duplicate_acknowledged=True)
            print(json.dumps(record["failover"], sort_keys=True), flush=True)
    finally:
        if owned_containers() == [prefix]:
            docker("rm", "-f", "-v", prefix)
        credential.unlink(missing_ok=True)
        assert not owned_containers()
