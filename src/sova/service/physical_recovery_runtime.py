"""Production assembly for a deployment-pinned physical recovery operation."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import logging
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import threading
import time
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
import httpx
import psycopg
from psycopg.conninfo import conninfo_to_dict

from sova.adapters.kubernetes.https import private_text
from sova.adapters.postgres_handoff_claims import require_no_security_hold
from sova.adapters.postgres_physical_recovery import (
    PhysicalRecoveryBinding, ec2_is_terminated, promote_registered_standby, read_standby_state,
)
from sova.adapters.postgres_physical_recovery_route import PhysicalRecoveryRouteRegistration, PostgresPhysicalRecoveryRoute
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_security_routes import PostgresSecurityRoutes
from sova.adapters.registration.graph_codec import json_document
from sova.adapters.sqs_operations import SQSOperationTransport, SQSQueueRegistration
from sova.application.operation_delivery import SQSPhaseWorker
from sova.domain.contracts import ContractError, ResourceScope, canonical_json, digest, identifier
from sova.domain.operations import OperationEventReference
from sova.service.config import _required
from sova.service.physical_recovery import PhysicalRecoveryWorker, RegisteredPhysicalRecovery
from sova.service.physical_recovery_delivery import PhysicalRecoveryDelivery
from sova.service.physical_recovery_settlement import SignedPhysicalRecoverySettlement
from sova.service.quiescence import pod_owner


log = logging.getLogger("sova.physical_recovery")
RETRY_WITH_NEW_POD = 75


@dataclass(frozen=True, slots=True)
class RecoveryDeployment:
    binding: PhysicalRecoveryBinding
    route: PhysicalRecoveryRouteRegistration
    queue: SQSQueueRegistration
    plan_id: str
    plan_digest: str
    operation_id: str
    approval_id: str
    approver: str
    evidence_issuer: str
    ledger_dsn_file: str
    route_dsn_file: str
    standby_dsn_file: str
    target_app_dsn_file: str
    readback_url: str
    readback_ca_file: str
    readback_ca_sha256: str
    readback_token_file: str
    tenant_header: str = "x-sova-tenant"
    application_header: str = "x-sova-application"
    settlement_issuer: str | None = None
    settlement_public_key: str | None = None
    worker_namespace: str | None = None
    worker_container: str | None = None
    ledger_endpoint_sha256: str | None = None
    standby_endpoint_sha256: str | None = None

    @property
    def guarded(self):
        return self.worker_namespace is not None

    def __post_init__(self):
        for value in (self.plan_id, self.operation_id, self.approval_id, self.approver, self.evidence_issuer):
            identifier(value)
        digest(self.plan_digest)
        digest(self.readback_ca_sha256)
        if self.settlement_issuer is not None or self.settlement_public_key is not None:
            identifier(self.settlement_issuer, "settlement issuer")
            digest(self.settlement_public_key)
            if self.settlement_issuer == self.evidence_issuer:
                raise ContractError("Separate recovery and settlement verifiers required")
        guarded_fields = (self.worker_namespace, self.worker_container,
                          self.ledger_endpoint_sha256, self.standby_endpoint_sha256)
        if any(value is not None for value in guarded_fields):
            if (self.settlement_issuer is None or not all(value is not None for value in guarded_fields)
                    or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value)
                               for value in guarded_fields[:2])):
                raise ContractError("Incomplete guarded recovery registration")
            digest(self.ledger_endpoint_sha256)
            digest(self.standby_endpoint_sha256)
        if (self.tenant_header == self.application_header or any(not re.fullmatch(r"x-[a-z0-9-]{1,50}", header)
                for header in (self.tenant_header, self.application_header))):
            raise ContractError("Distinct scoped readback headers required")
        if (self.binding.route != self.route.scope
                or (self.binding.source_account, self.binding.source_region) != (self.queue.account_id, self.queue.region)
                or self.queue.allowed_tenants != (self.binding.standby.tenant_id,)
                or self.queue.publisher_principal_arn == self.queue.consumer_principal_arn):
            raise ContractError("Queue, route and physical recovery deployment scopes differ")
        endpoint = urlsplit(self.readback_url)
        if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password
                or endpoint.query or endpoint.fragment or not endpoint.path.startswith("/") or endpoint.port == 0):
            raise ContractError("An explicit HTTPS serving readback is required")

    @classmethod
    def from_env(cls, env):
        raw = private_text(_required("SOVA_PHYSICAL_RECOVERY_FILE", env))
        expected = _required("SOVA_PHYSICAL_RECOVERY_SHA256", env)
        digest(expected)
        if sha256(raw.encode()).hexdigest() != expected:
            raise ContractError("Physical recovery registration digest mismatch")
        try:
            document = json_document(raw)
            binding, route, queue = (document.pop(key) for key in ("binding", "route", "queue"))
            binding = PhysicalRecoveryBinding(
                **{**binding, "standby": ResourceScope(**binding["standby"]), "route": ResourceScope(**binding["route"])})
            route = PhysicalRecoveryRouteRegistration(**{**route, "scope": ResourceScope(**route["scope"])})
            queue = SQSQueueRegistration(**{**queue, "allowed_tenants": tuple(queue["allowed_tenants"]),
                "issued_at": datetime.fromisoformat(queue["issued_at"]), "valid_until": datetime.fromisoformat(queue["valid_until"])})
            return cls(binding=binding, route=route, queue=queue, **document)
        except (AttributeError, KeyError, TypeError, ValueError):
            raise ContractError("Invalid physical recovery deployment document") from None


def _db_parameters(path):
    try:
        values = conninfo_to_dict(private_text(path, limit=16384).strip())
    except psycopg.Error:
        raise ContractError("Invalid recovery DSN") from None
    if (values.get("sslmode") != "verify-full" or values.get("service")
            or any(not values.get(key) for key in ("host", "dbname", "user", "sslrootcert"))
            or any("," in values.get(key, "") for key in ("host", "hostaddr", "port"))):
        raise ContractError("A single certificate-verified PostgreSQL endpoint is required")
    return values


def _paired_connections(admin_file, reader_file):
    admin, reader = map(_db_parameters, (admin_file, reader_file))
    for key in ("host", "hostaddr", "port", "dbname", "sslrootcert"):
        if admin.get(key) != reader.get(key):
            raise ContractError("Recovery role endpoints do not name the same database")
    if admin["user"] == reader["user"]:
        raise ContractError("Recovery roles must be separate")
    return admin, reader


def endpoint_fingerprint(values):
    root = Path(values["sslrootcert"])
    with root.open("rb") as source:
        ca = source.read(16385)
    if not ca or len(ca) > 16384:
        raise ContractError("Recovery endpoint requires a bounded explicit CA")
    public = {"host": values["host"], "hostaddr": values.get("hostaddr", ""),
              "port": values.get("port", "5432"), "database": values["dbname"],
              "ca_sha256": sha256(ca).hexdigest()}
    return sha256(canonical_json(public).encode()).hexdigest()


def require_endpoint(values, expected):
    if endpoint_fingerprint(values) != expected:
        raise ContractError("Recovery endpoint differs from the guarded registration")


def worker_identity(deployment, env):
    instance = secrets.token_hex(12)
    if not deployment.guarded:
        return f"physical-recovery-{instance}"
    identity = f"{_required('POD_NAME', env)}.{_required('POD_UID', env)}.{instance}"
    if env.get("POD_NAMESPACE") != deployment.worker_namespace or pod_owner(identity) is None:
        raise ContractError("Guarded recovery worker requires the registered pod identity")
    return identifier(identity)


def _consume_identity(session, queue, sdk):
    account = queue.account_id
    caller = session.client("sts", endpoint_url=f"https://sts.{queue.region}.amazonaws.com",
                            config=sdk, verify=True).get_caller_identity()
    principal = queue.consumer_principal_arn
    assumed = rf"arn:aws:sts::{account}:assumed-role/{re.escape(principal.rsplit('/', 1)[1])}/[^/]+"
    if caller.get("Account") != account or not (
        caller.get("Arn") == principal or (":role/" in principal and re.fullmatch(assumed, caller.get("Arn", "")))
    ):
        raise ContractError("AWS caller differs from the registered queue consumer")


class RecoveryProcess:
    def __init__(self, poller, *, owner_id=None, stop_after_completion=False, retiring=lambda: False):
        self.poller = poller
        self.owner_id = owner_id or f"physical-recovery-{secrets.token_hex(12)}"
        self.stop_after_completion = stop_after_completion
        self.retiring = retiring
        self.progressed = time.monotonic()
        self.stopping = threading.Event()
        self.ready = False

    def run(self):
        while not self.stopping.is_set():
            self.progressed = time.monotonic()
            try:
                outcome = self.poller.poll_once(owner_id=self.owner_id, wait_seconds=5)
            except Exception as error:  # leave the queue's receipt outstanding on any uncertain result
                self.ready = False
                log.warning("recovery poll paused (%s)", type(error).__name__)
                if not self.retiring():
                    self.stopping.wait(2)
            else:
                self.ready = True
                if outcome is not None:
                    log.info("recovery outcome %s", outcome.status)
                    if self.stop_after_completion and outcome.acknowledge and outcome.status == "recovery_effects_confirmed":
                        return 0
            if self.retiring():
                return RETRY_WITH_NEW_POD
        return 0


def run_physical_recovery(env=os.environ, *, health_port=8081):
    from sova.service.main import _health_server, schema_ready

    if type(health_port) is not int or not 1 <= health_port <= 65535:
        raise ContractError("Invalid recovery health port")
    deployment = RecoveryDeployment.from_env(env)
    owner = worker_identity(deployment, env)
    ledger, route_dsn = _paired_connections(deployment.ledger_dsn_file, deployment.route_dsn_file)
    standby, target_app = _paired_connections(deployment.standby_dsn_file, deployment.target_app_dsn_file)
    if deployment.guarded:
        require_endpoint(ledger, deployment.ledger_endpoint_sha256)
        require_endpoint(standby, deployment.standby_endpoint_sha256)

    connection_args = {"connect_timeout": 5, "gssencmode": "disable"} if deployment.guarded else {"connect_timeout": 5}

    def connect():
        return psycopg.connect(**{**ledger, **connection_args})

    if not schema_ready(connect):
        raise ContractError("Recovery control schema migrations are incomplete")
    binding, queue = deployment.binding, deployment.queue
    tenant, app = binding.standby.tenant_id, binding.standby.application_id
    repo = PostgresLifecycleRepository(connect, tenant_id=tenant)
    plan = repo.get_plan(app, deployment.plan_id)
    if plan.fingerprint != deployment.plan_digest:
        raise ContractError("Stored recovery plan differs from its registration")
    session = boto3.Session(region_name=queue.region)
    sdk = Config(connect_timeout=3, read_timeout=12, retries={"total_max_attempts": 2, "mode": "standard"})
    _consume_identity(session, queue, sdk)
    ec2 = session.client("ec2", endpoint_url=f"https://ec2.{queue.region}.amazonaws.com", config=sdk, verify=True)
    sqs = session.client("sqs", endpoint_url=queue.endpoint, config=sdk, verify=True)
    def authenticate(candidate):
        if candidate != queue:
            raise ContractError("Recovery queue differs from the pinned operator registration")

    transport = SQSOperationTransport(queue, sqs, authenticate_registration=authenticate)
    transport.verify()

    ca = private_text(deployment.readback_ca_file, limit=16384)
    if sha256(ca.encode()).hexdigest() != deployment.readback_ca_sha256:
        raise ContractError("Serving readback CA differs from registration")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=ca)
    client = httpx.Client(verify=context, trust_env=False, follow_redirects=False, timeout=4)
    token = private_text(deployment.readback_token_file, limit=4096).strip()
    if not token or any(c in token for c in "\r\n"):
        raise ContractError("A single private readback token is required")

    def observe():
        try:
            headers = {"authorization": f"Bearer {token}", deployment.tenant_header: tenant,
                       deployment.application_header: app}
            with client.stream("GET", deployment.readback_url, headers=headers) as response:
                if response.status_code == 200:
                    side, = response.headers.get_list("x-sova-side")
                    return side if side in ("source", "target") else None
        except (httpx.HTTPError, ValueError):
            return None
        return None

    def inspect():
        with psycopg.connect(**{**standby, **connection_args}) as conn:
            return read_standby_state(conn)

    def promote():
        with psycopg.connect(**{**standby, **connection_args}, autocommit=True) as conn:
            return promote_registered_standby(conn, binding, database=standby["dbname"], role=standby["user"],
                                              guarded=deployment.guarded)

    def ready():
        with psycopg.connect(**{**target_app, **connection_args, "target_session_attrs": "read-write"}) as conn:
            return conn.execute("SELECT NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean").fetchone() == (True,)

    def approved(current, approval):
        saved = repo.get_approval(app, deployment.approval_id)
        if current != plan or saved.approval != approval or saved.revoked or approval.approved_by != deployment.approver:
            raise ContractError("Recovery approval differs from the registered approval")

    def governance(_plan, _now):
        with repo.transaction() as conn:
            require_no_security_hold(conn, connect, tenant, app)
        return min(plan.valid_until, queue.valid_until)

    try:
        routes = PostgresSecurityRoutes(lambda: psycopg.connect(**{**route_dsn, **connection_args}), tenant_id=tenant)
        route = PostgresPhysicalRecoveryRoute(routes, binding, plan, deployment.route, observe=observe,
                                              guarded=deployment.guarded)
        registered = RegisteredPhysicalRecovery(binding, lambda: ec2_is_terminated(ec2, binding), inspect, promote, route, ready)
        settlement = (SignedPhysicalRecoverySettlement(repo, plan=plan, scope=binding.standby,
            operation_id=deployment.operation_id, issuer_id=deployment.settlement_issuer,
            public_key=deployment.settlement_public_key) if deployment.settlement_issuer is not None else None)
        worker = PhysicalRecoveryWorker(repo, registration_for=lambda t, a: registered if (t, a) == (tenant, app) else None,
            evidence_issuer=deployment.evidence_issuer, authenticate_approval=approved, governance_guard=governance,
            quiescence=settlement, retire_on_uncertainty=deployment.guarded)
        event = worker.operations.get_event(app, deployment.operation_id)
        reference = OperationEventReference.from_event(event)
        if (reference.plan_id, reference.plan_digest, reference.approval_id) != (
            deployment.plan_id, deployment.plan_digest, deployment.approval_id,
        ):
            raise ContractError("Outbox operation differs from the registered recovery")
        poller = SQSPhaseWorker(transport, PhysicalRecoveryDelivery(worker, reference=reference), defer_seconds=5)
        process = RecoveryProcess(poller, owner_id=owner, stop_after_completion=deployment.guarded,
                                  retiring=lambda: worker.retirement_requested)
        signal.signal(signal.SIGTERM, lambda *_: process.stopping.set())
        signal.signal(signal.SIGINT, lambda *_: process.stopping.set())
        health = _health_server(process, 100, health_port, host="127.0.0.1")
        try:
            return process.run()
        finally:
            health.shutdown()
            health.server_close()
    finally:
        client.close()
