"""Independently certify a terminated worker and drained PostgreSQL mutations."""

from dataclasses import dataclass
from datetime import datetime
import logging
import os
import re
import signal
import ssl
import threading
import time
from types import SimpleNamespace
from uuid import uuid4

import httpx
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
from sova.adapters.kubernetes.https import private_text
from sova.adapters.postgres_physical_recovery import PROMOTE, ROUTE, read_standby_state
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_recovery_barrier import promotion_key, publisher_key, route_key, try_barrier
from sova.domain.contracts import ContractError, EffectCommand, identifier
from sova.domain.evidence import EvidenceRecord, VerificationResult
from sova.domain.execution import pending_digest
from sova.service.config import _required
from sova.service.physical_recovery_runtime import RecoveryDeployment, _db_parameters, require_endpoint
from sova.service.physical_recovery_settlement import MAX_AGE, VERIFIER, SignedPhysicalRecoverySettlement
from sova.service.quiescence import SERVICE_ACCOUNT, pod_owner


log = logging.getLogger("sova.physical_recovery.observer")


def terminated_pod(document, namespace, name, uid, container):
    """Absence or replacement of a pod is not proof of termination."""
    if type(document) is not dict or document.get("kind") != "Pod":
        return False
    meta, spec, status = (document.get(key) for key in ("metadata", "spec", "status"))
    if (not all(type(record) is dict for record in (meta, spec, status))
            or (meta.get("namespace"), meta.get("name"), meta.get("uid")) != (namespace, name, uid)
            or spec.get("restartPolicy") != "Never" or status.get("phase") not in ("Succeeded", "Failed")
            or status.get("reason") in ("NodeLost", "Unknown", "Evicted")):
        return False
    containers, statuses = spec.get("containers"), status.get("containerStatuses")
    if (type(containers) is not list or type(statuses) is not list
            or not all(type(item) is dict for item in (*containers, *statuses))):
        return False
    workers = [item for item in containers if item.get("name") == container]
    observed = [item for item in statuses if item.get("name") == container]
    if len(workers) != 1 or len(observed) != 1:
        return False
    configured, observed_worker = workers[0], observed[0]
    current = observed_worker.get("state", {})
    if configured.get("restartPolicy") not in (None, "Never") or configured.get("restartPolicyRules"):
        return False
    terminal = current.get("terminated") if type(current) is dict and set(current) == {"terminated"} else None
    if (type(terminal) is not dict or type(terminal.get("exitCode")) is not int
            or type(observed_worker.get("restartCount")) is not int or observed_worker["restartCount"] != 0
            or terminal.get("reason") not in ("Completed", "Error", "OOMKilled")
            or not isinstance(terminal.get("containerID"), str)
            or not re.fullmatch(r"(?:containerd|cri-o|docker)://[0-9a-f]{64}", terminal["containerID"])
            or observed_worker.get("containerID") != terminal["containerID"]):
        return False
    try:
        return datetime.fromisoformat(terminal["finishedAt"]).utcoffset() is not None
    except (KeyError, TypeError, ValueError):
        return False


def kubernetes_terminal_reader(namespace, container, *, root=SERVICE_ACCOUNT):
    context = ssl.create_default_context(cafile=str(root / "ca.crt"))
    client = httpx.Client(verify=context, trust_env=False, follow_redirects=False, timeout=4)

    def observe(name, uid):
        token = (root / "token").read_text().strip()
        response = client.get(f"https://kubernetes.default.svc/api/v1/namespaces/{namespace}/pods/{name}",
                              headers={"Authorization": f"Bearer {token}"})
        if response.status_code == 404:
            return False
        response.raise_for_status()
        return response.status_code == 200 and terminated_pod(response.json(), namespace, name, uid, container)

    return observe, client.close


@dataclass(frozen=True, slots=True)
class PendingDispatch:
    owner: str
    epoch: int
    expires_at: datetime
    command: EffectCommand


class PhysicalRecoveryObserver:
    def __init__(self, deployment, repo, plan, *, standby_connect, worker_terminated, signer):
        if (not deployment.guarded or plan.fingerprint != deployment.plan_digest
                or plan.steps != deployment.binding.steps or deployment.binding.obligation not in plan.obligations
                or plan.revisions.configuration != deployment.route.fingerprint
                or (signer.issuer_id, signer.public_key_hex) != (deployment.settlement_issuer, deployment.settlement_public_key)):
            raise ContractError("Observer does not match the guarded recovery registration")
        self.deployment, self.repo, self.plan = deployment, repo, plan
        self.standby_connect, self.worker_terminated, self.signer = standby_connect, worker_terminated, signer
        self.verifier = SignedPhysicalRecoverySettlement(repo, plan=plan, scope=deployment.binding.standby,
            operation_id=deployment.operation_id, issuer_id=signer.issuer_id, public_key=signer.public_key_hex)

    def _pending(self, conn):
        tenant, app, op = self.plan.tenant_id, self.plan.application_id, self.deployment.operation_id
        ownership = conn.execute("""SELECT owner_id,epoch,valid_until,mode FROM sova_control.app_execution
            WHERE tenant_id=%s AND application_id=%s AND operation_id=%s AND valid_until<=clock_timestamp()""",
            (tenant, app, op)).fetchone()
        if ownership is None or ownership[0] is None or ownership[3] != "mutate" or pod_owner(ownership[0]) is None:
            return None
        rows = conn.execute("""SELECT operation_id,fingerprint,command_document,status FROM sova_control.effects
            WHERE tenant_id=%s AND application_id=%s AND status IN ('prepared','in_flight','unknown') LIMIT 2""",
            (tenant, app)).fetchall()
        if len(rows) != 1 or rows[0][0] != op or rows[0][3] not in ("in_flight", "unknown"):
            return None
        _, fingerprint, raw, _ = rows[0]
        command = EffectCommand.from_document(raw)
        if (command.step_id not in (PROMOTE, ROUTE) or command.fingerprint != fingerprint
                or command != self.plan.command(command.step_id, operation_id=op, epoch=ownership[1])):
            raise ContractError("Pending dispatch differs from the guarded recovery")
        return PendingDispatch(*ownership[:3], command)

    def publish_once(self):
        binding, route = self.deployment.binding, self.deployment.route
        tenant, app, op = self.plan.tenant_id, self.plan.application_id, self.deployment.operation_id
        with self.repo.transaction() as ledger:
            if not try_barrier(ledger, publisher_key(binding.route)):
                return None
            dispatch = self._pending(ledger)
            if dispatch is None:
                return None
            name, uid, instance = pod_owner(dispatch.owner)
            pending = (dispatch.command.fingerprint,)
            if instance is None or self.worker_terminated(name, uid) is not True:
                return None
            if self.verifier.prove(self.repo, tenant, app, op, pending) is not None:
                return None
            with self.repo.transaction() as route_ledger, self.standby_connect() as standby:
                if not try_barrier(route_ledger, route_key(binding.route)) or not try_barrier(standby, promotion_key(binding)):
                    return None
                state = read_standby_state(standby)
                if state.in_recovery:
                    return None  # the provider may still be processing promotion
                binding.check_standby(state, in_recovery=False)
                if dispatch.command.step_id == ROUTE and route_ledger.execute("""SELECT target_environment,revision,plan_digest
                    FROM sova_control.security_routes WHERE tenant_id=%s AND application_id=%s AND route_id=%s""",
                    (tenant, app, route.scope.resource_id)).fetchone() != (
                        route.target_environment, route.source_revision + 1, self.plan.fingerprint):
                    return None
            if self._pending(ledger) != dispatch:
                return None
            at, = ledger.execute("SELECT clock_timestamp()").fetchone()
            trust = self.verifier.registry.resolve(self.signer.issuer_id, self.signer.key_id)
            if trust.public_key_hex != self.signer.public_key_hex:
                raise ContractError("Registered settlement signer differs from the pinned key")
            until = min(at + MAX_AGE, trust.valid_until, self.plan.valid_until)
            if at >= until:
                return None
            obligation = self.verifier.obligation
            content = {"operation_id": op, "owner_id": dispatch.owner, "epoch": dispatch.epoch,
                       "plan_digest": self.plan.fingerprint, "pending_effects_digest": pending_digest(pending),
                       "previous_worker_stopped": True, "remote_requests_settled": True}
            artifact = self.verifier.artifacts.record(app, obligation, content)
            record = EvidenceRecord(uuid4().hex, obligation, binding.standby, self.plan.revisions, VERIFIER,
                at, until, VerificationResult.PASS, "guarded-postgres-settlement", artifact)
            envelope = self.signer.sign(record, issued_at=at)
            trust.require_authorized(envelope, at)
            self.verifier.envelopes.save_envelope(envelope)
            return record.evidence_id


def run_settlement_observer(env=os.environ, *, health_port=8081):
    from sova.service.main import _health_server, schema_ready

    if type(health_port) is not int or not 1 <= health_port <= 65535:
        raise ContractError("Invalid observer health port")
    deployment = RecoveryDeployment.from_env(env)
    if not deployment.guarded:
        raise ContractError("Guarded recovery deployment required by the observer")
    ledger = _db_parameters(_required("SOVA_SETTLEMENT_LEDGER_DSN_FILE", env))
    standby = _db_parameters(_required("SOVA_SETTLEMENT_STANDBY_DSN_FILE", env))
    require_endpoint(ledger, deployment.ledger_endpoint_sha256)
    require_endpoint(standby, deployment.standby_endpoint_sha256)

    def connect(values):
        return psycopg.connect(**{**values, "connect_timeout": 5,
            "gssencmode": "disable", "options": "-c statement_timeout=4000 -c idle_in_transaction_session_timeout=25000"})

    repo = PostgresLifecycleRepository(lambda: connect(ledger), tenant_id=deployment.binding.standby.tenant_id)
    if not schema_ready(repo.connect):
        raise ContractError("Recovery observer schema migrations are incomplete")
    with repo.transaction() as conn:
        if conn.execute("""SELECT has_any_column_privilege('sova_control.security_routes','UPDATE')
            OR has_any_column_privilege('sova_control.app_execution','UPDATE')
            OR has_any_column_privilege('sova_control.effects','UPDATE')
            OR has_table_privilege('sova_control.verifier_trust_events','INSERT')""").fetchone() != (False,):
            raise ContractError("Settlement ledger role must be restricted to reading and evidence publication")
    with connect(standby) as conn:
        if conn.execute("SELECT has_function_privilege('pg_catalog.pg_promote(boolean,integer)','EXECUTE')").fetchone() != (False,):
            raise ContractError("Settlement standby role cannot promote a database")
    plan = repo.get_plan(deployment.binding.standby.application_id, deployment.plan_id)
    try:
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_text(
            _required("SOVA_SETTLEMENT_KEY_FILE", env), limit=128).strip()))
    except ValueError:
        raise ContractError("Invalid private settlement key") from None
    signer = Ed25519EvidenceSigner(key, issuer_id=deployment.settlement_issuer,
        key_id=identifier(_required("SOVA_SETTLEMENT_KEY_ID", env)))
    reader, close = kubernetes_terminal_reader(deployment.worker_namespace, deployment.worker_container)
    state = SimpleNamespace(progressed=time.monotonic(), ready=False, stopping=threading.Event())
    signal.signal(signal.SIGTERM, lambda *_: state.stopping.set())
    signal.signal(signal.SIGINT, lambda *_: state.stopping.set())
    try:
        observer = PhysicalRecoveryObserver(deployment, repo, plan, standby_connect=lambda: connect(standby),
                                            worker_terminated=reader, signer=signer)
        health = _health_server(state, 75, health_port, host="127.0.0.1")
        try:
            while not state.stopping.is_set():
                state.progressed = time.monotonic()
                try:
                    if observer.publish_once() is not None:
                        log.info("Signed recovery settlement published")
                    state.ready = True
                except Exception as error:
                    state.ready = False
                    log.warning("Settlement observation paused (%s)", type(error).__name__)
                state.stopping.wait(5)
        finally:
            health.shutdown()
            health.server_close()
    finally:
        close()
    return 0
