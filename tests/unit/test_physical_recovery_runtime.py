from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from types import SimpleNamespace

import pytest

from sova.application.operation_delivery import DeliveryOutcome
from sova.adapters.postgres_physical_recovery import PhysicalRecoveryBinding
from sova.adapters.postgres_physical_recovery_route import PhysicalRecoveryRouteRegistration
from sova.adapters.sqs_operations import SQSQueueRegistration
from sova.domain.contracts import ContractError, ResourceScope, canonical_json
from sova.domain.operations import OperationEventReference, OutboxEvent
from sova.service.physical_recovery_delivery import PhysicalRecoveryDelivery
from sova.service.physical_recovery_runtime import (
    RETRY_WITH_NEW_POD, RecoveryDeployment, RecoveryProcess, _consume_identity, _paired_connections,
)


ACCOUNT = "123456789012"
REGION = "ap-northeast-2"


@pytest.fixture
def deployment():
    standby = ResourceScope("tenant", "orders", "onprem", "standby")
    endpoint = ResourceScope("tenant", "orders", "edge", "public-route")
    binding = PhysicalRecoveryBinding(standby, endpoint, ACCOUNT, REGION, "i-" + "1" * 17, "123", 1, "0/1")
    route = PhysicalRecoveryRouteRegistration(endpoint, "aws", "onprem", 1)
    now = datetime.now(UTC)
    queue = SQSQueueRegistration(ACCOUNT, REGION, "recovery-main", "recovery-dlq",
        f"arn:aws:iam::{ACCOUNT}:role/publisher", f"arn:aws:iam::{ACCOUNT}:role/worker", ("tenant",),
        now, now + timedelta(hours=1))
    return RecoveryDeployment(binding, route, queue, "plan", "a" * 64, "operation", "approval", "operator",
        "verifier", "ledger", "route", "standby", "application", "https://orders.example/ready", "ca", "b" * 64, "token")


def write_private(path, contents):
    path.write_text(contents)
    path.chmod(0o600)
    return str(path)


def test_registration_requires_pinned_bytes_and_private_file(tmp_path, deployment):
    raw = json.dumps(asdict(deployment), default=datetime.isoformat)
    file = tmp_path / "deployment.json"
    env = {"SOVA_PHYSICAL_RECOVERY_FILE": write_private(file, raw),
           "SOVA_PHYSICAL_RECOVERY_SHA256": sha256(raw.encode()).hexdigest()}
    assert RecoveryDeployment.from_env(env) == deployment
    file.chmod(0o644)
    with pytest.raises(ContractError, match="permissions"):
        RecoveryDeployment.from_env(env)
    write_private(file, raw + "\n")
    with pytest.raises(ContractError, match="digest mismatch"):
        RecoveryDeployment.from_env(env)


@pytest.mark.parametrize("issuer,key", [(None, "c" * 64), ("settlement", None), ("verifier", "c" * 64)])
def test_independent_settlement_requires_a_distinct_pinned_issuer(deployment, issuer, key):
    with pytest.raises(ContractError):
        replace(deployment, settlement_issuer=issuer, settlement_public_key=key)
    assert replace(deployment, settlement_issuer="other-verifier", settlement_public_key="c" * 64).settlement_issuer


@pytest.mark.parametrize("change", ["region", "tenant", "same-principal", "route"])
def test_registration_refuses_an_unrelated_scope(deployment, change):
    queue, route = deployment.queue, deployment.route
    if change == "region":
        queue = replace(queue, region="us-west-2")
    elif change == "tenant":
        queue = replace(queue, allowed_tenants=("other-tenant",))
    elif change == "same-principal":
        queue = replace(queue, publisher_principal_arn=queue.consumer_principal_arn)
    else:
        route = replace(route, scope=replace(route.scope, resource_id="other-route"))
    with pytest.raises(ContractError, match="scopes differ"):
        replace(deployment, queue=queue, route=route)


@pytest.mark.parametrize("dsn,error", [
    ("host=other user=writer dbname=data sslmode=verify-full sslrootcert=ca", "same database"),
    ("host=db user=reader dbname=data sslmode=verify-full sslrootcert=ca", "roles must be separate"),
    ("host=db user=writer dbname=data sslmode=require sslrootcert=ca", "certificate-verified"),
    ("host=db,other user=writer dbname=data sslmode=verify-full sslrootcert=ca", "certificate-verified"),
])
def test_registered_database_roles_share_one_verified_endpoint(tmp_path, dsn, error):
    reader = write_private(tmp_path / "reader", "host=db user=reader dbname=data sslmode=verify-full sslrootcert=ca")
    writer = write_private(tmp_path / "writer", "host=db user=writer dbname=data sslmode=verify-full sslrootcert=ca")
    assert [role["user"] for role in _paired_connections(reader, writer)] == ["reader", "writer"]
    write_private(tmp_path / "writer", dsn)
    with pytest.raises(ContractError, match=error):
        _paired_connections(reader, writer)


def test_aws_identity_is_bound_to_the_queue_consumer(deployment):
    caller = {"Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/worker/session"}

    def client(name, *, endpoint_url, config, verify):
        assert name == "sts" and endpoint_url == f"https://sts.{REGION}.amazonaws.com" and verify is True
        return SimpleNamespace(get_caller_identity=lambda: caller)

    session = SimpleNamespace(client=client)
    _consume_identity(session, deployment.queue, object())
    caller["Arn"] = deployment.queue.publisher_principal_arn
    with pytest.raises(ContractError, match="registered queue consumer"):
        _consume_identity(session, deployment.queue, object())


def test_recovery_consumer_leaves_another_operation_unacknowledged(deployment):
    current = OperationEventReference("tenant", "orders", deployment.operation_id, deployment.plan_id,
                                      deployment.plan_digest, deployment.approval_id, 1)
    outside = replace(current, operation_id="other-operation")
    event = OutboxEvent("event", "operation.requested.v1", canonical_json(asdict(outside)))
    # Deliberately no get_event method: scope enforcement precedes any DB lookup.
    worker = SimpleNamespace(operations=SimpleNamespace(tenant_id="tenant"))
    with pytest.raises(ContractError, match="outside the registered operation"):
        PhysicalRecoveryDelivery(worker, reference=current).handle(event, owner_id="worker")


def test_poll_failure_resets_readiness_without_logging_provider_details(monkeypatch, caplog):
    owners = []

    def poll_once(*, owner_id, wait_seconds):
        assert wait_seconds == 5 and not recovery.ready
        owners.append(owner_id)
        if len(owners) == 1:
            raise TimeoutError("unexpected private provider detail")
        recovery.stopping.set()

    recovery = RecoveryProcess(SimpleNamespace(poll_once=poll_once))
    monkeypatch.setattr(recovery.stopping, "wait", lambda seconds: None)
    recovery.run()
    assert len(owners) == 2 and len(set(owners)) == 1
    assert recovery.ready and "TimeoutError" in caplog.text
    assert "private provider detail" not in caplog.text


@pytest.mark.parametrize("defer_failed", [False, True])
def test_retiring_process_exits_for_replacement_even_when_sqs_visibility_update_fails(defer_failed):
    retiring = False

    def poll_once(**_):
        nonlocal retiring
        assert not retiring
        retiring = True
        if defer_failed:
            raise TimeoutError("SQS visibility update lost its response")
        return DeliveryOutcome(False, "retiring_for_effect_reconciliation", "op")

    recovery = RecoveryProcess(SimpleNamespace(poll_once=poll_once), retiring=lambda: retiring)
    assert recovery.run() == RETRY_WITH_NEW_POD
