"""Restore a real PostgreSQL control snapshot without restoring its witness."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import time
from uuid import uuid4

from authority_restore_support import register_restore_observer
from handoff_support import admitted_handoff, complete_feeds
import psycopg
from psycopg import sql
import pytest

from sova.adapters.file_authority_witness import FileAuthorityWitness
from sova.adapters.postgres_change_feed import PostgresChangeFeed
from sova.adapters.postgres_execution import PostgresExecutionOwnership
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_signed_evidence import PostgresSignedEvidence
from sova.domain.contracts import ContractError
from sova.domain.evidence import EvidenceRecord, VerificationResult
from sova.domain.handoff_authority import AuthorityRollbackDetected, EffectOutcome, HandoffState, ROLLBACK_RECOVERY
from sova.domain.operations import OperationRequest
from sova.ports.operations import LeaseLost
from sova.service.control_plane import ControlPlane, Settings
from sova.service.schema import grant_runtime

pytestmark = [pytest.mark.postgres, pytest.mark.postgres_tls, pytest.mark.skipif(
    not os.environ.get("SOVA_TEST_CONTROL_RUN"), reason="Dedicated control-restore qualification runner required",
)]


def test_older_control_database_snapshot_holds_commands_until_fresh_evidence(
    postgres_database, second_postgres_database, now, tmp_path,
):
    run = os.environ["SOVA_TEST_CONTROL_RUN"]
    source = os.environ["SOVA_TEST_CONTROL_SOURCE_CONTAINER"]
    target = os.environ["SOVA_TEST_CONTROL_RESTORE_CONTAINER"]
    docker_context = os.environ["SOVA_TEST_CONTROL_DOCKER_CONTEXT"]
    docker = ["docker", "--context", docker_context] if docker_context else ["docker"]
    assert (source, target) == ("sova-" + run, "sova-" + run + "-target")
    for name in (source, target):
        container = json.loads(subprocess.check_output([*docker, "inspect", name], timeout=20))[0]
        assert container["Config"]["Labels"]["sova.qualification"] == run

    handoff = admitted_handoff(postgres_database, now, witness_for=lambda tenant: (
        FileAuthorityWitness(tmp_path / "authority-witness.jsonl", tenant_id=tenant)))
    revision, plan, app = handoff["revision"], handoff["plan"], handoff["app"]
    tenant = handoff["tenant"]
    unit = json.loads(revision.canonical)["unit"]["unit_digest"]
    approval = handoff["lifecycle"].get_approval(app, handoff["approval_id"])
    PostgresOperationRepository(handoff["lifecycle"]).submit(OperationRequest(
        tenant, app, "work", plan.plan_id, plan.fingerprint, handoff["approval_id"],
        approval.revision, "operator", "restore-qualification",
    ))
    old_lease = PostgresExecutionOwnership(handoff["lifecycle"]).acquire(app, "work", "old-worker", lease_seconds=180)
    old = handoff["coordinator"].open(revision, plan, actor_id="coordinator")
    backup = subprocess.check_output([*docker, "exec", "-u", "postgres", source, "pg_dump",
                                       "--no-owner", "--no-acl", "--schema=sova_control", "-Fc", "sova_test"],
                                      timeout=45)
    assert backup.startswith(b"PGDMP")

    for op in handoff["ops"]:
        if op["kind"] == "verify_final_state":
            break
        for obligation_id in op["required_evidence"]:
            handoff["prove"](obligation_id)
        handoff["coordinator"].apply_effect(revision, plan, operation_id=op["operation_id"],
                                           outcome=EffectOutcome.EFFECT_CONFIRMED, actor_id="coordinator")
    formerly_issued = handoff["coordinator"].next_command(revision, plan, operation_id="work", epoch=old_lease.epoch)
    witnessed = handoff["witness"].latest(app, unit)
    assert old.revision < witnessed["revision"]

    started = time.monotonic()
    subprocess.run([*docker, "exec", "-i", "-u", "postgres", target, "pg_restore",
                    "--no-owner", "--no-acl", "--exit-on-error", "--single-transaction", "-d", "sova_target_test"],
                   input=backup, timeout=60, check=True, capture_output=True)
    restored_in = time.monotonic() - started

    reader = "restored_" + uuid4().hex
    with psycopg.connect(second_postgres_database, autocommit=True) as admin:
        assert admin.execute("SELECT revision FROM sova_control.handoff_authority WHERE tenant_id=%s",
                             (tenant,)).fetchone() == (old.revision,)
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT").format(
            sql.Identifier(reader)))
        grant_runtime(admin, reader)

    def connect():
        return psycopg.connect(second_postgres_database, user=reader)

    def clock():
        return datetime.now(UTC)

    lifecycle = PostgresLifecycleRepository(connect, tenant_id=tenant)
    ownership = PostgresExecutionOwnership(lifecycle)
    assert lifecycle.get_plan(app, plan.plan_id).fingerprint == plan.fingerprint
    assert lifecycle.get_approval(app, handoff["approval_id"]).approval.plan_digest == plan.fingerprint
    witness = FileAuthorityWitness(tmp_path / "authority-witness.jsonl", tenant_id=tenant)
    facts = PostgresSignedEvidence(connect, tenant_id=tenant)
    signer = handoff["signer"]
    feed = PostgresChangeFeed(connect, tenant_id=tenant)
    settings = Settings("registry-v1", handoff["verifier"], signer.issuer_id, lambda _tenant: witness,
                        recovery_evidence_issuer="restore-observer")
    restored, store = ControlPlane(connect, settings=settings, clock=clock)._coordinator(tenant, app)

    with lifecycle.transaction() as conn:
        ownership.require_current(conn, old_lease)
    with pytest.raises(AuthorityRollbackDetected):
        restored.next_command(revision, plan, operation_id="work", epoch=1)
    held = store.recover(app, unit, revision, actor_id="recovery")
    assert held.state == HandoffState.SAFE_HOLD and held.reason == ROLLBACK_RECOVERY
    assert held.epoch == witnessed["epoch"] + 1 and held.next_operation == witnessed["next_operation"]
    with pytest.raises(LeaseLost):
        ownership.renew(old_lease)
    with pytest.raises(ContractError, match="does not allow"):
        restored.next_command(revision, plan, operation_id="work", epoch=held.epoch)
    with pytest.raises(AuthorityRollbackDetected):
        handoff["coordinator"].next_command(revision, plan, operation_id="work", epoch=1)
    with pytest.raises(AuthorityRollbackDetected):
        handoff["coordinator"].require_current_dispatch(revision, plan, formerly_issued)
    with pytest.raises(ContractError, match="does not allow dispatch"):
        restored.require_current_dispatch(revision, plan, formerly_issued)

    complete_feeds(feed, revision, plan)
    for outcome in (EffectOutcome.EFFECT_NOT_APPLIED, EffectOutcome.EFFECT_CONFIRMED):
        with pytest.raises(ContractError, match="Fresh signed rollback settlement"):
            restored.reconcile(revision, plan, outcome=outcome, actor_id="coordinator")
    attest = register_restore_observer(restored, connect, held, plan)
    attest(EffectOutcome.EFFECT_NOT_APPLIED)
    attest(EffectOutcome.EFFECT_CONFIRMED, observed_at=store.rollback_hold_started(held) - timedelta(seconds=1))
    with pytest.raises(ContractError, match="Fresh signed rollback settlement"):
        restored.reconcile(revision, plan, outcome=EffectOutcome.EFFECT_CONFIRMED, actor_id="coordinator")
    attest(EffectOutcome.EFFECT_CONFIRMED)
    with pytest.raises(ContractError, match="Required evidence"):
        restored.reconcile(revision, plan, outcome=EffectOutcome.EFFECT_CONFIRMED, actor_id="coordinator")
    for oid in handoff["ops"][held.next_operation]["required_evidence"]:
        obligation = next(item for item in plan.obligations if item.obligation_id == oid)
        with connect() as conn:
            observed, = conn.execute("SELECT clock_timestamp()").fetchone()
        record = EvidenceRecord("restore-" + uuid4().hex[:12], oid, obligation.scope, plan.revisions,
                                handoff["verifier"], observed, observed + timedelta(minutes=5),
                                VerificationResult.PASS, "restore-verifier", sha256(oid.encode()).hexdigest())
        facts.save_envelope(signer.sign(record, issued_at=observed))
    resumed = restored.reconcile(revision, plan, outcome=EffectOutcome.EFFECT_CONFIRMED, actor_id="coordinator")
    assert resumed.state != HandoffState.SAFE_HOLD and resumed.next_operation == held.next_operation + 1
    assert witness.latest(app, unit) == resumed.document
    assert store.current(app, unit) == resumed
    assert formerly_issued.step_id == handoff["ops"][held.next_operation]["operation_id"]
    with pytest.raises(ContractError, match="does not match"):
        restored.require_current_dispatch(revision, plan, formerly_issued)
    replacement = ownership.acquire(app, "work", "new-worker")
    assert replacement.epoch > old_lease.epoch and replacement.token != old_lease.token
    summary = {"schema_version": 1, "backup_sha256": sha256(backup).hexdigest(),
               "restored_separate_cluster": True, "restored_plan_and_approval": True,
               "snapshot_revision": old.revision, "witnessed_revision": witnessed["revision"],
               "recovered_epoch": held.epoch, "stale_original_denied": True,
               "previously_issued_effect_denied": True,
               "restored_execution_lease_expired": True, "replacement_execution_epoch": replacement.epoch,
               "restored_commands_denied_before_evidence": True, "reconciled_with_fresh_signed_evidence": True,
               "restore_seconds": round(restored_in, 3), "recovery_seconds": round(time.monotonic() - started, 3)}
    artifacts = Path(os.environ["SOVA_TEST_QUALIFICATION_ARTIFACTS"])
    (artifacts / "control-restore.json").write_text(json.dumps(summary, sort_keys=True) + "\n")
