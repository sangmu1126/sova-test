"""Compiled handoff executed through the existing PostgreSQL effect ledger.

Approval -> admission -> authority record -> next-step command -> existing
ownership lease and EffectExecutor -> ledger readback -> authority transition.
The adapter is a recording double; no real environment is changed.
"""

from datetime import UTC, datetime, timedelta

from handoff_support import admitted_handoff
import pytest
from support import permit_for

from sova.adapters.postgres_effects import PostgresEffectJournal
from sova.adapters.postgres_execution import PostgresExecutionOwnership
from sova.adapters.postgres_governance import PostgresSecurityHolds
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.application.effects import EffectExecutor, UncertainEffect
from sova.domain.change_impact import ChangeEvent, ChangeKind, PlanReevaluationRequired
from sova.domain.contracts import (
    ContractError,
    EffectObservation,
    EffectStatus,
    canonical_json,
)
from sova.domain.evidence import VerificationResult
from sova.domain.handoff_authority import HandoffState
from sova.domain.operations import OperationRequest
from sova.security.domain.governance import SecurityHold

pytestmark = pytest.mark.postgres
OPERATION = "handoff-operation"


class RecordingAdapter:
    """Accepts exactly the compiled operation kinds; readback is configurable."""

    def __init__(self, adapter_id, kinds):
        self.adapter_id, self.kinds = adapter_id, kinds
        self.calls, self.uncertain = [], set()

    def validate(self, command):
        if command.action not in self.kinds:
            raise ContractError("Unregistered handoff action")

    def apply(self, command):
        self.calls.append(command.action)

    def readback(self, command, now):
        status = (
            EffectStatus.UNKNOWN if command.action in self.uncertain else EffectStatus.APPLIED
        )
        return EffectObservation(command.scope, command.fingerprint, status, now,
                                 canonical_json({"action": command.action}))


@pytest.fixture
def execution(postgres_database, now):
    h = admitted_handoff(postgres_database, now)
    lifecycle = h["lifecycle"]
    approval = lifecycle.get_approval(h["app"], "approval-1")
    PostgresOperationRepository(lifecycle).submit(OperationRequest(
        h["tenant"], h["app"], OPERATION, h["plan"].plan_id, h["plan"].fingerprint,
        "approval-1", approval.revision, "operator", "handoff-request"))
    ownership = PostgresExecutionOwnership(lifecycle)
    lease = ownership.acquire(h["app"], OPERATION, "worker")
    journal = PostgresEffectJournal(ownership, lease)
    engine = EffectExecutor(journal, authorize=journal.authorize,
                            clock=lambda: datetime.now(UTC))
    kinds = {op["kind"] for op in h["ops"] if op["adapter"]}
    adapter = RecordingAdapter(h["world"]["manifest"].adapter_id, kinds)
    h["coordinator"].open(h["revision"], h["plan"], actor_id="coordinator")
    return dict(h, lease=lease, engine=engine, adapter=adapter, journal=journal)


def run_step(x, op):
    for obligation_id in op["required_evidence"]:
        x["prove"](obligation_id)
    effect = None
    if op["adapter"]:
        command = x["coordinator"].next_command(x["revision"], x["plan"],
                                                operation_id=OPERATION,
                                                epoch=x["lease"].epoch)
        effect = x["engine"].execute(command, permit_for(command), x["adapter"])
    return x["coordinator"].advance_from_ledger(x["revision"], x["plan"], effect=effect,
                                                actor_id="coordinator")


def test_full_handoff_runs_through_the_existing_effect_ledger(execution):
    x = execution
    for op in x["ops"]:
        record = run_step(x, op)
    assert record.state == HandoffState.HANDOFF_COMPLETE
    assert x["adapter"].calls == [op["kind"] for op in x["ops"] if op["adapter"]]
    # Every adapter effect is in the shared ledger as confirmed_applied.
    for op in x["ops"]:
        if op["adapter"]:
            command = x["plan"].command(op["operation_id"], operation_id=OPERATION,
                                        epoch=x["lease"].epoch)
            assert x["journal"].get(command).status == EffectStatus.APPLIED


def test_uncertain_fence_readback_holds_and_issues_no_further_command(execution):
    x = execution
    x["adapter"].uncertain.add("fence_source_writes")  # command action = step kind
    for op in x["ops"]:
        if op["kind"] == "fence_source_writes":
            fence = op
            break
        run_step(x, op)
    for obligation_id in fence["required_evidence"]:
        x["prove"](obligation_id)
    command = x["coordinator"].next_command(x["revision"], x["plan"],
                                            operation_id=OPERATION, epoch=x["lease"].epoch)
    with pytest.raises(UncertainEffect):
        x["engine"].execute(command, permit_for(command), x["adapter"])
    effect = x["journal"].get(command)
    assert effect.status == EffectStatus.UNKNOWN
    held = x["coordinator"].advance_from_ledger(x["revision"], x["plan"], effect=effect,
                                                actor_id="coordinator")
    assert held.state == HandoffState.SAFE_HOLD
    assert not held.activation_possible
    with pytest.raises(ContractError, match="does not allow"):
        x["coordinator"].next_command(x["revision"], x["plan"], operation_id=OPERATION,
                                      epoch=x["lease"].epoch)


def test_foreign_change_mid_handoff_stops_commands_but_own_effects_do_not(execution):
    """INV-08 during execution: the plan's own admission pause is expected; a
    foreign change to the source database after the snapshot is not."""
    x = execution
    ops = iter(x["ops"])
    for op in ops:
        run_step(x, op)
        if op["kind"] == "pause_admission":
            break
    x["feed"].record(ChangeEvent(
        "ev-own-pause", x["tenant"], x["app"], ChangeKind.POLICY, "synthetic-source",
        "synthetic-uid-api-a", None, datetime.now(UTC) - timedelta(milliseconds=2),
        (x["plan"].fingerprint, op["operation_id"])), collector_id="change-collector-1")
    assert x["coordinator"].impact(x["revision"], x["plan"]).commands_allowed
    x["feed"].record(ChangeEvent(
        "ev-foreign-db", x["tenant"], "another-service", ChangeKind.RESOURCE,
        "synthetic-source", "synthetic-uid-database", None,
        datetime.now(UTC) - timedelta(milliseconds=1)), collector_id="change-collector-1")
    with pytest.raises(PlanReevaluationRequired, match="UNIT_RESOURCE_CHANGED:database"):
        x["coordinator"].next_command(x["revision"], x["plan"], operation_id=OPERATION,
                                      epoch=x["lease"].epoch)
    assert x["adapter"].calls == ["stage_target", "pause_admission"]


def test_independence_is_judged_from_signed_drills_after_completion(execution):
    """AT-35/36: handoff completion alone is not independence; signed drill
    results on the same producer channel decide each level."""
    x = execution
    drills = x["readiness"].obligations(x["revision"], x["plan"])
    for o in drills:
        x["prove"](o.obligation_id, obligation=o)
    for op in x["ops"]:
        run_step(x, op)
    before = x["readiness"].assess(x["revision"], x["plan"])
    assert before["handoff_state"] == "HANDOFF_COMPLETE"
    assert before["levels"]["PROVIDER_EXIT_VERIFIED"]["status"] == "UNKNOWN"
    assert before["levels"]["COMPUTE_INDEPENDENT"]["drills"][0]["reason"] == "predates_handoff_completion"
    for o in drills:
        failed = o.obligation_id == "exit.platform.customer_operates_after_revocation"
        x["prove"](o.obligation_id, VerificationResult.FAIL if failed else
                   VerificationResult.PASS, obligation=o)
    after = x["readiness"].assess(x["revision"], x["plan"])
    assert after["levels"]["PROVIDER_EXIT_VERIFIED"]["status"] == "PASS"
    assert after["levels"]["PLATFORM_EXIT_VERIFIED"]["status"] == "FAIL"
    assert after["source_retirement"] == {"approval": "SEPARATE_APPROVAL_REQUIRED",
                                          "reviewable": True}
    assert after["residual_dependencies"] == ["customer-owned-idp"]


def test_independence_api_distinguishes_provider_exit_and_security_holds(execution):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    from sova.service.api import create_app
    from sova.service.control_plane import ControlPlane, Principal, Role, Settings

    x = execution
    for op in x["ops"]:
        run_step(x, op)
    drills = x["readiness"].obligations(x["revision"], x["plan"])
    settings = Settings(
        registry_verifier_version="registry-attestor", evidence_verifier=x["verifier"],
        evidence_issuer=x["signer"].issuer_id, witness_for=lambda _: x["witness"],
    )
    plane = ControlPlane(x["connect"], clock=lambda: datetime.now(UTC), settings=settings)
    roles = {"auditor": Role.AUDITOR, "operator": Role.OPERATOR}
    app = create_app(plane, lambda header: Principal(header, x["tenant"], frozenset({roles[header]})))
    path = f"/v1/tenants/{x['tenant']}/applications/{x['app']}/plans/{x['plan'].plan_id}/independence"
    with TestClient(app) as client:
        before = client.get(path, headers={"Authorization": "auditor"}).json()
        assert before["levels"]["PROVIDER_EXIT_VERIFIED"] == "UNKNOWN"
        assert before["source_retirement_reviewable"] is False
        for drill in drills:
            result = VerificationResult.FAIL if drill.obligation_id.startswith("exit.platform.") else VerificationResult.PASS
            x["prove"](drill.obligation_id, result, obligation=drill)

        read = client.get(path, headers={"Authorization": "auditor"})
        assert read.status_code == 200
        observed = read.json()
        assert observed["plan_digest"] == x["plan"].fingerprint
        assert observed["levels"]["PROVIDER_EXIT_VERIFIED"] == "PASS"
        assert observed["levels"]["PLATFORM_EXIT_VERIFIED"] == "FAIL"
        assert observed["source_retirement_reviewable"] is True
        assert observed["authorizes_execution"] is False
        assert client.get(path, headers={"Authorization": "operator"}).status_code == 403
        other = path.replace(f"/tenants/{x['tenant']}/", "/tenants/other-tenant/")
        assert client.get(other, headers={"Authorization": "auditor"}).status_code == 403
        assert client.get(path.replace(x["plan"].plan_id, "another-plan"),
                          headers={"Authorization": "auditor"}).status_code == 404

        PostgresSecurityHolds(x["connect"], tenant_id=x["tenant"]).open_hold(
            SecurityHold("review-hold", drills[0].scope, "security", "Private operator note",
                         datetime.now(UTC) - timedelta(seconds=1)))
        held = client.get(path, headers={"Authorization": "auditor"}).json()
        assert held["state"] == "held" and held["source_retirement_reviewable"] is False
        assert held["levels"] == observed["levels"]
        assert "Private operator note" not in canonical_json(held)


def test_execution_continues_after_a_restart_from_the_stored_plan(execution):
    """A new coordinator process has only the stored lifecycle plan and loads
    the frozen plan it was lowered from by digest."""
    x = execution
    for op in x["ops"][:3]:
        run_step(x, op)
    restarted = dict(x, revision=x["compiled"].for_plan(x["plan"]))
    assert restarted["revision"] == x["revision"]
    for op in x["ops"][3:]:
        record = run_step(restarted, op)
    assert record.state == HandoffState.HANDOFF_COMPLETE
