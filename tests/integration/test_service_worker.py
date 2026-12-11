"""Workers run admitted handoffs on real PostgreSQL data: the adapter through
the effect ledger, every obligation measured by a probe and signed, the
authority advanced only by the coordinator. One worker holds a handoff at a
time; one that dies during a step is replaced only on proof it is gone."""

from dataclasses import replace
from hashlib import sha256
import json
import os
import ssl
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from contract_world import build_world, profiles
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from handoff_drive import without_transport_control
import httpx
from qualification_fixture_placement import FixturePlacement
from qualification_fixture_clock import observed_database_time
from postgres_business import PROBE_INSERT, SCHEMA, TABLES, Route
import psycopg
import pytest
from sova_security.domain.protection_parity import Availability, ProtectionEndpoint, ProtectionPolicy, ProtectionRequirement
from sova_security.domain.protection_profiles import production_protection_profile
from test_order_http_handoff import http_business as http_business
from test_service_control_plane import feeds_complete, register_everything, request_of

from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner
from sova.adapters.postgres_evidence_observations import observation_text
from sova.adapters.postgres_execution import PostgresExecutionOwnership
from sova.adapters.postgres_governance import PostgresSecurityHolds
from sova.adapters.postgres_migration_programs import PostgresMigrationProgramRepository
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.application.handoff_coordinator import ProtectionBlocked
from sova.application.service_contracts import example_service_contract
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.evidence import EvidenceRecord, Gate, RevisionSet, VerificationObligation, VerificationResult
from sova.domain.migration_program import (CLIENT_COMPLETION_VERIFIER, MigrationArea, MigrationProgramReference,
                                           ProgramRequirement, bind_program_observation, program_run_digest, six_area_program)
from sova.domain.signed_evidence import VerifierTrust
from sova.domain.governance import SecurityHold
from sova.domain.handoff_authority import HandoffState
from sova.domain.service_contracts import ServiceContract
from sova.domain.verifier_registry import VerifierTrustChange
from sova.ports.plans import RepositoryConflict
from sova.service.api import create_app
from sova.service.control_plane import ControlPlane, Principal, Role, Settings
from sova.service.operational_reads import OperationalReadModels
from sova.service.postgres_execution import postgres_factory
from sova.service.quiescence import KubernetesWorkerQuiescence
from sova.service.worker import AdapterCatalog, Execution, HandoffWorker

pytestmark = pytest.mark.postgres
CHILD = Path(__file__).resolve().parents[1] / "worker_crash_child.py"


def protection_for(tenant, app, now):
    baseline = production_protection_profile()
    source, target = profiles()

    def endpoint(environment, objective):
        return ProtectionEndpoint(
            ResourceScope(tenant, app, environment.profile_id,
                          f"{environment.profile_id}.{objective.objective_id}"),
            str(environment.provider), "test-observation", Availability.AVAILABLE,
            Availability.AVAILABLE, "a" * 64, "b" * 64, environment.fingerprint,
            objective.accepted_verifiers[0],
        )

    requirements = tuple(ProtectionRequirement(
        o.objective_id, o.family, o.objective_id, endpoint(source, o), endpoint(target, o),
    ) for o in baseline.objectives)
    return ProtectionPolicy(tenant, app, 1, requirements, now - timedelta(seconds=1),
                            now + timedelta(minutes=5), baseline.fingerprint)


def admitted(postgres_database, now, business, *, witness_dir, protected=False, pause_budget_ms=None,
             program_gate=False):
    """A handoff admitted through the service, its evidence producer trusted."""
    dsn, role = postgres_database
    tenant = "tenant-" + uuid4().hex
    data = example_service_contract().document
    data["metadata"]["tenant_id"] = tenant
    without_transport_control(data)  # the local reference server has no TLS
    if program_gate:
        data["spec"]["security"]["program_gate_required"] = True
        data["spec"]["availability"]["max_write_admission_pause_ms"] = 60000
        data["spec"]["availability"]["max_client_completion_wait_ms"] = 60000
    if pause_budget_ms is not None:
        data["spec"]["availability"]["max_write_admission_pause_ms"] = pause_budget_ms
    policy = None
    if protected:
        app = ServiceContract.from_document(data).service_id
        policy = protection_for(tenant, app, now)
        source, target = profiles()
        data["spec"]["security"]["protection_policies"] = [{
            "source_environment": source.profile_id, "target_environment": target.profile_id,
            "policy_sha256": policy.fingerprint,
        }]
    world = build_world(now, contract=ServiceContract.from_document(data))

    def connect():
        return psycopg.connect(dsn, user=role)

    clock = lambda: datetime.now(UTC)  # noqa: E731
    app = world["contract"].service_id
    approved = datetime.now(UTC) - timedelta(seconds=1)
    registry = PostgresVerifierRegistry(connect, tenant_id=tenant, application_id=app)
    registry.publish(VerifierTrustChange(tenant, app, 1, world["trust"], "security-requester",
                                         "security-approver", "Registry attestor", approved,
                                         approved + timedelta(minutes=1)))
    from sova.adapters.file_authority_witness import FileAuthorityWitness

    settings = Settings(registry_verifier_version="registry-attestor-1",
                        evidence_verifier="handoff-verifier-1",
                        evidence_issuer="handoff-producer",
                        protection_evidence_issuer="protection-fixture" if protected else None,
                        witness_for=lambda t: FileAuthorityWitness(witness_dir / f"{t}.log",
                                                                   tenant_id=t))
    plane = ControlPlane(connect, settings=settings, clock=clock)
    people = {r: Principal(f"{r.value}-person", tenant, frozenset({r})) for r in Role}
    s = {"plane": plane, "world": world, "people": people, "tenant": tenant,
         "connect": connect, "app": app}
    register_everything(s)
    if policy is not None:
        plane.publish_protection_policy(people[Role.PROTECTION_PUBLISHER], app,
                                        policy.document, expected_revision=0)
    request = request_of(world)
    programs = prepare_program(s, registry, request, now) if program_gate else None
    if programs:
        request = replace(request, program_reference=programs[2])
    compiled = plane.compile(people[Role.PLANNER], request)
    assert compiled["status"] == "COMPILED", compiled["blockers"]
    plane.approve(people[Role.APPROVER], app, compiled["plan_id"], "approval-1")
    feeds_complete(s, compiled)
    plan = PostgresLifecycleRepository(connect, tenant_id=tenant).get_plan(
        app, compiled["plan_id"])
    key = Ed25519PrivateKey.generate()
    signer = Ed25519EvidenceSigner(key, issuer_id="handoff-producer", key_id="k1")
    scopes = tuple(sorted({o.scope for o in plan.obligations},
                          key=lambda x: (x.environment_id, x.resource_id)))
    approved = datetime.now(UTC) - timedelta(seconds=1)
    registry.publish(VerifierTrustChange(
        tenant, app, 1, VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex,
                                      scopes, ("handoff-verifier-1",),
                                      approved - timedelta(minutes=1),
                                      approved + timedelta(hours=1)),
        "security-requester", "security-approver", "Worker evidence producer", approved,
        approved + timedelta(minutes=1)))
    unit = plane.admit(people[Role.OPERATOR], app, "approval-1")["unit_digest"]
    names = business["names"]
    route = Route(names["src"])

    def resolve(tenant_id, application_id):
        return {"connect": business["connect"], "connect_as": business["connect_as"],
                "source_db": names["src"], "target_db": names["tgt"],
                "scratch_db": names["scratch"], "other_db": names["other"],
                "app_role": business["app"], "writer_roles": (business["app"],
                                                              business["batch"]),
                "tables": TABLES, "schema_sql": SCHEMA, "probe_insert": PROBE_INSERT,
                "route": route, "placement": FixturePlacement(tenant_id, application_id, control_connect=connect)}

    adapter_id = world["manifest"].adapter_id
    catalog = AdapterCatalog({adapter_id: postgres_factory(adapter_id, resolve)})
    return {**s, "settings": settings, "catalog": catalog, "signer": signer, "key": key,
            "unit": unit, "plan": plan, "route": route, "clock": clock, "dsn": dsn,
            "role": role, "policy": policy, "program_gate": programs}


def prepare_program(service, registry, request, now):
    plane, people, world = service["plane"], service["people"], service["world"]
    blocked = plane.compile(people[Role.PLANNER], request)
    assert blocked["status"] == "NEEDS_EVIDENCE"
    missing = next(row for row in blocked["blockers"] if row["code"] == "QUALIFICATION_PROGRAM_REQUIRED")
    run = {key: missing[key] for key in ("cutover_operation_id", "postcheck_operation_id")} | {"run_id": "program-run"}
    source = ResourceScope(service["tenant"], service["app"], world["source"].profile_id, "orders")
    target = replace(source, environment_id=world["target"].profile_id)
    revisions = RevisionSet(*(world[key].fingerprint for key in ("contract", "manifest", "qualification", "snapshot")))
    deadline = now + timedelta(minutes=6)
    program = six_area_program(source, target, revisions, issued_at=now - timedelta(seconds=1), valid_until=deadline)
    client_evidence = VerificationObligation("migration:client-receipts", target, Gate.POSTFLIGHT, CLIENT_COMPLETION_VERIFIER)
    requirements = program.requirements + (ProgramRequirement(MigrationArea.MIGRATION, client_evidence, "Independent client receipts"),)
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="program-verifier", key_id="program-key")
    issuers = {item.obligation.verifier_version: signer.issuer_id for item in requirements}
    program = replace(program, requirements=requirements, run_digest=program_run_digest(run),
                      verifier_issuers=tuple(sorted(issuers.items())), service_contract_digest=world["contract"].fingerprint)
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (target,), tuple(issuers),
                          now - timedelta(seconds=2), deadline)
    registry.publish(VerifierTrustChange(service["tenant"], service["app"], 1, trust, "security-requester",
                                         "security-approver", "Independent program verifier", now, deadline))
    reference = MigrationProgramReference(program.fingerprint, **run)
    plane.register_migration_program(people[Role.REGISTRAR], service["app"], program.fingerprint,
                                     {"program": program.document})
    unbound = replace(reference, postcheck_operation_id="another-postcheck")
    invalid = plane.compile(people[Role.PLANNER], replace(request, program_reference=unbound))
    assert invalid["status"] == "NEEDS_EVIDENCE"
    return program, signer, reference


def publish_program_proofs(h, *, include, client_observation=None):
    program, signer, reference = h["program_gate"]
    profile = OperationalReadModels([{"tenant_id": h["tenant"], "application_id": h["app"],
                                      "health": None, "cost": None, "migration_program": {
                                          "program_sha256": program.fingerprint, "run": reference.run,
                                          "issuers": dict(program.verifier_issuers),
                                          "contract_sha256": program.service_contract_digest,
                                      }}])
    at = datetime.now(UTC) - timedelta(milliseconds=1)
    for requirement in program.requirements:
        ob = requirement.obligation
        if not include(ob):
            continue
        summary = {"report_sha256": "a" * 64}
        result = VerificationResult.PASS
        if ob.verifier_version == CLIENT_COMPLETION_VERIFIER:
            assert client_observation is not None
            summary, result = client_observation
        artifact = bind_program_observation(program, program.service_contract_digest, ob.obligation_id, summary, run=reference.run)
        record = EvidenceRecord("fixture-" + uuid4().hex, ob.obligation_id, ob.scope, program.revisions,
                                ob.verifier_version, at, program.valid_until, result, "qualification-observation",
                                sha256(observation_text(artifact).encode()).hexdigest())
        envelope = signer.sign(record, issued_at=at)
        h["plane"].publish_migration_observation(h["people"][Role.ATTESTOR], h["app"], profile,
                                                {"envelope": envelope.document, "artifact": artifact})
    return profile


def worker(h, owner, **extra):
    return HandoffWorker(h["connect"], settings=h["settings"], catalog=h["catalog"],
                         signer=h["signer"], clock=h["clock"], owner_id=owner, **extra)


def test_a_worker_takes_an_admitted_handoff_to_completion(postgres_database, now, business,
                                                          tmp_path):
    h = admitted(postgres_database, now, business, witness_dir=tmp_path)
    w = worker(h, "worker-a")
    assert (h["app"], h["unit"]) in w.open_units(h["tenant"])
    record = w.drive(h["tenant"], h["app"], h["unit"])
    assert record.state == HandoffState.HANDOFF_COMPLETE, (record.reason, record.held_from)
    assert h["route"].get() == business["names"]["tgt"]
    assert (h["app"], h["unit"]) not in w.open_units(h["tenant"])  # done: nothing to take


def test_opted_in_worker_requires_current_and_causal_program_evidence(postgres_database, now, tmp_path, request):
    from contextlib import ExitStack
    from qualification_orders import application as order_app, observe as read_orders, serve
    from qualification_postgres import certificates
    from qualification_runtime import private_file
    from sova.adapters.postgres_effects import PostgresEffectJournal
    from sova.qualification.client_completion import build_completion_report
    from sova.qualification.http_orders import OrderHttpClient
    from sova.qualification.requests import OrderIntent, RequestJournal

    if os.environ.get("SOVA_TEST_PROGRAM_INDEPENDENT") == "1":
        from test_order_intake import independent_business

        business = independent_business(postgres_database[0])
    else:
        business = request.getfixturevalue("http_business")
    h = admitted(postgres_database, now, business, witness_dir=tmp_path, program_gate=True)
    lifecycle = PostgresLifecycleRepository(h["connect"], tenant_id=h["tenant"])
    workload = sha256(b"one order before cutover and one after").hexdigest()
    reference = h["program_gate"][2]
    stack = ExitStack()
    request.addfinalizer(stack.close)
    client_journal = RequestJournal.create(tmp_path / "program-client.sqlite", run_id=reference.run_id,
                                          tenant_id=h["tenant"], profile_digest=workload)
    stack.callback(client_journal.close)
    client_token = uuid4().hex
    tls = tmp_path / "program-https"
    tls.mkdir(mode=0o700)
    certificates(tls)
    origin = stack.enter_context(serve(order_app(business, h["route"], client_journal.scope, client_token),
        certificate=tls / "server/server.pem", key=tls / "server/server-key.pem"))
    with httpx.Client(timeout=5, trust_env=False) as untrusted:
        with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
            untrusted.get(origin + "/healthz")
    secure = stack.enter_context(httpx.Client(timeout=5, follow_redirects=False, trust_env=False,
        verify=ssl.create_default_context(cafile=str(tls / "ca.pem"))))
    client = OrderHttpClient(origin, bearer_token=client_token, journal=client_journal, client=secure)
    first = OrderIntent("before", "verification-client", "before", "31.01")
    assert client.submit(first) == 200
    programs = PostgresMigrationProgramRepository(lifecycle)
    other_plan = replace(h["plan"], plan_id="other-handoff")
    with pytest.raises(RepositoryConflict, match="already bound"):
        with lifecycle.transaction() as conn:
            lifecycle._save_plan(conn, other_plan)
            programs._bind_handoff(conn, other_plan, h["program_gate"][0].fingerprint)
    with lifecycle.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM sova_control.plans WHERE plan_id='other-handoff'").fetchone() == (0,)
    w = worker(h, "program-worker")
    drive = lambda: w.drive(h["tenant"], h["app"], h["unit"])  # noqa: E731
    with pytest.raises(ProtectionBlocked, match="observations are incomplete"):
        drive()
    assert h["route"].get() == business["names"]["src"]
    publish_program_proofs(h, include=lambda ob: ob.due_gate <= Gate.PREFLIGHT)
    with pytest.raises(ProtectionBlocked, match="predates its required handoff step"):
        drive()
    assert h["route"].get() == business["names"]["src"]
    publish_program_proofs(h, include=lambda ob: ob.obligation_id in {
        "migration:single-writer", "migration:final-data", "migration:sequence-safety",
    })
    with pytest.raises(ProtectionBlocked, match="observations are incomplete"):
        drive()
    assert h["route"].get() == business["names"]["tgt"]
    assert client.submit(OrderIntent("after", "verification-client", "after", "29.03")) == 200
    assert client.lookup(first) == 200
    final_readback = read_orders(business, business["names"]["tgt"], client_journal)
    plan = h["plan"]
    roles = ("pause_admission", "activate_target", "commit_route")
    with lifecycle.transaction() as conn:
        conn.execute("SET TRANSACTION READ ONLY")
        rows = conn.execute("""SELECT fingerprint,command_document,status,revision,observation_document
            FROM sova_control.effects WHERE tenant_id=%s AND application_id=%s AND operation_id=%s
                AND command_document->>'action'=ANY(%s::text[]) AND status='confirmed_applied'""",
                            (h["tenant"], h["app"], plan.plan_id, list(roles))).fetchall()
    assert len(rows) == 3 and {row[1]["action"] for row in rows} == set(roles)
    by_action = {row[1]["action"]: PostgresEffectJournal._decode(row) for row in rows}
    receipts = dict(reference=reference, plan=plan, workload_profile_digest=workload, scheduled=2,
                    journal=client_journal.snapshot(), database_readback=final_readback,
                    authority_effects=tuple(by_action[role] for role in roles),
                    availability=h["world"]["contract"].document["spec"]["availability"])
    real_receipt, verdict, private_report = build_completion_report(**receipts)
    assert verdict == VerificationResult.PASS and real_receipt["scheduled"] == 2
    assert real_receipt["database_reconciled"] == real_receipt["first_attempt_accepted"] == 2
    with pytest.raises(ContractError, match="another run or workload"):
        build_completion_report(**(receipts | {"reference": replace(reference, run_id="foreign-run")}))
    missing, verdict, _ = build_completion_report(**(receipts | {"scheduled": 3}))
    assert verdict == VerificationResult.UNKNOWN and set(missing) == {"report_sha256"}
    if parent := os.environ.get("SOVA_TEST_QUALIFICATION_ARTIFACTS"):
        private_file(Path(parent) / "independent-program-client-report.json", private_report.decode())
        private_file(Path(parent) / "independent-program-client-observation.json", json.dumps(real_receipt))
    profile = publish_program_proofs(h, include=lambda ob: ob.due_gate == Gate.POSTFLIGHT,
                                     client_observation=(real_receipt, VerificationResult.PASS))
    auditor = h["people"][Role.AUDITOR]
    def report():
        return h["plane"].migration_readiness(auditor, h["app"], profile)["report"]["run_verification"]
    assert report()["reason"] == "postcheck_unverified"
    assert drive().state == HandoffState.HANDOFF_COMPLETE
    verified = report()
    assert verified["status"] == "verified" and all(len(value) == 64 for value in verified["phase_receipts"].values())
    assert len(set(verified["phase_receipts"].values())) == 2
    from sova.domain.costs import COST_CATEGORIES, TRANSITION_CATEGORIES
    from sova_security.adapters.documents import document_hash

    source, target = (h["world"][side].profile_id for side in ("source", "target"))
    program, _, reference = h["program_gate"]
    quote_file = tmp_path / "paired-cost-estimates.json"
    quote_date = datetime.now(UTC)
    quote_dates = {"observed_at": quote_date.isoformat(),
                   "valid_until": (quote_date + timedelta(hours=1)).isoformat()}
    objectives = document_hash(h["world"]["contract"].document["spec"]["availability"])

    def items(categories, price):
        return [{"category": category, "amount": price, "source_ref": "controlled-estimate",
                 "source_sha256": "e" * 64} for category in categories]

    def quote(environment, price):
        return quote_dates | {"environment_id": environment, "resource_id": "orders",
                              "allocation_ref": "controlled-quote", "items": items(COST_CATEGORIES, price)}

    def cost_review(workload):
        raw = {"version": 1, "tenant_id": h["tenant"], "application_id": h["app"], "currency": "USD",
               "period_hours": "1", "workload_sha256": workload, "slo_sha256": objectives,
               "source": quote(source, "5"), "target": quote(target, "3"),
               "transition": quote_dates | {"source_environment_id": source, "target_environment_id": target,
                                           "items": items(TRANSITION_CATEGORIES, "2")}}
        raw_bytes = json.dumps(raw).encode()
        quote_file.write_bytes(raw_bytes)
        quote_file.chmod(0o600)
        registration = {"file": str(quote_file), "record_sha256": sha256(raw_bytes).hexdigest(),
                        "source_environment_id": source, "target_environment_id": target,
                        "workload_sha256": workload, "slo_sha256": objectives, "horizon_hours": "2",
                        "qualification": {"program_sha256": program.fingerprint, "run_id": reference.run_id}}
        reader = OperationalReadModels([profile.entries[h["tenant"], h["app"]] | {"cost_comparison": registration}])
        amount = h["plane"].operational_observations(auditor, h["app"], reader)["cost_comparison"]
        assert amount["economically_beneficial"] and amount["authorizes_execution"] is False
        return amount["placement_review"]

    assert cost_review(h["unit"])["status"] == "candidate"
    assert cost_review("a" * 64)["reason"] == "workload_or_direction_changed"
    PostgresSecurityHolds(h["connect"], tenant_id=h["tenant"]).open_hold(
        SecurityHold("program-review", h["program_gate"][0].target_scope, "security", "Controlled postcheck hold",
                     datetime.now(UTC) - timedelta(seconds=1)),
    )
    assert report()["reason"] == "active_security_hold"
    assert cost_review(h["unit"])["reason"] == "qualified_handoff_required"
    publish_program_proofs(h, include=lambda ob: ob.verifier_version == CLIENT_COMPLETION_VERIFIER,
                           client_observation=(missing, VerificationResult.UNKNOWN))
    assert report()["reason"] == "evidence_missing"


def test_worker_holds_before_target_activation_when_pause_budget_is_exhausted(
        postgres_database, now, business, tmp_path):
    h = admitted(postgres_database, now, business, witness_dir=tmp_path, pause_budget_ms=1)
    w = worker(h, "worker-with-short-budget")
    record = w.drive(h["tenant"], h["app"], h["unit"])
    assert record.state == HandoffState.SAFE_HOLD and record.reason == "CONTRACT_BREACH"
    assert record.fence_verified and not record.activation_possible
    assert record.owner_environment == record.source_environment
    assert h["route"].get() == business["names"]["src"]
    lifecycle = PostgresLifecycleRepository(h["connect"], tenant_id=h["tenant"])
    with lifecycle.transaction() as conn:
        actions = {row[0] for row in conn.execute(
            "SELECT command_document->>'action' FROM sova_control.effects WHERE application_id=%s",
            (h["app"],),
        )}
    assert "pause_admission" in actions and "activate_target" not in actions and "commit_route" not in actions
    assert (h["app"], h["unit"]) not in w.open_units(h["tenant"])


def protection_attestations(h):
    # These seven paired observations are the contract inputs for this worker
    # exercise. The migrated PostgreSQL data, approval, and ledger are real.
    policy = h["policy"]
    obligations = [(row.obligation(side), getattr(row, side))
                   for row in policy.requirements for side in ("source", "target")]
    now = observed_database_time(h["connect"])
    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="protection-fixture",
                                   key_id="isolated-key")
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex,
                          tuple(o.scope for o, _ in obligations),
                          tuple(sorted({o.verifier_version for o, _ in obligations})),
                          now - timedelta(seconds=1), now + timedelta(minutes=3))
    change = VerifierTrustChange(h["tenant"], h["app"], 1, trust, "security-requester",
                                 "security-approver", "Worker protection fixture", now,
                                 now + timedelta(minutes=1))
    registry = PostgresVerifierRegistry(h["connect"], tenant_id=h["tenant"], application_id=h["app"])
    registry.publish(change)
    envelopes = []
    for obligation, endpoint in obligations:
        record = EvidenceRecord(
            "fixture-" + obligation.obligation_id, obligation.obligation_id, obligation.scope,
            endpoint.revisions(policy.fingerprint), obligation.verifier_version,
            now, now + timedelta(minutes=2), VerificationResult.PASS, "test-observation", "c" * 64,
        )
        envelopes.append(signer.sign(record, issued_at=now))
    return registry, change, envelopes


def test_missing_protection_does_not_burn_the_next_step(postgres_database, now, business, tmp_path):
    h = admitted(postgres_database, now, business, witness_dir=tmp_path, protected=True)
    _, _, envelopes = protection_attestations(h)
    attestor = h["people"][Role.ATTESTOR]
    for envelope in envelopes[:-1]:
        h["plane"].attest(attestor, envelope.document)
    auditor = h["people"][Role.AUDITOR]
    root = f"/v1/tenants/{h['tenant']}/applications/{h['app']}/plans/{h['plan'].plan_id}"
    with TestClient(create_app(h["plane"], lambda _: auditor)) as api:
        snapshot = api.get(root + "/protection")
        assert snapshot.status_code == 200
        assert api.get(root.replace(h["tenant"], "unrelated-tenant") + "/protection").status_code == 403
        assert api.get(root.replace("/applications/" + h["app"] + "/", "/applications/other-app/")
                       + "/protection").status_code == 404
    waiting = snapshot.json()
    assert waiting["state"] == "blocked" and not waiting["authorizes_execution"]
    assert sum(row["comparison"] == "unverified" for row in waiting["checks"]) == 1
    with pytest.raises(ProtectionBlocked, match="Current protection evidence required"):
        worker(h, "worker-waiting").drive(h["tenant"], h["app"], h["unit"])
    lifecycle = PostgresLifecycleRepository(h["connect"], tenant_id=h["tenant"])
    with lifecycle.transaction() as conn:
        assert conn.execute("SELECT count(*) FROM sova_control.effects WHERE application_id=%s AND command_document ->> 'action' = 'pause_admission'", (h["app"],)).fetchone() == (0,)
    assert h["route"].get() == business["names"]["src"]
    h["plane"].attest(attestor, envelopes[-1].document)
    ready = h["plane"].plan_protection(auditor, h["app"], h["plan"].plan_id)
    assert ready["state"] == "satisfied" and ready["plan_digest"] == h["plan"].fingerprint
    record = worker(h, "worker-restarted").drive(h["tenant"], h["app"], h["unit"])
    assert record.state == HandoffState.HANDOFF_COMPLETE, (record.reason, record.held_from)
    assert h["route"].get() == business["names"]["tgt"]
    with business["connect"](business["names"]["tgt"]) as conn:
        assert conn.execute("SELECT count(*) FROM orders").fetchone() == (50,)
    h["plane"].clock = lambda: h["plan"].valid_until
    expired = h["plane"].plan_protection(auditor, h["app"], h["plan"].plan_id)
    assert expired["state"] == "expired" and "checks" not in expired


def test_revocation_after_route_reservation_is_recorded_and_requires_failback(
    postgres_database, now, business, tmp_path, monkeypatch,
):
    h = admitted(postgres_database, now, business, witness_dir=tmp_path, protected=True)
    registry, trust_change, envelopes = protection_attestations(h)
    for envelope in envelopes:
        h["plane"].attest(h["people"][Role.ATTESTOR], envelope.document)
    adapter_id = h["world"]["manifest"].adapter_id
    build = h["catalog"].factories[adapter_id]
    validation_calls = 0

    def instrumented(*args):
        execution = build(*args)
        original = execution.adapter.validate

        def validate(command):
            nonlocal validation_calls
            original(command)
            if command.action == "commit_route":
                validation_calls += 1
                if validation_calls == 2:
                    at = observed_database_time(h["connect"])
                    registry.publish(replace(trust_change, revision=2,
                                             trust=replace(trust_change.trust, revoked=True),
                                             approved_at=at, approval_until=at + timedelta(minutes=1)))

        monkeypatch.setattr(execution.adapter, "validate", validate)
        return execution

    monkeypatch.setitem(h["catalog"].factories, adapter_id, instrumented)
    record = worker(h, "worker-before-revocation").drive(h["tenant"], h["app"], h["unit"])
    assert validation_calls == 2
    assert record.state == HandoffState.FAILBACK_REQUIRED and record.activation_possible
    assert h["route"].get() == business["names"]["src"]
    assert worker(h, "worker-restarted").drive(h["tenant"], h["app"], h["unit"]) == record
    snapshot = h["plane"].plan_protection(h["people"][Role.AUDITOR], h["app"], h["plan"].plan_id)
    assert snapshot["state"] == "blocked" and not snapshot["authorizes_execution"]
    lifecycle = PostgresLifecycleRepository(h["connect"], tenant_id=h["tenant"])
    with lifecycle.transaction() as conn:
        assert conn.execute("SELECT status FROM sova_control.effects WHERE application_id=%s AND command_document ->> 'action' = 'commit_route'", (h["app"],)).fetchall() == [("confirmed_not_applied",)]


def test_worker_rechecks_hold_after_reserving_route_change(postgres_database, now, business,
                                                           tmp_path, monkeypatch):
    h = admitted(postgres_database, now, business, witness_dir=tmp_path)
    adapter_id = h["world"]["manifest"].adapter_id
    build = h["catalog"].factories[adapter_id]
    validations = 0

    def instrumented(*args):
        execution = build(*args)
        original = execution.adapter.validate

        def validate(command):
            nonlocal validations
            original(command)
            if command.action != "commit_route":
                return
            validations += 1
            if validations == 2:
                with h["connect"]() as conn:
                    recorded_at = conn.execute("SELECT clock_timestamp()").fetchone()[0]
                PostgresSecurityHolds(h["connect"], tenant_id=h["tenant"]).open_hold(
                    SecurityHold("route-security-hold", command.scope, "fixture-security",
                                 "Independent reviewer put the route on hold", recorded_at)
                )

        monkeypatch.setattr(execution.adapter, "validate", validate)
        return execution

    monkeypatch.setitem(h["catalog"].factories, adapter_id, instrumented)
    with pytest.raises(RepositoryConflict, match="security hold"):
        worker(h, "worker-a").drive(h["tenant"], h["app"], h["unit"])

    assert validations == 2 and h["route"].get() == business["names"]["src"]
    lifecycle = PostgresLifecycleRepository(h["connect"], tenant_id=h["tenant"])
    with lifecycle.transaction() as conn:
        observed = conn.execute(
            """SELECT status FROM sova_control.effects WHERE application_id=%s
               AND command_document ->> 'action' = 'commit_route'""",
            (h["app"],),
        ).fetchone()
    assert observed == ("confirmed_not_applied",)

def test_what_each_probe_observed_is_kept_under_its_signed_digest(postgres_database, now,
                                                                  business, tmp_path):
    import hashlib

    h = admitted(postgres_database, now, business, witness_dir=tmp_path)
    worker(h, "worker-a").drive(h["tenant"], h["app"], h["unit"])
    auditor = Principal("auditor-person", h["tenant"], frozenset({Role.AUDITOR}))
    listed = h["plane"].evidence(auditor, h["app"])["evidence"]
    assert {e["obligation_id"] for e in listed} >= {o.obligation_id
                                                    for o in h["plan"].obligations}
    assert all(e["result"] == "pass" and e["observation_kept"] for e in listed), listed
    fence = next(e for e in listed if e["obligation_id"] == "fence.source_writes_denied")
    seen = h["plane"].observation(auditor, h["app"], fence["artifact_digest"])
    assert seen["observation"]["probe"] == "write_denied"
    text = json.dumps(seen["observation"], sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)
    assert hashlib.sha256(text.encode()).hexdigest() == fence["artifact_digest"]
    # Another tenant sees none of it.
    stranger = Principal("auditor-person", "tenant-" + "0" * 32, frozenset({Role.AUDITOR}))
    assert h["plane"].evidence(stranger, h["app"]) == {"evidence": []}
    # The runtime role cannot store a text under another digest, nor change one.
    with psycopg.connect(h["dsn"], user=h["role"]) as conn:
        conn.execute("SELECT set_config('sova.tenant_id', %s, false)", (h["tenant"],))
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("""INSERT INTO sova_control.evidence_observations
                (tenant_id,application_id,artifact_digest,obligation_id,document)
                VALUES(%s,%s,%s,'forged','{"probe":"forged"}')""",
                         (h["tenant"], h["app"], fence["artifact_digest"][::-1]))
        conn.rollback()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE sova_control.evidence_observations SET document='{}'")


def test_a_handoff_another_worker_holds_is_left_alone(postgres_database, now, business,
                                                      tmp_path):
    h = admitted(postgres_database, now, business, witness_dir=tmp_path)
    lifecycle = PostgresLifecycleRepository(h["connect"], tenant_id=h["tenant"])
    operation = "handoff-" + h["plan"].plan_id[-24:]
    PostgresExecutionOwnership(lifecycle).acquire(h["app"], operation, "worker-elsewhere",
                                                  lease_seconds=60)
    assert worker(h, "worker-b").drive(h["tenant"], h["app"], h["unit"]) is None


class SlowStep:
    """The adapter, with one step taking longer than a whole lease."""

    def __init__(self, inner, action, seconds):
        self.inner, self.action, self.seconds = inner, action, seconds
        self.adapter_id = inner.adapter_id

    def validate(self, command):
        self.inner.validate(command)

    def apply(self, command):
        self.inner.apply(command)
        if command.action == self.action:
            time.sleep(self.seconds)

    def readback(self, command, now):
        return self.inner.readback(command, now)


def test_a_step_longer_than_a_lease_keeps_its_lease_while_it_runs(postgres_database, now,
                                                                   business, tmp_path):
    """Copying a large table outlasts a lease; the keeper renews it during the
    step, so the readback is recorded under the same lease, not refused."""
    h = admitted(postgres_database, now, business, witness_dir=tmp_path)
    adapter_id = h["world"]["manifest"].adapter_id
    inner = h["catalog"].factories[adapter_id]

    def slow(tenant_id, application_id, revision):
        execution = inner(tenant_id, application_id, revision)
        return Execution(SlowStep(execution.adapter, "copy_content", 5), execution.measure)

    w = HandoffWorker(h["connect"], settings=h["settings"],
                      catalog=AdapterCatalog({adapter_id: slow}), signer=h["signer"],
                      clock=h["clock"], owner_id="worker-slow", lease_seconds=2,
                      max_step_seconds=60)
    record = w.drive(h["tenant"], h["app"], h["unit"])
    assert record.state == HandoffState.HANDOFF_COMPLETE, (record.reason, record.held_from)


def crashed_mid_step(h, business, tmp_path, owner):
    """Worker ``owner`` dies right after copying: the effect happened, its
    readback was never recorded. Its lease is then made to run out."""
    names = business["names"]
    spec = {"dsn": h["dsn"], "role": h["role"], "tenant": h["tenant"],
            "settings": {"registry_verifier_version": "registry-attestor-1",
                         "evidence_verifier": "handoff-verifier-1",
                         "evidence_issuer": "handoff-producer"},
            "witness": str(tmp_path / f"{h['tenant']}.log"),
            "key": h["key"].private_bytes_raw().hex(),
            "adapter_id": h["world"]["manifest"].adapter_id, "names": names,
            "app_role": business["app"], "batch_role": business["batch"],
            "local_dsn": business["servers"][names["src"]] if "servers" in business
            else os.environ["SOVA_TEST_POSTGRES_DSN"],
            "application": h["app"], "unit": h["unit"], "crash_after": "copy_content",
            "owner": owner}
    child = subprocess.run([sys.executable, str(CHILD), json.dumps(spec)],
                           capture_output=True, text=True, timeout=300,
                           env={**os.environ, "PYTHONPATH": os.environ.get("PYTHONPATH", "")})
    assert child.returncode == 17, child.stderr[-2000:]  # died as planned, mid-step
    lifecycle = PostgresLifecycleRepository(h["connect"], tenant_id=h["tenant"])
    with lifecycle.transaction() as conn:  # make the lease run out now
        conn.execute("UPDATE sova_control.app_execution SET valid_until=clock_timestamp()"
                     " - interval '1 second' WHERE application_id=%s", (h["app"],))


def test_a_gone_pod_without_remote_settlement_cannot_recover_an_inflight_effect(
        postgres_database, now, business, tmp_path):
    """Pod death alone never settles requests already received remotely."""
    h = admitted(postgres_database, now, business, witness_dir=tmp_path)
    pod_a, pod_b = str(uuid4()), str(uuid4())
    crashed_mid_step(h, business, tmp_path, f"worker-a-0.{pod_a}.{uuid4().hex[:12]}")
    still_running = KubernetesWorkerQuiescence(pod_running=lambda name, uid: True,
                                               clock=h["clock"])
    assert worker(h, "worker-b", quiescence=still_running).drive(
        h["tenant"], h["app"], h["unit"]) is None  # no proof: hands off
    owner_b = f"worker-b-0.{pod_b}.{uuid4().hex[:12]}"
    gone = KubernetesWorkerQuiescence(
        pod_running=lambda name, uid: False if (name, uid) == ("worker-a-0", pod_a)
        else None, clock=h["clock"], this_owner=owner_b)
    record = worker(h, owner_b, quiescence=gone).drive(h["tenant"], h["app"], h["unit"])
    assert record is None
    assert h["route"].get() == business["names"]["src"]


def test_same_pod_restart_without_remote_settlement_does_not_recover_a_step(
        postgres_database, now, business, tmp_path):
    """The container restarts in place: same pod, so the API says it runs. The
    new process knows its predecessor stopped, but that does not settle its
    remote requests. Neither the new instance nor another pod may recover."""
    h = admitted(postgres_database, now, business, witness_dir=tmp_path)
    pod = str(uuid4())
    crashed_mid_step(h, business, tmp_path, f"worker-a-0.{pod}.{uuid4().hex[:12]}")
    running = lambda name, uid: True  # noqa: E731 - the pod itself was never replaced
    other = f"worker-b-0.{uuid4()}.{uuid4().hex[:12]}"
    assert worker(h, other, quiescence=KubernetesWorkerQuiescence(
        pod_running=running, clock=h["clock"], this_owner=other)).drive(
        h["tenant"], h["app"], h["unit"]) is None
    again = f"worker-a-0.{pod}.{uuid4().hex[:12]}"
    record = worker(h, again, quiescence=KubernetesWorkerQuiescence(
        pod_running=running, clock=h["clock"], this_owner=again)).drive(
        h["tenant"], h["app"], h["unit"])
    assert record is None
    assert h["route"].get() == business["names"]["src"]
