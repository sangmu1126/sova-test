"""Read the six themes from the scoped program and currently trusted signatures."""

from datetime import timedelta
from hashlib import sha256

from psycopg import Error as PostgresError
from psycopg.types.json import Jsonb

from sova.adapters.ed25519_evidence import Ed25519EvidenceVerifier
from sova.adapters.postgres_evidence_observations import PostgresEvidenceObservations, evidence_channel_key, lock_app_evidence, observation_text
from sova.adapters.postgres_governance import PostgresSecurityHolds
from sova.adapters.postgres_migration_programs import PostgresMigrationProgramRepository
from sova.adapters.postgres_operations import PostgresOperationRepository
from sova.adapters.postgres_registrations import lock_service_contract
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.domain.contracts import ContractError, digest, identifier, utc
from sova.domain.evidence import Gate, VerificationResult
from sova.domain.json_documents import json_document
from sova.domain.migration_phases import MigrationPhase
from sova.domain.migration_program import (
    AREA_TITLES, CLIENT_COMPLETION_VERIFIER, MigrationArea, check_program_run, matches_program_observation, program_run_digest,
    six_area_catalog,
)
from sova.ports.plans import RecordNotFound
from sova_security.adapters.documents import document_hash
from sova_security.adapters.signed_evidence_codec import decode_envelope


_CHANNEL_EVIDENCE_SQL = """SELECT c.id, e.evidence_id, e.key_id, e.digest, e.document, e.observed, e.sort_key,
       a.obligation_id, a.document
FROM jsonb_to_recordset(%(refs)s::jsonb) AS c(id text, issuer text, channel text)
CROSS JOIN LATERAL (
    SELECT evidence_id,key_id,digest,document,
           document #>> '{evidence,observed_at}' AS observed,
           program_observed_key AS sort_key
    FROM sova_control.signed_security_evidence
    WHERE program_channel_key=c.channel COLLATE "C"
      AND tenant_id=%(tenant)s AND application_id=%(app)s AND issuer_id=c.issuer
    ORDER BY sort_key DESC LIMIT 2
) e LEFT JOIN sova_control.evidence_observations a
     ON a.tenant_id=%(tenant)s AND a.application_id=%(app)s
    AND a.artifact_digest=(e.document #>> '{evidence,artifact_digest}')
ORDER BY c.id, e.sort_key DESC"""


def check_program_observation_registration(spec):
    if type(spec) is not dict or set(spec) - {"run"} != {"program_sha256", "contract_sha256", "issuers"}:
        raise ContractError("Exact operator-pinned program observation required")
    digest(spec["program_sha256"])
    digest(spec["contract_sha256"])
    if "run" in spec:
        check_program_run(spec["run"])
    issuers = spec["issuers"]
    if type(issuers) is not dict or not 1 <= len(issuers) <= 64:
        raise ContractError("Bounded program verifier channels required")
    return {identifier(verifier): identifier(issuer) for verifier, issuer in issuers.items()}


def unavailable():
    return {"status": "unavailable", "catalog": six_area_catalog(), "report": None}


def _channels(program, issuers):
    return {
        ob.obligation_id: (ob.scope, issuers[ob.verifier_version])
        for item in program.requirements
        if (ob := item.obligation).verifier_version in issuers
    }


def _channel_ref(obligation_id, scope, issuer):
    return {"id": obligation_id, "issuer": issuer, "channel": evidence_channel_key(obligation_id, scope, issuer)}


def _bound_artifact(record, obligation_id, artifact, spec, availability):
    if obligation_id != record.obligation_id or type(artifact) is not str:
        return None
    if sha256(artifact.encode()).hexdigest() != record.artifact_digest:
        return None
    document = json_document(artifact, 65536)
    require_receipts = (record.verifier_version == CLIENT_COMPLETION_VERIFIER
                        and record.result == VerificationResult.PASS)
    if not matches_program_observation(document, spec["program_sha256"], spec["contract_sha256"],
                                       obligation_id, require_client_receipts=require_receipts,
                                       availability=availability, run=spec.get("run")):
        return None
    return document


def _public_client_completion(artifact, availability):
    observed = artifact["observation"]
    return {
        "requests": observed["client_confirmed"],
        "maximum_completion_ms": observed["maximum_completion_ms"],
        "completion_budget_ms": availability["max_client_completion_wait_ms"],
        "write_admission_pause_ms": observed["write_admission_pause_ms"],
        "write_pause_budget_ms": availability["max_write_admission_pause_ms"],
    }


def publish_program_observation(lifecycle, registrations, application, spec, envelope, artifact, actor):
    issuers = check_program_observation_registration(spec)
    record = envelope.evidence
    if (record.scope.tenant_id, record.scope.application_id) != (lifecycle.tenant_id, application):
        raise ContractError("Signed program observation crosses the registered application")
    text = observation_text(artifact)
    programs = PostgresMigrationProgramRepository(lifecycle)
    observations = PostgresEvidenceObservations(lifecycle.connect, tenant_id=lifecycle.tenant_id)
    registry = PostgresVerifierRegistry(lifecycle.connect, tenant_id=lifecycle.tenant_id, application_id=application)
    trust_lock = document_hash({"tenant": lifecycle.tenant_id, "app": application,
                                "issuer": envelope.issuer_id, "key": envelope.key_id})
    with lifecycle.transaction() as conn:
        conn.execute("SET LOCAL statement_timeout='2500ms'")
        lock_service_contract(conn, lifecycle.tenant_id, application, shared=True)
        lock_app_evidence(conn, lifecycle.tenant_id, application, shared=False)
        conn.execute("SELECT pg_advisory_xact_lock_shared(hashtextextended(%s,0))", (trust_lock,))
        current = registrations._current(conn, "service_contract", application)
        if current is None or current.digest != spec["contract_sha256"]:
            raise ContractError("The registered service contract no longer matches")
        program = programs._get_program(conn, application, spec["program_sha256"])
        if not _registered_program_matches(program, spec):
            raise ContractError("Registration differs from the compiled migration run or verifier channels")
        item = next((r.obligation for r in program.requirements if r.obligation.obligation_id == record.obligation_id), None)
        now = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        if (item is None or record.scope != item.scope or record.verifier_version != item.verifier_version
                or issuers.get(item.verifier_version) != envelope.issuer_id or record.revisions != program.revisions
                or not program.issued_at <= record.observed_at <= now < min(program.valid_until, record.valid_until)):
            raise ContractError("Observation is outside the registered program channel")
        persisted = _bound_artifact(record, item.obligation_id, text, spec, current.document["spec"]["availability"])
        if persisted is None:
            raise ContractError("The signed artifact does not match the registered program")
        if item.verifier_version != CLIENT_COMPLETION_VERIFIER or record.result != VerificationResult.PASS:
            summary = persisted["observation"]
            if set(summary) != {"report_sha256"}:
                raise ContractError("General observations carry only the independently retained report digest")
            digest(summary["report_sha256"])
        trust = registry._latest(conn, envelope.issuer_id, envelope.key_id)
        if trust is None:
            raise ContractError("Current verifier trust required for this observation")
        Ed25519EvidenceVerifier(lambda *_: trust.trust).verify(envelope, expected_record=record, now=now)
        if observations._insert_attested(conn, envelope, text):
            lifecycle.audit(conn, lifecycle.tenant_id, application, record.evidence_id,
                            "migration_observation_published", actor, 1)
    return {"evidence_id": record.evidence_id, "artifact_sha256": record.artifact_digest,
            "program_sha256": program.fingerprint, "authorizes_execution": False}


def _envelopes(lifecycle, application, channels, spec, availability):
    if not channels:
        return (), {}
    refs = [_channel_ref(key, scope, issuer) for key, (scope, issuer) in channels.items()]
    with lifecycle.transaction() as conn:
        conn.execute("SET LOCAL statement_timeout='2500ms'")
        rows = conn.execute(
            _CHANNEL_EVIDENCE_SQL,
            {"refs": Jsonb(refs), "tenant": lifecycle.tenant_id, "app": application},
        ).fetchall()
    # UTC is encoded at second or microsecond precision. In the C collation,
    # the UTC suffix sorts before a fractional component of the same second.
    latest, ambiguous = {}, set()
    for obligation_id, evidence_id, key_id, fingerprint, document, observed_at, sort_key, artifact_for, artifact in rows:
        if obligation_id not in latest:
            latest[obligation_id] = (sort_key, observed_at, evidence_id, key_id, fingerprint, document, artifact_for, artifact)
        elif sort_key == latest[obligation_id][0]:
            ambiguous.add(obligation_id)
    result, completions = [], {}
    for obligation_id, row in latest.items():
        if obligation_id in ambiguous:
            continue
        _, at, evidence_id, key_id, fingerprint, document, artifact_for, artifact = row
        try:
            envelope = decode_envelope(document)
            record = envelope.evidence
            if ((record.scope, envelope.issuer_id) != channels[obligation_id]
                    or (record.obligation_id, record.evidence_id, envelope.key_id, envelope.fingerprint,
                        record.observed_at.isoformat()) != (obligation_id, evidence_id, key_id, fingerprint, at)):
                continue
            document = _bound_artifact(record, artifact_for, artifact, spec, availability)
            if document is None:
                continue
            result.append(envelope)
            if record.verifier_version == CLIENT_COMPLETION_VERIFIER and record.result == VerificationResult.PASS:
                completions[record.evidence_id] = _public_client_completion(document, availability)
        except (ContractError, KeyError, TypeError, ValueError):
            continue
    return result, completions


def _run_verification(programs, lifecycle, application, program, run, report, observed_at):
    result = {"run_id": run["run_id"], "status": "incomplete", "reason": "evidence_missing",
              "phase_receipts": None}
    if not report["all_areas_verified"]:
        return result
    migration = next(area for area in report["areas"] if area["id"] == MigrationArea.MIGRATION)
    if not any(row["due_gate"] == Gate.POSTFLIGHT and row.get("proof", {}).get("client_completion") is not None
               for row in migration["requirements"]):
        return dict(result, reason="client_completion_missing")
    operations = PostgresOperationRepository(lifecycle)
    receipts = {}
    expected_run = program_run_digest(run)
    prior = program.issued_at
    for phase in (MigrationPhase.CUTOVER, MigrationPhase.POSTCHECK):
        try:
            operation, completion = programs.get_phase_completion(operations, application, run[f"{phase}_operation_id"])
            finished = operation.state.updated_at
            if (completion.phase != phase or completion.program_digest != program.fingerprint
                    or completion.run_digest != expected_run
                    or not prior <= finished <= observed_at
                    or min(observation.observed_at for observation in completion.observations) < prior):
                return dict(result, reason=f"{phase}_unverified")
            if operation.state.security_hold:
                return dict(result, reason="active_security_hold")
            receipts[str(phase)] = completion.fingerprint
            prior = finished
        except (RecordNotFound, ContractError):
            return dict(result, reason=f"{phase}_unverified")
    try:
        holds = PostgresSecurityHolds(lifecycle.connect, tenant_id=lifecycle.tenant_id)
        if holds.active_holds(application):
            return dict(result, reason="active_security_hold")
    except ContractError:
        return dict(result, reason="hold_state_unverified")
    return dict(result, status="verified", reason=None, phase_receipts=receipts)


def _registered_program_matches(program, spec):
    return (
        (program.service_contract_digest is None or spec["contract_sha256"] == program.service_contract_digest)
        and (not program.verifier_issuers or spec["issuers"] == dict(program.verifier_issuers))
        and (program.run_digest is None or ("run" in spec and program_run_digest(spec["run"]) == program.run_digest))
    )

def read_program_observation(lifecycle, registrations, application, spec, *, clock):
    try:
        issuers = check_program_observation_registration(spec)
        before = registrations.current("service_contract", application)
        if before is None or before.digest != spec["contract_sha256"]:
            return unavailable()
        programs = PostgresMigrationProgramRepository(lifecycle)
        program = programs.get_program(application, spec["program_sha256"])
        if not _registered_program_matches(program, spec) or not program.issued_at <= utc(clock()) < program.valid_until:
            return unavailable()
        availability = before.document["spec"]["availability"]
        envelopes, completions = _envelopes(lifecycle, application, _channels(program, issuers), spec, availability)
        candidates = tuple(envelope for envelope in envelopes if envelope.evidence.observed_at >= program.issued_at)
        registry = PostgresVerifierRegistry(lifecycle.connect, tenant_id=lifecycle.tenant_id, application_id=application)
        # One read per key per snapshot. Verify each signed result with the
        # scope and method restrictions in that most recent trust revision.
        trusts = {}
        now = utc(clock())
        for key in {(envelope.issuer_id, envelope.key_id) for envelope in candidates}:
            try:
                trusts[key] = registry.latest(*key)
            except (ContractError, RecordNotFound):
                continue
        after = registrations.current("service_contract", application)
        if after is None or (before.digest, before.revision) != (after.digest, after.revision):
            return unavailable()
        if any(registry.latest(*key) != trust for key, trust in trusts.items()):
            return unavailable()
        finish = utc(clock())
        if not now <= finish < program.valid_until:
            return unavailable()
        verified = []
        verifier = Ed25519EvidenceVerifier(lambda issuer, key: trusts[(issuer, key)].trust)
        for envelope in candidates:
            if (envelope.issuer_id, envelope.key_id) in trusts:
                try:
                    verified.append(verifier.verify(envelope, expected_record=envelope.evidence, now=finish))
                except ContractError:
                    continue
        # Cap the UI's lifetime at the first accepted evidence or trust expiry.
        report = program.assess(tuple(verified), Gate.POSTFLIGHT, now=finish)
        listed = {record.evidence_id: record for record in verified if record.observed_at <= finish < record.valid_until}
        proof_expirations = []
        for area in report["areas"]:
            for row in area["requirements"]:
                if (record := listed.get(row["evidence_id"])) is not None:
                    row["proof"] = {
                        "artifact_digest": record.artifact_digest,
                        "verifier": record.verifier_version,
                        "observed_at": record.observed_at.isoformat(),
                        "valid_until": record.valid_until.isoformat(),
                    }
                    if (completion := completions.get(record.evidence_id)) is not None:
                        row["proof"]["client_completion"] = completion
                    proof_expirations.append(record.valid_until)
        expiry = min(program.valid_until, now + timedelta(seconds=10),
                     *proof_expirations,
                     *(change.trust.valid_until for change in trusts.values() if finish < change.trust.valid_until))
        if "run" in spec:
            report["run_verification"] = _run_verification(
                programs, lifecycle, application, program, spec["run"], report, finish,
            )
        if not finish <= utc(clock()) < expiry:
            return unavailable()
        catalog = [{
            "id": str(area), "title": AREA_TITLES[area], "requirements": [
                {"id": item.obligation.obligation_id, "objective": item.objective,
                 "due_gate": int(item.obligation.due_gate), "verifier": item.obligation.verifier_version}
                for item in program.requirements if item.area == area
            ],
        } for area in MigrationArea]
        return {"status": "connected", "catalog": catalog, "report": report, "observed_at": finish.isoformat(),
                "expires_at": expiry.isoformat(), "evidence_boundary": "registered_program_signed_observations"}
    except (ContractError, RecordNotFound, PostgresError):
        return unavailable()
