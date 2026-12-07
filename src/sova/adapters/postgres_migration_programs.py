"""Immutable phase bindings; trusted publisher and read-only worker are separate.

Use an authenticated server-side action registry. Stored reason/phase labels
alone never grant a lower gate. No schema creation or role grants happen here.
"""

from hashlib import sha256

from psycopg.types.json import Jsonb
from sova_security.adapters.documents import document_hash
from sova_security.adapters.signed_evidence_codec import decode_envelope

from sova.adapters.ed25519_evidence import Ed25519EvidenceVerifier
from sova.adapters.migration_codec import decode_migration_program
from sova.adapters.postgres_evidence_observations import evidence_channel_key, lock_app_evidence
from sova.adapters.postgres_registrations import PostgresRegistrations, lock_service_contract
from sova.adapters.postgres_verifier_registry import PostgresVerifierRegistry
from sova.application.migration_phases import (
    MigrationPhase,
    compile_migration_phase,
    phase_action_digest,
)
from sova.domain.contracts import ContractError, digest, identifier
from sova.domain.evidence import EvidenceRecord, VerificationResult, evaluate_gate
from sova.domain.json_documents import json_document
from sova.domain.migration_program import CLIENT_COMPLETION_VERIFIER, matches_program_observation, program_run_digest
from sova.ports.plans import RecordNotFound, RepositoryConflict


class PostgresMigrationProgramRepository:
    def __init__(self, lifecycle):
        self.lifecycle = lifecycle
        self.tenant_id = lifecycle.tenant_id

    def save_program(self, program, *, actor_id):
        identifier(actor_id, "program publisher")
        self.lifecycle.require_scope(program.source_scope)
        with self.lifecycle.transaction() as conn:
            if program.service_contract_digest is not None:
                application = program.source_scope.application_id
                lock_service_contract(conn, self.tenant_id, application, shared=True)
                now = conn.execute("SELECT clock_timestamp()").fetchone()[0]
                registered = PostgresRegistrations(self.lifecycle.connect, tenant_id=self.tenant_id)._current(
                    conn, "service_contract", application,
                )
                if (registered is None or registered.digest != program.service_contract_digest
                        or not program.issued_at <= now < program.valid_until):
                    raise ContractError("Program needs a current pinned service contract and validity")
            inserted = conn.execute(
                "INSERT INTO sova_control.migration_programs(tenant_id,application_id,program_digest,document,issued_at,valid_until,created_by) VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING program_digest",
                (
                    self.tenant_id,
                    program.source_scope.application_id,
                    program.fingerprint,
                    Jsonb(program.document),
                    program.issued_at,
                    program.valid_until,
                    actor_id,
                ),
            ).fetchone()
            current = self._get_program(
                conn, program.source_scope.application_id, program.fingerprint
            )
            if current != program:
                raise RepositoryConflict("Stored migration program differs")
            if inserted:
                self.lifecycle.audit(
                    conn,
                    self.tenant_id,
                    program.source_scope.application_id,
                    program.fingerprint,
                    "migration_program_created",
                    actor_id,
                    1,
                )

    def _bind_handoff(self, conn, plan, program_digest):
        self.lifecycle.require_scope(plan.steps[0].scope)
        expected = (plan.plan_id, plan.fingerprint, plan.origin_plan_digest)
        conn.execute("""INSERT INTO sova_control.program_handoff_bindings
               (tenant_id,application_id,program_digest,plan_id,plan_digest,compiled_digest)
               VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                     (self.tenant_id, plan.application_id, program_digest, *expected))
        row = conn.execute("""SELECT plan_id,plan_digest,compiled_digest FROM sova_control.program_handoff_bindings
            WHERE tenant_id=%s AND application_id=%s AND program_digest=%s""",
                           (self.tenant_id, plan.application_id, program_digest)).fetchone()
        if row != expected:
            raise RepositoryConflict("A migration program is already bound to another handoff plan")

    def _get_program(self, conn, application_id, program_digest):
        digest(program_digest)
        row = conn.execute(
            "SELECT document,issued_at,valid_until FROM sova_control.migration_programs WHERE tenant_id=%s AND application_id=%s AND program_digest=%s",
            (self.tenant_id, application_id, program_digest),
        ).fetchone()
        if row is None:
            raise RecordNotFound("Migration program not found")
        program = decode_migration_program(row[0])
        if (
            program.source_scope.tenant_id,
            program.source_scope.application_id,
            program.fingerprint,
            program.issued_at,
            program.valid_until,
        ) != (self.tenant_id, application_id, program_digest, row[1], row[2]):
            raise ContractError("Stored migration program integrity mismatch")
        return program

    def get_program(self, application_id, program_digest):
        with self.lifecycle.transaction() as conn:
            return self._get_program(conn, application_id, program_digest)

    def require_evidence(self, binding, evidence, *, operation_id=None):
        """Authenticate the source/target program and current contract in one storage snapshot."""
        with self.lifecycle.transaction() as conn:
            conn.execute("SET LOCAL statement_timeout='2500ms'")
            run_digest = self._require_evidence(conn, binding, evidence, operation_id=operation_id)
            if run_digest is not None and operation_id is not None:
                app = binding.plan.application_id
                lock_app_evidence(conn, self.tenant_id, app, shared=True)
                now = conn.execute("SELECT clock_timestamp()").fetchone()[0]
                accepted = self._current_phase_proofs(binding, evidence, now)
                self._require_current_run_signatures(conn, binding, evidence, accepted)
            return run_digest

    def _require_evidence(self, conn, binding, evidence, *, operation_id=None):
        if (type(evidence) is not tuple or len(evidence) > 4096
                or any(not isinstance(record, EvidenceRecord) for record in evidence)):
            raise ContractError("Immutable migration evidence snapshot required")
        due = {item.obligation_id: item for item in binding.required_obligations(binding.plan)}
        if any(record.obligation_id in due and record.observed_at < binding.program.issued_at for record in evidence):
            raise ContractError("Migration evidence predates the current program")
        refs = [{"obligation_id": record.obligation_id, "artifact_digest": record.artifact_digest}
                for record in evidence if record.obligation_id in due]
        if not refs:
            if binding.program.run_digest is not None:
                raise ContractError("The compiled run has no phase evidence")
            # The execution gate still requires every due proof.
            return
        receipts_due = {
            record.obligation_id for record in evidence if record.obligation_id in due
            and due[record.obligation_id].verifier_version == CLIENT_COMPLETION_VERIFIER
            and record.result == VerificationResult.PASS
        }
        app = binding.plan.application_id
        rows = conn.execute("""SELECT x.obligation_id, x.artifact_digest, h.digest, o.document,
                CASE WHEN x.obligation_id = ANY(%s::text[]) THEN
                    r.canonical::jsonb #> '{spec,availability}' END
                FROM jsonb_to_recordset(%s::jsonb) AS x(obligation_id text, artifact_digest text)
                JOIN sova_control.registration_heads h ON h.tenant_id=%s AND h.subject_id=%s
                    AND h.kind='service_contract'
                JOIN sova_control.registrations r ON r.tenant_id=h.tenant_id AND r.subject_id=h.subject_id
                    AND r.kind=h.kind AND r.revision=h.revision AND r.digest=h.digest
                JOIN sova_control.evidence_observations o ON o.tenant_id=h.tenant_id
                    AND o.application_id=h.subject_id AND o.artifact_digest=x.artifact_digest
                    AND o.obligation_id=x.obligation_id""", (sorted(receipts_due), Jsonb(refs), self.tenant_id, app)).fetchall()
        program_sha256 = binding.program.fingerprint
        if len(rows) != len(refs):
            raise ContractError("Migration evidence is not bound to the current program and service contract")
        runs = []
        for obligation, artifact_digest, contract, artifact, availability in rows:
            document = json_document(artifact, 65536)
            if ((binding.program.service_contract_digest is not None and contract != binding.program.service_contract_digest)
                    or sha256(artifact.encode()).hexdigest() != artifact_digest
                    or not matches_program_observation(
                        document, program_sha256, contract, obligation,
                        require_client_receipts=obligation in receipts_due, availability=availability,
                    )):
                raise ContractError("Migration evidence is not bound to the current program and service contract")
            runs.append(document.get("run"))
        run = runs[0]
        if any(value != run for value in runs):
            raise ContractError("Phase evidence mixes different migration runs")
        run_digest = program_run_digest(run) if run is not None else None
        if binding.program.run_digest is not None and run_digest != binding.program.run_digest:
            raise ContractError("Phase evidence differs from the compiled migration run")
        if run is not None and operation_id is not None:
            self._require_operation_run(conn, binding, operation_id, run)
        return run_digest

    def _require_operation_run(self, conn, binding, operation_id, run):
        if binding.phase not in (MigrationPhase.CUTOVER, MigrationPhase.POSTCHECK):
            return
        if operation_id != run[f"{binding.phase}_operation_id"]:
            raise ContractError("Phase operation differs from the signed migration run")
        if binding.phase == MigrationPhase.POSTCHECK:
            from sova.adapters.postgres_operations import PostgresOperationRepository

            try:
                _, cutover = self._get_phase_completion(
                    conn, PostgresOperationRepository(self.lifecycle), binding.plan.application_id, run["cutover_operation_id"],
                )
            except RecordNotFound:
                raise ContractError("The signed migration run has no verified cutover") from None
            if (cutover.phase != MigrationPhase.CUTOVER or cutover.program_digest != binding.program.fingerprint
                    or cutover.run_digest != program_run_digest(run)):
                raise ContractError("The signed migration run has no matching cutover")

    @staticmethod
    def _current_phase_proofs(binding, evidence, now):
        gate = binding.execution_gate(binding.plan, now)
        assessment = evaluate_gate(gate, binding.plan.obligations, evidence, binding.plan.revisions, now=now)
        required = tuple(d for d in assessment.decisions if d.obligation.required and d.obligation.due_gate <= gate)
        if not required or any(d.result != VerificationResult.PASS or d.evidence_id is None for d in required):
            raise ContractError("Phase requires current passing evidence")
        return {d.evidence_id for d in required}

    def _require_current_run_signatures(self, conn, binding, evidence, accepted):
        application = binding.plan.application_id
        records = {item.evidence_id: item for item in evidence if item.evidence_id in accepted}
        rows = conn.execute(
            """SELECT evidence_id,issuer_id,key_id,digest,document
               FROM sova_control.signed_security_evidence
               WHERE tenant_id=%s AND application_id=%s AND evidence_id=ANY(%s::text[])""",
            (self.tenant_id, application, sorted(accepted)),
        ).fetchall()
        if len(rows) != len(accepted):
            raise ContractError("The run has missing signed evidence at completion")
        pinned_issuers = dict(binding.program.verifier_issuers)
        if pinned_issuers and any(pinned_issuers.get(records[evidence_id].verifier_version) != issuer
                                  for evidence_id, issuer, *_ in rows):
            raise ContractError("Phase evidence was signed by another verifier channel")
        channels = [{"id": evidence_id, "issuer": issuer,
                     "channel": evidence_channel_key(records[evidence_id].obligation_id, records[evidence_id].scope, issuer)}
                    for evidence_id, issuer, *_ in rows]
        current = conn.execute("""SELECT ref.id, array_agg(candidate.evidence_id ORDER BY candidate.stamp DESC),
                       count(DISTINCT candidate.stamp)
                FROM jsonb_to_recordset(%s::jsonb) AS ref(id text,issuer text,channel text)
                CROSS JOIN LATERAL (
                    SELECT evidence_id,program_observed_key AS stamp FROM sova_control.signed_security_evidence
                    WHERE program_channel_key=ref.channel COLLATE "C" AND issuer_id=ref.issuer
                      AND tenant_id=%s AND application_id=%s
                    ORDER BY stamp DESC LIMIT 2
                ) candidate GROUP BY ref.id""", (Jsonb(channels), self.tenant_id, application)).fetchall()
        if (len(current) != len(rows) or any(
                not newest or newest[0] != wanted or len(newest) != distinct for wanted, newest, distinct in current)):
            raise ContractError("Phase evidence was superseded or is ambiguous")
        scopes = {(row[1], row[2]) for row in rows}
        registry = PostgresVerifierRegistry(self.lifecycle.connect, tenant_id=self.tenant_id, application_id=application)
        for issuer_id, key_id in sorted(scopes):
            token = document_hash({"tenant": self.tenant_id, "app": application, "issuer": issuer_id, "key": key_id})
            conn.execute("SELECT pg_advisory_xact_lock_shared(hashtextextended(%s,0))", (token,))
        trusts = {key: registry._latest(conn, *key) for key in scopes}
        if any(trust is None for trust in trusts.values()):
            raise ContractError("The run's verifier trust is missing at completion")
        verify = Ed25519EvidenceVerifier(lambda issuer, key: trusts[(issuer, key)].trust)
        now = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        for evidence_id, issuer_id, key_id, fingerprint, document in rows:
            envelope = decode_envelope(document)
            if (envelope.issuer_id, envelope.key_id, envelope.fingerprint) != (issuer_id, key_id, fingerprint):
                raise ContractError("Stored run evidence differs from its index")
            verify.verify(envelope, expected_record=records[evidence_id], now=now)

    @staticmethod
    def _compile(program, phase, plan, registry):
        binding = compile_migration_phase(
            program,
            phase,
            plan_id=plan.plan_id,
            created_by=plan.created_by,
            steps=plan.steps,
            action_registry=registry,
            valid_until=plan.valid_until,
        )
        if binding.plan != plan:
            raise ContractError("Stored phase plan differs from trusted compiler")
        return binding

    def finish_phase(
        self,
        operations,
        ownership,
        lease,
        completion,
        *,
        expected_revision,
        action_registry,
        evidence,
    ):
        from datetime import timedelta
        from sova.adapters.postgres_effects import PostgresEffectJournal
        from sova.adapters.postgres_governance import (
            PostgresSecurityHolds,
            lock_security_hold_set,
        )
        from sova.domain.contracts import EffectStatus
        from sova.domain.execution import ExecutionMode
        from sova.domain.phase_completion import PhaseCompletion
        from sova.domain.workflows import OperationProfile, OperationStatus

        if (
            not isinstance(completion, PhaseCompletion)
            or operations.lifecycle is not self.lifecycle
            or ownership.lifecycle is not self.lifecycle
            or lease.mode != ExecutionMode.MUTATE
        ):
            raise ContractError("Owned typed phase completion required")
        if (
            completion.tenant_id,
            completion.application_id,
            completion.operation_id,
            completion.epoch,
            completion.owner_id,
        ) != (
            self.tenant_id,
            lease.application_id,
            lease.operation_id,
            lease.epoch,
            lease.owner_id,
        ):
            raise ContractError("Phase completion scope/owner/epoch mismatch")
        if type(expected_revision) is not int or expected_revision < 1:
            raise ContractError("Positive phase revision required")
        with self.lifecycle.transaction() as conn:
            ownership.require_current(conn, lease)
            lock_security_hold_set(conn, self.tenant_id, lease.application_id)
            current = operations._get(
                conn, lease.application_id, lease.operation_id, lock=True
            )
            if (
                current.state.profile != OperationProfile.MIGRATION_PHASE
                or current.state.status != OperationStatus.VERIFYING
                or current.state.revision != expected_revision
                or current.state.security_hold
            ):
                raise RepositoryConflict("Phase is not in owned verification state")
            binding = self._get_binding(
                conn,
                lease.application_id,
                current.request.plan_id,
                action_registry=action_registry,
            )
            plan = binding.plan
            if (
                completion.plan_digest,
                completion.program_digest,
                completion.phase,
            ) != (plan.fingerprint, binding.program.fingerprint, binding.phase):
                raise ContractError("Completion differs from bound program/phase")
            conn.execute(
                "SELECT revision FROM sova_control.approvals WHERE tenant_id=%s AND application_id=%s AND approval_id=%s FOR SHARE",
                (self.tenant_id, lease.application_id, current.request.approval_id),
            ).fetchone()
            saved = self.lifecycle._get_approval(
                conn, lease.application_id, current.request.approval_id
            )
            if (
                saved.revoked
                or saved.revision != current.request.approval_revision
                or saved.plan_id != plan.plan_id
            ):
                raise ContractError("Phase approval revoked or changed")
            holds = PostgresSecurityHolds(
                self.lifecycle.connect, tenant_id=self.tenant_id
            )._active(conn, lease.application_id)
            if holds:
                raise ContractError("Security hold blocks phase completion")
            if len(completion.observations) != len(plan.steps):
                raise ContractError("Every phase effect needs a fresh final readback")
            journal = PostgresEffectJournal(ownership, lease)
            # Keep the contract unchanged across the last evidence check and commit.
            # The worker role needs only read access to the registration records.
            conn.execute("SET LOCAL statement_timeout='2500ms'")
            lock_service_contract(conn, self.tenant_id, plan.application_id, shared=True)
            run_digest = self._require_evidence(conn, binding, evidence, operation_id=lease.operation_id)
            if completion.run_digest != run_digest:
                raise ContractError("Phase completion differs from the authenticated run evidence")
            _, database_now = ownership.require_current(conn, lease)
            saved.approval.require_valid(plan, database_now)
            accepted = self._current_phase_proofs(binding, evidence, database_now)
            if run_digest is not None:
                lock_app_evidence(conn, self.tenant_id, plan.application_id, shared=True)
                self._require_current_run_signatures(conn, binding, evidence, accepted)
                _, database_now = ownership.require_current(conn, lease)
            if completion.verified_until > min(
                plan.valid_until, saved.approval.valid_until, lease.valid_until,
                *(record.valid_until for record in evidence if record.evidence_id in accepted),
            ):
                raise ContractError(
                    "Phase completion exceeds an authorization lifetime"
                )
            for step, observed in zip(plan.steps, completion.observations, strict=True):
                command = plan.command(
                    step.step_id, operation_id=lease.operation_id, epoch=lease.epoch
                )
                row = journal._row(conn, command)
                if row is None:
                    raise ContractError("Phase effect receipt is missing")
                receipt = journal._decode(row)
                if (
                    receipt.status != EffectStatus.APPLIED
                    or receipt.command != command
                    or observed.command_digest != command.fingerprint
                    or observed.scope != command.scope
                ):
                    raise ContractError("Phase effects do not match final readbacks")
                if (
                    not receipt.observation.observed_at
                    <= observed.observed_at
                    <= database_now
                    < min(
                        completion.verified_until,
                        observed.observed_at + timedelta(seconds=15),
                    )
                ):
                    raise ContractError("Final phase readback is stale or future")
            conn.execute(
                "INSERT INTO sova_control.migration_phase_completions(tenant_id,application_id,operation_id,digest,document) VALUES(%s,%s,%s,%s,%s)",
                (
                    self.tenant_id,
                    lease.application_id,
                    lease.operation_id,
                    completion.fingerprint,
                    Jsonb(completion.document),
                ),
            )
            self.lifecycle.audit(
                conn,
                self.tenant_id,
                lease.application_id,
                lease.operation_id,
                "migration_phase_completed",
                lease.owner_id,
                current.state.revision + 1,
            )
            finished = operations._advance_locked(
                conn,
                current,
                OperationStatus.PHASE_VERIFIED,
                expected_revision=expected_revision,
                actor_id=lease.owner_id,
                now=database_now,
            )
            ownership._release_locked(conn, lease, completion.fingerprint)
            return finished, completion

    def get_phase_completion(self, operations, application_id, operation_id):
        if operations.lifecycle is not self.lifecycle:
            raise ContractError("Same scoped operation repository required")
        with self.lifecycle.transaction() as conn:
            return self._get_phase_completion(conn, operations, application_id, operation_id)

    def _get_phase_completion(self, conn, operations, application_id, operation_id):
        from sova.adapters.phase_completion_codec import decode_phase_completion
        from sova.domain.workflows import OperationProfile, OperationStatus

        row = conn.execute(
            "SELECT digest,document FROM sova_control.migration_phase_completions WHERE tenant_id=%s AND application_id=%s AND operation_id=%s",
            (self.tenant_id, application_id, operation_id),
        ).fetchone()
        if row is None:
            raise RecordNotFound("Phase completion not found")
        completion = decode_phase_completion(row[1])
        operation = operations._get(conn, application_id, operation_id)
        plan = self.lifecycle._get_plan(conn, application_id, operation.request.plan_id)
        binding = conn.execute(
            "SELECT program_digest,phase FROM sova_control.migration_phase_bindings WHERE tenant_id=%s AND application_id=%s AND plan_id=%s",
            (self.tenant_id, application_id, plan.plan_id),
        ).fetchone()
        if (
            completion.fingerprint != row[0]
            or (
                completion.tenant_id,
                completion.application_id,
                completion.operation_id,
                completion.plan_digest,
            )
            != (self.tenant_id, application_id, operation_id, plan.fingerprint)
            or completion.plan_digest != operation.request.plan_digest
            or binding != (completion.program_digest, str(completion.phase))
            or operation.state.profile != OperationProfile.MIGRATION_PHASE
            or operation.state.status != OperationStatus.PHASE_VERIFIED
        ):
            raise ContractError("Historical phase completion integrity mismatch")
        return operation, completion

    def save_binding(self, binding, *, action_registry, actor_id):
        identifier(actor_id, "phase publisher")
        plan = binding.plan
        registry_digest = phase_action_digest(action_registry)
        with self.lifecycle.transaction() as conn:
            stored_plan = self.lifecycle._get_plan(
                conn, plan.application_id, plan.plan_id
            )
            program = self._get_program(
                conn, plan.application_id, binding.program.fingerprint
            )
            compiled = self._compile(
                program, binding.phase, stored_plan, action_registry
            )
            if compiled != binding:
                raise ContractError("Phase binding differs from persisted program/plan")
            inserted = conn.execute(
                "INSERT INTO sova_control.migration_phase_bindings(tenant_id,application_id,plan_id,plan_digest,program_digest,phase,action_registry_digest,created_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING plan_id",
                (
                    self.tenant_id,
                    plan.application_id,
                    plan.plan_id,
                    plan.fingerprint,
                    program.fingerprint,
                    str(binding.phase),
                    registry_digest,
                    actor_id,
                ),
            ).fetchone()
            row = conn.execute(
                "SELECT plan_digest,program_digest,phase,action_registry_digest FROM sova_control.migration_phase_bindings WHERE tenant_id=%s AND application_id=%s AND plan_id=%s",
                (self.tenant_id, plan.application_id, plan.plan_id),
            ).fetchone()
            if row != (
                plan.fingerprint,
                program.fingerprint,
                str(binding.phase),
                registry_digest,
            ):
                raise RepositoryConflict("Phase binding cannot be replaced")
            if inserted:
                self.lifecycle.audit(
                    conn,
                    self.tenant_id,
                    plan.application_id,
                    plan.plan_id,
                    "migration_phase_bound",
                    actor_id,
                    1,
                )

    def get_binding(self, application_id, plan_id, *, action_registry):
        with self.lifecycle.transaction() as conn:
            return self._get_binding(
                conn, application_id, plan_id, action_registry=action_registry
            )

    def _get_binding(self, conn, application_id, plan_id, *, action_registry):
        registry_digest = phase_action_digest(action_registry)
        row = conn.execute(
            "SELECT plan_digest,program_digest,phase,action_registry_digest FROM sova_control.migration_phase_bindings WHERE tenant_id=%s AND application_id=%s AND plan_id=%s",
            (self.tenant_id, application_id, plan_id),
        ).fetchone()
        if row is None:
            raise RecordNotFound("Migration phase binding not found")
        if row[3] != registry_digest:
            raise ContractError("Current phase action registry differs from approval")
        plan = self.lifecycle._get_plan(conn, application_id, plan_id)
        program = self._get_program(conn, application_id, row[1])
        if plan.fingerprint != row[0]:
            raise ContractError("Stored phase plan digest mismatch")
        database_now = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        binding = self._compile(program, MigrationPhase(row[2]), plan, action_registry)
        binding.execution_gate(plan, database_now)
        return binding
