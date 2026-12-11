"""Per-unit authority records with compare-and-set and an append-only history.

Only an admitted plan (active claims) may open or change a unit's record, and
a unit can start a new plan only after its previous record is terminal. Every
change is a compare-and-set on ``revision`` in the same transaction as its
history row, so a stale coordinator cannot overwrite a newer decision.
"""

from contextlib import contextmanager

from psycopg.types.json import Jsonb

from sova.adapters.postgres_execution import PostgresExecutionOwnership
from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.domain.contracts import ContractError, canonical_json, digest, identifier
from sova.adapters.postgres_handoff_claims import require_no_security_hold
from sova.domain.handoff_authority import (
    TERMINAL,
    AuthorityRecord,
    AuthorityRollbackDetected,
    HandoffState,
    record_from_document,
    recover_incarnation,
)
from sova.ports.plans import RepositoryConflict

# Under an active security hold only moves toward safety are recorded.
_SAFETY_WARD = {HandoffState.SAFE_HOLD, HandoffState.FAILBACK_REQUIRED}


class PostgresHandoffAuthority:
    """``witness`` is an append-only record of every committed authority record,
    kept outside this database (AT-33). Every read and write checks that the
    stored row is the latest witnessed record, so a database restored to an
    earlier point stops progress until ``recover`` starts a new incarnation."""

    def __init__(self, connect, *, tenant_id, witness):
        if not all(callable(getattr(witness, n, None)) for n in ("append", "latest")):
            raise ContractError("Authority witness outside the database required")
        self.connect, self.witness = connect, witness
        self.tenant_id = identifier(tenant_id, "tenant_id")

    @contextmanager
    def transaction(self):
        with self.connect() as conn:
            with conn.transaction():
                privileged = conn.execute("""SELECT rolsuper OR rolbypassrls OR EXISTS (
                    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                    WHERE n.nspname='sova_control' AND c.relowner=pg_roles.oid)
                    FROM pg_roles WHERE rolname=current_user""").fetchone()
                if not privileged or privileged[0]:
                    raise ContractError(
                        "Authority runtime role must not own or bypass row security"
                    )
                conn.execute(
                    "SELECT set_config('sova.tenant_id',%s,true)", (self.tenant_id,)
                )
                yield conn

    def _current(self, conn, application_id, unit_digest, *, lock):
        # The external append precedes SQL commit. A row snapshot taken during
        # that window must not be compared with the already advanced witness.
        # Transaction locks cover missing rows too; row locks alone cannot.
        self._lock_unit(conn, application_id, unit_digest, exclusive=lock)
        record = self._stored(conn, application_id, unit_digest, lock=lock)
        witnessed = self.witness.latest(application_id, unit_digest)
        if (None if record is None else record.document) != witnessed:
            raise AuthorityRollbackDetected(
                "Authority store does not hold the latest witnessed record")
        return record

    def _lock_unit(self, conn, application_id, unit_digest, *, exclusive):
        key = canonical_json({"namespace": "sova.authority", "tenant_id": self.tenant_id,
                              "application_id": application_id, "unit_digest": unit_digest})
        statement = ("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))" if exclusive else
                     "SELECT pg_advisory_xact_lock_shared(hashtextextended(%s,0))")
        conn.execute(statement, (key,))

    def _stored(self, conn, application_id, unit_digest, *, lock):
        row = conn.execute(
            """SELECT plan_digest,compiled_digest,revision,state,document
            FROM sova_control.handoff_authority
            WHERE tenant_id=%s AND application_id=%s AND unit_digest=%s"""
            + (" FOR UPDATE" if lock else ""),
            (self.tenant_id, application_id, unit_digest),
        ).fetchone()
        if not row:
            return None
        record = record_from_document(row[4])
        if (
            record.tenant_id,
            record.application_id,
            record.unit_digest,
            record.plan_digest,
            record.compiled_digest,
            record.revision,
            str(record.state),
        ) != (self.tenant_id, application_id, unit_digest, *row[:4]):
            raise ContractError("Stored authority record integrity mismatch")
        return record

    def current(self, application_id, unit_digest):
        identifier(application_id)
        digest(unit_digest)
        with self.transaction() as conn:
            return self._current(conn, application_id, unit_digest, lock=False)

    def _require_admitted(self, conn, record):
        admitted = conn.execute(
            """SELECT 1 FROM sova_control.handoff_claims
            WHERE tenant_id=%s AND application_id=%s AND plan_digest=%s
              AND compiled_digest=%s AND released_at IS NULL LIMIT 1""",
            (self.tenant_id, record.application_id, record.plan_digest,
             record.compiled_digest),
        ).fetchone()
        if not admitted:
            raise RepositoryConflict("Plan is not admitted or its claims were released")

    def _event(self, conn, record, action, actor_id):
        conn.execute(
            """INSERT INTO sova_control.handoff_authority_events
            (tenant_id,application_id,unit_digest,plan_digest,revision,action,actor_id,document)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s)""",
            (self.tenant_id, record.application_id, record.unit_digest,
             record.plan_digest, record.revision, action, actor_id,
             Jsonb(record.document)),
        )

    def _require_failback_allowed(self, conn, record):
        """A failback continues a forward handoff in FAILBACK_REQUIRED: its epoch
        is higher, and no other failback of it is open or has taken authority."""
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                     ("sova.failback:" + record.predecessor,))
        forward = conn.execute(
            """SELECT document FROM sova_control.handoff_authority
            WHERE tenant_id=%s AND application_id=%s AND compiled_digest=%s FOR UPDATE""",
            (self.tenant_id, record.application_id, record.predecessor),
        ).fetchone()
        if not forward:
            raise RepositoryConflict("Forward handoff authority not found")
        forward = record_from_document(forward[0])
        if self.witness.latest(forward.application_id, forward.unit_digest) != (
            forward.document
        ):
            raise AuthorityRollbackDetected("Forward authority is not the witnessed record")
        if forward.state != HandoffState.FAILBACK_REQUIRED or record.epoch <= forward.epoch:
            raise RepositoryConflict("Forward handoff does not require this failback")
        others = conn.execute(
            """SELECT state FROM sova_control.handoff_authority
            WHERE tenant_id=%s AND application_id=%s AND document->>'predecessor'=%s""",
            (self.tenant_id, record.application_id, record.predecessor),
        ).fetchall()
        if any(state != str(HandoffState.ABORTED) for (state,) in others):
            raise RepositoryConflict("Another failback of this handoff is open or done")

    def open(self, record, *, actor_id):
        if not isinstance(record, AuthorityRecord) or record.revision != 1:
            raise ContractError("A new authority record starts at revision one")
        if record.tenant_id != self.tenant_id:
            raise ContractError("Authority tenant scope mismatch")
        identifier(actor_id, "actor_id")
        with self.transaction() as conn:
            self._require_admitted(conn, record)
            require_no_security_hold(conn, self.connect, self.tenant_id,
                                     record.application_id)
            if record.predecessor is not None:
                self._require_failback_allowed(conn, record)
            previous = self._current(
                conn, record.application_id, record.unit_digest, lock=True
            )
            values = (record.plan_digest, record.compiled_digest, record.revision,
                      str(record.state), Jsonb(record.document))
            if previous is None:
                conn.execute(
                    """INSERT INTO sova_control.handoff_authority
                    (tenant_id,application_id,unit_digest,plan_digest,compiled_digest,
                     revision,state,document) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (self.tenant_id, record.application_id, record.unit_digest, *values),
                )
            elif previous.state not in TERMINAL:
                raise RepositoryConflict("Unit already has an unfinished handoff")
            elif previous.plan_digest == record.plan_digest:
                raise RepositoryConflict("A finished plan cannot be reopened")
            else:
                changed = conn.execute(
                    """UPDATE sova_control.handoff_authority
                    SET plan_digest=%s,compiled_digest=%s,revision=%s,state=%s,
                        document=%s,updated_at=clock_timestamp()
                    WHERE tenant_id=%s AND application_id=%s AND unit_digest=%s
                      AND plan_digest=%s AND revision=%s RETURNING 1""",
                    (*values, self.tenant_id, record.application_id,
                     record.unit_digest, previous.plan_digest, previous.revision),
                ).fetchone()
                if not changed:
                    raise RepositoryConflict("Unit authority changed concurrently")
            self._event(conn, record, "opened", actor_id)
            self.witness.append(record.application_id, record.unit_digest, "opened",
                                record.document)
        return record

    def transition(self, before, after, *, action, actor_id, verify=None):
        if not isinstance(before, AuthorityRecord) or not isinstance(after, AuthorityRecord):
            raise ContractError("Typed authority records required")
        if (
            after.revision != before.revision + 1
            or (after.tenant_id, after.application_id, after.unit_digest,
                after.plan_digest, after.compiled_digest)
            != (before.tenant_id, before.application_id, before.unit_digest,
                before.plan_digest, before.compiled_digest)
        ):
            raise ContractError("Authority transition must be the next revision of one plan")
        identifier(action, "action")
        identifier(actor_id, "actor_id")
        with self.transaction() as conn:
            if self._current(conn, after.application_id, after.unit_digest,
                             lock=True) != before:
                raise RepositoryConflict("Stale authority revision")
            self._require_admitted(conn, after)
            if after.state not in _SAFETY_WARD:
                require_no_security_hold(conn, self.connect, self.tenant_id,
                                         after.application_id)
            if verify is not None:
                verify(conn)
            changed = conn.execute(
                """UPDATE sova_control.handoff_authority
                SET revision=%s,state=%s,document=%s,updated_at=clock_timestamp()
                WHERE tenant_id=%s AND application_id=%s AND unit_digest=%s
                  AND plan_digest=%s AND revision=%s RETURNING 1""",
                (after.revision, str(after.state), Jsonb(after.document),
                 self.tenant_id, after.application_id, after.unit_digest,
                 after.plan_digest, before.revision),
            ).fetchone()
            if not changed:
                raise RepositoryConflict("Stale authority revision")
            self._event(conn, after, action, actor_id)
            self.witness.append(after.application_id, after.unit_digest, action,
                                after.document)
        return after

    def recover(self, application_id, unit_digest, revision, *, actor_id):
        """Start a recovery incarnation after a detected rollback (§15.6).

        ``revision`` is the compiled plan of the latest witnessed record. The
        restored row is replaced by that decision with a higher epoch, and an
        unfinished step is held until a fresh observation reconciles it.
        """
        identifier(actor_id, "actor_id")
        ownership = PostgresExecutionOwnership(PostgresLifecycleRepository(self.connect, tenant_id=self.tenant_id))
        with self.transaction() as conn:
            # Acquire app execution before unit authority, as effect dispatch does.
            ownership.lock_app(conn, application_id)
            self._lock_unit(conn, application_id, unit_digest, exclusive=True)
            witnessed = self.witness.latest(application_id, unit_digest)
            if witnessed is None:
                raise ContractError("Nothing witnessed for this unit")
            witnessed = record_from_document(witnessed)
            stored = self._stored(conn, application_id, unit_digest, lock=True)
            recovered = recover_incarnation(stored, witnessed, revision)
            ownership.expire_lease_locked(conn, application_id)
            values = (recovered.plan_digest, recovered.compiled_digest, recovered.revision,
                      str(recovered.state), Jsonb(recovered.document))
            if stored is None:
                conn.execute(
                    """INSERT INTO sova_control.handoff_authority
                    (tenant_id,application_id,unit_digest,plan_digest,compiled_digest,
                     revision,state,document) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (self.tenant_id, application_id, unit_digest, *values),
                )
            else:
                conn.execute(
                    """UPDATE sova_control.handoff_authority
                    SET plan_digest=%s,compiled_digest=%s,revision=%s,state=%s,
                        document=%s,updated_at=clock_timestamp()
                    WHERE tenant_id=%s AND application_id=%s AND unit_digest=%s
                      AND revision=%s""",
                    (*values, self.tenant_id, application_id, unit_digest, stored.revision),
                )
            self._event(conn, recovered, "recovery_incarnation", actor_id)
            self.witness.append(application_id, unit_digest, "recovery_incarnation",
                                recovered.document)
        return recovered

    def history(self, application_id, unit_digest):
        with self.transaction() as conn:
            rows = conn.execute(
                """SELECT revision,action,actor_id,document FROM sova_control.handoff_authority_events
                WHERE tenant_id=%s AND application_id=%s AND unit_digest=%s
                ORDER BY event_id""",
                (self.tenant_id, application_id, unit_digest),
            ).fetchall()
        return tuple((rev, action, actor, record_from_document(doc))
                     for rev, action, actor, doc in rows)

    def handoff_completed_at(self, record):
        """Timestamp of the current witnessed completion in the authority ledger."""
        if record.state != HandoffState.HANDOFF_COMPLETE:
            raise ContractError("A completed authority record is required")
        with self.transaction() as conn:
            if self._current(conn, record.application_id, record.unit_digest, lock=False) != record:
                raise RepositoryConflict("Stale authority revision")
            row = conn.execute(
                """SELECT recorded_at,document FROM sova_control.handoff_authority_events
                WHERE tenant_id=%s AND application_id=%s AND unit_digest=%s AND plan_digest=%s
                  AND revision=%s""",
                (self.tenant_id, record.application_id, record.unit_digest, record.plan_digest, record.revision),
            ).fetchone()
        if row is None or record_from_document(row[1]) != record:
            raise ContractError("Witnessed completion event is missing or inconsistent")
        return row[0]

    def rollback_hold_started(self, record):
        with self.transaction() as conn:
            if self._current(conn, record.application_id, record.unit_digest, lock=False) != record:
                raise RepositoryConflict("Stale authority revision")
            row = conn.execute(
                """SELECT recorded_at FROM sova_control.handoff_authority_events
                WHERE tenant_id=%s AND application_id=%s AND unit_digest=%s AND plan_digest=%s
                  AND revision=%s AND action='recovery_incarnation'""",
                (self.tenant_id, record.application_id, record.unit_digest, record.plan_digest, record.revision),
            ).fetchone()
        if row is None:
            raise ContractError("Recovery incarnation event is missing")
        return row[0]

    def require_reapproval(self, record, approval_id):
        """An unrevoked approval of this plan created after the current hold began
        (both times from the database clock)."""
        identifier(approval_id, "approval_id")
        with self.transaction() as conn:
            if self._current(conn, record.application_id, record.unit_digest,
                             lock=True) != record:
                raise RepositoryConflict("Stale authority revision")
            held = conn.execute(
                """SELECT recorded_at FROM sova_control.handoff_authority_events
                WHERE tenant_id=%s AND application_id=%s AND unit_digest=%s
                  AND plan_digest=%s AND revision=%s""",
                (self.tenant_id, record.application_id, record.unit_digest,
                 record.plan_digest, record.revision),
            ).fetchone()
            approval = conn.execute(
                """SELECT plan_digest,revoked_at,created_at FROM sova_control.approvals
                WHERE tenant_id=%s AND application_id=%s AND approval_id=%s FOR SHARE""",
                (self.tenant_id, record.application_id, approval_id),
            ).fetchone()
        if not held or not approval:
            raise RepositoryConflict("Hold or approval record not found")
        if approval[0] != record.plan_digest or approval[1] is not None:
            raise RepositoryConflict("Approval is revoked or for another plan")
        if approval[2] <= held[0]:
            raise RepositoryConflict("Plan was not approved again after the hold began")

    def active_hold(self, application_id):
        """Whether a security hold is active now (read, serialized with hold changes)."""
        identifier(application_id)
        try:
            self.require_no_hold(application_id)
        except RepositoryConflict:
            return True
        return False

    def require_no_hold(self, application_id):
        """Checked before issuing a command; the effect ledger rechecks its own grant."""
        identifier(application_id)
        with self.transaction() as conn:
            require_no_security_hold(conn, self.connect, self.tenant_id, application_id)
