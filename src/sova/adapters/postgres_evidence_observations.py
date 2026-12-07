"""What each probe observed, under the digest its signed evidence names.

A worker's signed evidence record carries the SHA-256 of the observation it
judged (``artifact_digest``), not the observation. The observation itself is
kept here, as the very canonical JSON the digest was taken of: anyone reading
it can recompute the digest and compare it with the signed record, and the
database refuses a row whose digest does not match its text. Rows are
insert-only and tenant-scoped by row security.
"""

import hashlib
import json

from psycopg.types.json import Jsonb

from sova.adapters.postgres_plans import PostgresLifecycleRepository
from sova.domain.contracts import ContractError, canonical_json, identifier
from sova.ports.plans import RepositoryConflict


def observation_text(observation):
    return canonical_json(observation, limit=65536)


def evidence_channel_key(obligation_id, scope, issuer):
    return "".join(hashlib.md5(part.encode(), usedforsecurity=False).hexdigest() for part in (
        scope.tenant_id, scope.application_id, issuer, scope.environment_id, scope.resource_id, obligation_id,
    ))


def lock_app_evidence(conn, tenant, application, *, shared):
    lock = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
    conn.execute(f"SELECT {lock}(hashtextextended('sova.program.evidence/v1/' || jsonb_build_array(%s::text,%s::text)::text,0))",
                 (tenant, application))


class PostgresEvidenceObservations:
    def __init__(self, connect, *, tenant_id):
        self.tenant_id = identifier(tenant_id, "tenant_id")
        self.lifecycle = PostgresLifecycleRepository(connect, tenant_id=tenant_id)

    def record(self, application_id, obligation_id, observation):
        """Keep ``observation``; returns its digest (the same one a retry gets)."""
        text = observation_text(observation)
        digest = hashlib.sha256(text.encode()).hexdigest()
        with self.lifecycle.transaction() as conn:
            self._insert(conn, identifier(application_id, "application_id"), digest, obligation_id, text)
        return digest

    def _insert(self, conn, application_id, digest, obligation_id, text):
        conn.execute(
            """INSERT INTO sova_control.evidence_observations
            (tenant_id,application_id,artifact_digest,obligation_id,document)
            VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
            (self.tenant_id, application_id, digest, obligation_id, text),
        )

    def _insert_attested(self, conn, envelope, text):
        record = envelope.evidence
        scope = record.scope
        if scope.tenant_id != self.tenant_id or hashlib.sha256(text.encode()).hexdigest() != record.artifact_digest:
            raise ContractError("Observation does not match its signed scope or digest")
        base = self.tenant_id, scope.application_id
        self._insert(conn, scope.application_id, record.artifact_digest, record.obligation_id, text)
        row = conn.execute(
            """SELECT obligation_id,document FROM sova_control.evidence_observations
               WHERE tenant_id=%s AND application_id=%s AND artifact_digest=%s""",
            (*base, record.artifact_digest),
        ).fetchone()
        if row != (record.obligation_id, text):
            raise RepositoryConflict("Observation digest already has a different binding")
        inserted = conn.execute(
            """INSERT INTO sova_control.signed_security_evidence
               (tenant_id,application_id,evidence_id,issuer_id,key_id,digest,document)
               VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING evidence_id""",
            (*base, record.evidence_id, envelope.issuer_id, envelope.key_id, envelope.fingerprint, Jsonb(envelope.document)),
        ).fetchone()
        existing = conn.execute(
            """SELECT digest FROM sova_control.signed_security_evidence
               WHERE tenant_id=%s AND application_id=%s AND evidence_id=%s""",
            (*base, record.evidence_id),
        ).fetchone()
        if existing != (envelope.fingerprint,):
            raise RepositoryConflict("Signed evidence ID cannot be overwritten or resigned")
        return inserted is not None

    def get(self, application_id, digest):
        if type(digest) is not str or len(digest) != 64 or set(digest) - set("0123456789abcdef"):
            raise ContractError("An observation digest required")
        with self.lifecycle.transaction() as conn:
            row = conn.execute(
                """SELECT obligation_id, document, recorded_at
                FROM sova_control.evidence_observations
                WHERE tenant_id=%s AND application_id=%s AND artifact_digest=%s""",
                (self.tenant_id, identifier(application_id, "application_id"), digest)
            ).fetchone()
        if row is None:
            return None
        if hashlib.sha256(row[1].encode()).hexdigest() != digest:
            raise ContractError("Stored observation does not match its digest")
        return {"obligation_id": row[0], "artifact_digest": digest,
                "observation": json.loads(row[1]), "recorded_at": row[2].isoformat()}
