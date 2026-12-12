"""Copy verified attachment content under the reference app's writer fence.

The caller owns the approved writer epoch and registered source/destination
stores. This primitive never opens a writer, grants access or admits cutover.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
import hashlib
import json
import re
from time import monotonic

from psycopg import sql

from .objects import object_id

MAX_OBJECTS = 1024
MAX_ATTACHMENT = 1024 * 1024


class AttachmentHandoffBlocked(RuntimeError):
    """The attachment receipt could not be established."""


@dataclass(frozen=True, slots=True)
class StagedAttachments:
    schema: str
    writer_epoch: int
    database: tuple[str, int, str] = field(repr=False)
    source: object = field(repr=False)
    destination: object = field(repr=False)
    entries: tuple[tuple[str, str, int], ...]
    expires: float


def _validate(schema, expected_epoch, source, destination, timeout_seconds):
    if (
        type(schema) is not str
        or not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", schema)
        or type(expected_epoch) is not int
        or expected_epoch < 1
        or type(timeout_seconds) is not int
        or not 1 <= timeout_seconds <= 900
        or source is destination
    ):
        raise ValueError("Explicit schema, writer epoch and distinct stores required")


def _inventory(conn, table):
    rows = conn.execute(
        sql.SQL("SELECT attachment_id, content_digest, byte_length, state FROM {}.attachments "
                "ORDER BY attachment_id LIMIT %s").format(table),
        (MAX_OBJECTS + 1,),
    ).fetchall()
    if len(rows) > MAX_OBJECTS or any(
        state != "ready" or not 1 <= size <= MAX_ATTACHMENT or not re.fullmatch(r"[a-f0-9]{64}", checksum)
        for _, checksum, size, state in rows
    ):
        raise AttachmentHandoffBlocked("Incomplete or out-of-scope attachment inventory")
    return tuple((object_id(raw_id), checksum, size) for raw_id, checksum, size, _ in rows)


def _require_writer(conn, table, *, open_writer, epoch):
    writer = conn.execute(
        sql.SQL("SELECT writes_enabled, writer_epoch FROM {}.control WHERE singleton").format(table)
    ).fetchone()
    if writer != (open_writer, epoch):
        state = "open" if open_writer else "closed"
        raise AttachmentHandoffBlocked(f"Expected {state} writer epoch required")


def _database(conn):
    return conn.info.host, conn.info.port, conn.info.dbname


def _require_handoff_time(deadline):
    if monotonic() >= deadline:
        raise AttachmentHandoffBlocked("Attachment handoff deadline reached")


def _transfer(entry, source, destination, deadline, *, staged=False):
    _require_handoff_time(deadline)
    attachment_id, checksum, size = entry
    if not staged:
        payload = source.get(attachment_id)
        if len(payload) != size or hashlib.sha256(payload).hexdigest() != checksum:
            raise AttachmentHandoffBlocked("Source attachment differs from its application record")
        _require_handoff_time(deadline)
        destination.put(attachment_id, payload)
        _require_handoff_time(deadline)
    observed = destination.get(attachment_id)
    if len(observed) != size or hashlib.sha256(observed).hexdigest() != checksum:
        raise AttachmentHandoffBlocked("Destination attachment readback differs")


def stage_ready_attachments(
    conn, *, schema, expected_epoch, source, destination, timeout_seconds=120
):
    """Copy a bounded set of committed immutable files while writers remain open."""
    _validate(schema, expected_epoch, source, destination, timeout_seconds)
    if conn.autocommit is not True:
        raise AttachmentHandoffBlocked("Pre-staging requires a short-lived database snapshot")
    deadline = monotonic() + timeout_seconds
    table = sql.Identifier(schema)
    with conn.transaction():
        _require_writer(conn, table, open_writer=True, epoch=expected_epoch)
        entries = _inventory(conn, table)
    for entry in entries:
        _transfer(entry, source, destination, deadline)
    with conn.transaction():
        _require_writer(conn, table, open_writer=True, epoch=expected_epoch)
    if monotonic() >= deadline:
        raise AttachmentHandoffBlocked("Attachment staging deadline reached")
    return StagedAttachments(schema, expected_epoch, _database(conn), source, destination, entries, monotonic() + 900)


def transfer_attachments(
    conn, *, schema, expected_epoch, source, destination, timeout_seconds=120, staged=None
):
    _validate(schema, expected_epoch, source, destination, timeout_seconds)
    deadline = monotonic() + timeout_seconds
    reused = frozenset()
    if staged is not None:
        if (not isinstance(staged, StagedAttachments) or staged.schema != schema
                or staged.database != _database(conn) or staged.writer_epoch + 1 != expected_epoch or staged.source is not source
                or staged.destination is not destination or monotonic() >= staged.expires):
            raise AttachmentHandoffBlocked("Attachment staging does not match the closed writer and stores")
        reused = frozenset(staged.entries)
        deadline = min(deadline, staged.expires)
    table = sql.Identifier(schema)
    control_key = int.from_bytes(
        hashlib.sha256(schema.encode()).digest()[:8], "big", signed=True
    )
    with conn.transaction():
        # Same lock as the app's mutation gate. The owner cannot reopen writes
        # through that gate until the copy/readback releases this transaction.
        if not conn.execute(
            "SELECT pg_try_advisory_xact_lock_shared(%s)", (control_key,)
        ).fetchone()[0]:
            raise AttachmentHandoffBlocked("Writer fence is changing")
        _require_writer(conn, table, open_writer=False, epoch=expected_epoch)
        rows = _inventory(conn, table)

        manifest = hashlib.sha256()
        size_total = 0
        for entry in rows:
            _transfer(entry, source, destination, deadline, staged=entry in reused)
            manifest.update(
                json.dumps(
                    entry, separators=(",", ":")
                ).encode()
                + b"\n"
            )
            size_total += entry[2]
        _require_handoff_time(deadline)

    receipt = {
        "scope": "reference_app_attachments",
        "observed_at": datetime.now(UTC).isoformat(),
        "writer_epoch": expected_epoch,
        "attachments_verified": len(rows),
        "bytes_verified": size_total,
        "manifest_sha256": manifest.hexdigest(),
        "authorizes_execution": False,
    }
    if staged is not None:
        receipt["prepositioned_attachments_verified"] = sum(entry in reused for entry in rows)
    return receipt
