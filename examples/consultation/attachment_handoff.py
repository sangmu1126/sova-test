"""Copy verified attachment content under the reference app's writer fence.

The caller owns the approved writer epoch and registered source/destination
stores. This primitive never opens a writer, grants access or admits cutover.
"""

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


def transfer_attachments(
    conn, *, schema, expected_epoch, source, destination, timeout_seconds=120
):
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

    deadline = monotonic() + timeout_seconds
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
        writer = conn.execute(
            sql.SQL(
                "SELECT writes_enabled, writer_epoch FROM {}.control WHERE singleton"
            ).format(table)
        ).fetchone()
        if writer != (False, expected_epoch):
            raise AttachmentHandoffBlocked("Expected closed writer epoch required")

        rows = conn.execute(
            sql.SQL(
                "SELECT attachment_id, content_digest, byte_length, state FROM {}.attachments "
                "ORDER BY attachment_id LIMIT %s"
            ).format(table),
            (MAX_OBJECTS + 1,),
        ).fetchall()
        if len(rows) > MAX_OBJECTS or any(
            state != "ready"
            or not 1 <= size <= MAX_ATTACHMENT
            or not re.fullmatch(r"[a-f0-9]{64}", checksum)
            for _, checksum, size, state in rows
        ):
            raise AttachmentHandoffBlocked(
                "Incomplete or out-of-scope attachment inventory"
            )

        manifest = hashlib.sha256()
        size_total = 0
        for raw_id, checksum, size, _ in rows:
            if monotonic() >= deadline:
                raise AttachmentHandoffBlocked("Attachment handoff deadline reached")
            attachment_id = object_id(raw_id)
            payload = source.get(attachment_id)
            if len(payload) != size or hashlib.sha256(payload).hexdigest() != checksum:
                raise AttachmentHandoffBlocked(
                    "Source attachment differs from its application record"
                )
            destination.put(attachment_id, payload)
            observed = destination.get(attachment_id)
            if (
                len(observed) != size
                or hashlib.sha256(observed).hexdigest() != checksum
            ):
                raise AttachmentHandoffBlocked(
                    "Destination attachment readback differs"
                )
            manifest.update(
                json.dumps(
                    (attachment_id, checksum, size), separators=(",", ":")
                ).encode()
                + b"\n"
            )
            size_total += size
        if monotonic() >= deadline:
            raise AttachmentHandoffBlocked("Attachment handoff deadline reached")

    return {
        "scope": "reference_app_attachments",
        "observed_at": datetime.now(UTC).isoformat(),
        "writer_epoch": expected_epoch,
        "attachments_verified": len(rows),
        "bytes_verified": size_total,
        "manifest_sha256": manifest.hexdigest(),
        "authorizes_execution": False,
    }
