"""Encrypted, checksum-bound cold archive using pinned upstream Restic.

No secret content is logged. Snapshot IDs, not `latest`, bind restore inputs.
A failed or truncated producer never becomes a completed archive entry.
"""

import base64
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import time
import uuid

from environment_lifecycle import (
    Refused,
    atomic_json,
    digest,
    private_directory,
    read_private,
)

RESTIC_SHA256 = "9263cc41641f056b32a09ac133974bed8359d3310d2f42f9e9e46b19760d80bf"
BLOCK = 524288
PRIMARY_DELETE_STEPS = (
    "instance",
    "volume",
    "s3",
    "ecr",
    "secret",
    "role",
    "network",
    "export_snapshot",
)
RETAINABLE_LEGACY_GROUPS = ("sg-07c54888e1ac07772", "sg-0f4e20f6f95e1eba0")


class Archive:
    def __init__(self, root):
        self.root = private_directory(root)
        self.binary = self.root / "tools/restic"
        if self.binary.is_symlink() or digest(self.binary) != RESTIC_SHA256:
            raise Refused("Pinned Restic executable required")
        self.password = self.root / "recovery-password.txt"
        self.repo = self.root / "repository"
        self.cache = private_directory(self.root / "cache")
        self.journal = self.root / "archive.json"

    def command(self, *args):
        return [
            str(self.binary),
            "--repo",
            str(self.repo),
            "--password-file",
            str(self.password),
            "--cache-dir",
            str(self.cache),
            *args,
        ]

    def run(self, *args, timeout=600):
        p = subprocess.run(self.command(*args), capture_output=True, timeout=timeout)
        if p.returncode:
            # Restic diagnostics name encrypted packs/paths, never payloads.
            # Keep them private; do not expose them through the public CLI.
            log = self.root / ("restic-error-" + uuid.uuid4().hex + ".log")
            fd = os.open(
                log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
            with os.fdopen(fd, "wb") as f:
                f.write(p.stderr)
            raise Refused("Restic command failed; original assets must remain")
        return p.stdout

    def initialize(self):
        if self.journal.exists():
            info = self.password.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
            ):
                raise Refused("Recovery key must be a private regular user-owned file")
            self.state = read_private(self.journal)
            self.run("cat", "config")
            return
        if self.password.exists() or self.repo.exists():
            raise Refused("Interrupted repository initialization; inspect before retry")
        fd = os.open(
            self.password, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(fd, "w") as f:
            f.write(base64.b64encode(os.urandom(48)).decode() + "\n")
            f.flush()
            os.fsync(f.fileno())
        self.run("init", "--repository-version", "2")
        self.state = {
            "version": 1,
            "entries": {},
            "complete": False,
            "restic_sha256": RESTIC_SHA256,
        }
        self.save()

    def save(self):
        atomic_json(self.journal, self.state)

    def primary_deleted(self):
        if not self.state.get("complete") or not (
            self.state.get("cloud_deleted") is True
            or self.state.get("primary_resources_deleted") is True
        ):
            return False
        path = self.root / "cleanup/original.json"
        receipt = read_private(path)
        if (
            digest(path) != self.state.get("deletion_receipt_sha256")
            or receipt.get("archive_id") != self.state.get("archive_id")
            or receipt.get("completed") is not True
            or any(
                receipt.get("steps", {}).get(k, {}).get("state") != "CONFIRMED"
                for k in PRIMARY_DELETE_STEPS
            )
        ):
            raise Refused("Primary deletion requires an exact completed receipt")
        retained = receipt.get("retained_legacy_security_groups", [])
        if self.state.get("retained_legacy_security_groups", []) != retained:
            raise Refused("Retained-resource metadata differs from receipt")
        if retained:
            if (
                sorted(retained) != sorted(RETAINABLE_LEGACY_GROUPS)
                or receipt.get("retention_decision")
                != "user_confirmed_preserve_shared_rules_and_two_groups"
                or self.state.get("cloud_deleted") is not False
                or self.state.get("retained_legacy_security_groups") != retained
            ):
                raise Refused("Unexpected retained resources or deletion claim")
        elif self.state.get("cloud_deleted") is not True:
            raise Refused("Unqualified partial deletion receipt")
        return True

    def store(self, name, producer):
        if name in self.state["entries"]:
            raise Refused("Archive name already committed; do not silently replace")
        filename = hashlib.sha256(name.encode()).hexdigest()
        h = hashlib.sha256()
        size = 0
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            proc = subprocess.Popen(
                self.command(
                    "backup",
                    "--stdin",
                    "--stdin-filename",
                    filename,
                    "--tag",
                    "sova-cold-v1",
                    "--json",
                ),
                stdin=subprocess.PIPE,
                stdout=output,
                stderr=errors,
            )

            class Sink:
                def write(self, data):
                    nonlocal size
                    h.update(data)
                    size += len(data)
                    proc.stdin.write(data)

            try:
                producer(Sink())
                proc.stdin.close()
                if proc.wait(timeout=900):
                    raise Refused("Encrypted backup failed")
                output.seek(0)
                summaries = [json.loads(line) for line in output if line.strip()]
                ids = [
                    x["snapshot_id"]
                    for x in summaries
                    if x.get("message_type") == "summary"
                ]
                if len(ids) != 1:
                    raise Refused("Exactly one encrypted snapshot required")
            except BaseException as error:
                proc.kill()
                proc.wait()
                self.state["last_failure"] = {
                    "entry": name,
                    "error_type": type(error).__name__,
                    "reason": str(error)
                    if isinstance(error, Refused)
                    else "producer_interrupted",
                }
                self.save()
                raise
        entry = {
            "snapshot": ids[0],
            "file": filename,
            "sha256": h.hexdigest(),
            "bytes": size,
        }
        self.state["entries"][name] = entry
        self.save()
        return entry

    def store_bytes(self, name, data):
        return self.store(name, lambda stream: stream.write(data))

    def store_json(self, name, value):
        return self.store_bytes(
            name, json.dumps(value, default=str, sort_keys=True).encode()
        )

    @contextmanager
    def stream(self, name):
        entry = self.state["entries"][name]
        with tempfile.TemporaryFile() as errors:
            proc = subprocess.Popen(
                self.command("dump", entry["snapshot"], entry["file"]),
                stdout=subprocess.PIPE,
                stderr=errors,
            )
            try:
                yield proc.stdout
                if proc.wait(timeout=300):
                    raise Refused("Encrypted restore stream failed")
            except BaseException:
                proc.kill()
                proc.wait()
                raise
            finally:
                proc.stdout.close()

    def read(self, name, limit=4 * 1024 * 1024):
        with self.stream(name) as stream:
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise Refused("Archive metadata size exceeded")
        if hashlib.sha256(data).hexdigest() != self.state["entries"][name]["sha256"]:
            raise Refused("Archive content mismatch")
        return data

    def verify(self):
        self.run("check", "--read-data", timeout=3600)
        for name, entry in self.state["entries"].items():
            h, size = hashlib.sha256(), 0
            with self.stream(name) as stream:
                while data := stream.read(1024 * 1024):
                    h.update(data)
                    size += len(data)
            if size != entry["bytes"] or h.hexdigest() != entry["sha256"]:
                raise Refused("Restored archive bytes differ")
        self.state["verified_entries"] = len(self.state["entries"])
        self.save()


def export_snapshot(
    ebs,
    snapshot,
    stream,
    size_gib,
    *,
    start=0,
    stop=None,
    block_pages=None,
    batch_reader=None,
):
    """Standard raw disk, zero-filled holes, verified AWS block checksums."""
    stop = size_gib * 2048 if stop is None else stop
    if not 0 <= start < stop <= size_gib * 2048:
        raise Refused("Invalid raw disk range")
    cursor, zero = start, bytes(BLOCK)

    def pages():
        token = None
        while True:
            deadline = time.monotonic() + 120
            while True:
                try:
                    page = ebs.list_snapshot_blocks(
                        SnapshotId=snapshot, **({"NextToken": token} if token else {})
                    )
                    break
                except Exception as error:
                    code = (
                        (getattr(error, "response", None) or {})
                        .get("Error", {})
                        .get("Code")
                    )
                    if (
                        code != "ResourceNotFoundException"
                        or time.monotonic() >= deadline
                    ):
                        raise
                    time.sleep(2)
            yield page
            token = page.get("NextToken")
            if not token:
                break

    for page in pages() if block_pages is None else block_pages:
        if page["BlockSize"] != BLOCK or page["VolumeSize"] != size_gib:
            raise Refused("Unexpected snapshot geometry")

        def fetch(block):
            # Snapshot content is immutable. Only reads with a newly validated
            # checksum may be retried; no partial body is ever committed.
            for attempt in range(3):
                try:
                    result = ebs.get_snapshot_block(
                        SnapshotId=snapshot,
                        BlockIndex=block["BlockIndex"],
                        BlockToken=block["BlockToken"],
                    )
                    body = result["BlockData"]
                    try:
                        chunks = bytearray()
                        while len(chunks) < BLOCK:
                            part = body.read(BLOCK - len(chunks))
                            if not part:
                                break
                            chunks.extend(part)
                        extra = body.read(1)
                        data = bytes(chunks)
                    finally:
                        body.close()
                    checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()
                    if (
                        len(data) != BLOCK
                        or extra
                        or result["DataLength"] != BLOCK
                        or result["ChecksumAlgorithm"] != "SHA256"
                        or checksum != result["Checksum"]
                    ):
                        raise Refused(
                            "Snapshot block checksum mismatch index="
                            + str(block["BlockIndex"])
                            + " bytes="
                            + str(len(data))
                            + " checksum_equal="
                            + str(checksum == result["Checksum"])
                        )
                    return block["BlockIndex"], data
                except Exception:
                    if attempt == 2:
                        raise
                    time.sleep(0.2 * (attempt + 1))

        blocks = page["Blocks"]
        if start or stop != size_gib * 2048:
            blocks = [b for b in blocks if start <= b["BlockIndex"] < stop]
        indices = [b["BlockIndex"] for b in blocks]
        if indices != sorted(set(indices)) or any(
            type(i) is not int or not cursor <= i < size_gib * 2048 for i in indices
        ):
            raise Refused("Unordered or out-of-range snapshot block")
        with ThreadPoolExecutor(max_workers=8) as pool:
            for offset in range(0, len(blocks), 16):
                batch = blocks[offset : offset + 16]
                results = (
                    batch_reader(snapshot, batch)
                    if batch_reader is not None
                    else pool.map(fetch, batch)
                )
                for index, data in results:
                    if not cursor <= index < size_gib * 2048:
                        raise Refused("Unordered or out-of-range snapshot block")
                    while cursor < index:
                        stream.write(zero)
                        cursor += 1
                    stream.write(data)
                    cursor += 1
    while cursor < stop:
        stream.write(zero)
        cursor += 1


def checkpoint_disk(archive, ebs, snapshot, size_gib):
    """Encrypted 128MiB checkpoints; only an unfinished segment is reread."""
    pages, token = [], None
    while True:
        page = ebs.list_snapshot_blocks(
            SnapshotId=snapshot,
            MaxResults=10000,
            **({"NextToken": token} if token else {}),
        )
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            break
    indices = [b["BlockIndex"] for page in pages for b in page["Blocks"]]
    if indices != sorted(set(indices)) or any(
        type(i) is not int or not 0 <= i < size_gib * 2048 for i in indices
    ):
        raise Refused("Invalid complete snapshot block inventory")
    if any(
        page["BlockSize"] != BLOCK or page["VolumeSize"] != size_gib for page in pages
    ):
        raise Refused("Snapshot checkpoint geometry changed")
    segments = []
    blocks_per_segment = 256
    for start in range(0, size_gib * 2048, blocks_per_segment):
        stop = min(start + blocks_per_segment, size_gib * 2048)
        name = "disk-segment/" + str(start).zfill(8)
        segments.append(name)
        if name not in archive.state["entries"]:
            archive.store(
                name,
                lambda stream, start=start, stop=stop: export_snapshot(
                    ebs,
                    snapshot,
                    stream,
                    size_gib,
                    start=start,
                    stop=stop,
                    block_pages=pages,
                ),
            )
            print(
                json.dumps(
                    {
                        "phase": "encrypted_disk_checkpoint",
                        "completed": len(segments),
                        "total": (size_gib * 2048 + 255) // 256,
                    }
                ),
                flush=True,
            )
        if archive.state["entries"][name]["bytes"] != (stop - start) * BLOCK:
            raise Refused("Disk segment geometry mismatch")

    def assemble(output):
        for name in segments:
            h, size = hashlib.sha256(), 0
            with archive.stream(name) as stream:
                while data := stream.read(1024 * 1024):
                    output.write(data)
                    h.update(data)
                    size += len(data)
            entry = archive.state["entries"][name]
            if size != entry["bytes"] or h.hexdigest() != entry["sha256"]:
                raise Refused("Encrypted disk checkpoint differs")

    return archive.store("source-root.raw", assemble)


def import_snapshot(ebs, snapshot, stream, size_gib, *, batch_writer=None):
    """Write a complete bounded raw disk; never complete a truncated stream."""
    count, aggregate, h = 0, hashlib.sha256(), hashlib.sha256()
    zero = bytes(BLOCK)

    def upload(row):
        index, data, checksum = row
        result = ebs.put_snapshot_block(
            SnapshotId=snapshot,
            BlockIndex=index,
            BlockData=data,
            DataLength=BLOCK,
            Checksum=base64.b64encode(checksum).decode(),
            ChecksumAlgorithm="SHA256",
        )
        if (
            result["Checksum"] != base64.b64encode(checksum).decode()
            or result["ChecksumAlgorithm"] != "SHA256"
        ):
            raise Refused("Uploaded snapshot block checksum mismatch")
        return checksum

    with ThreadPoolExecutor(max_workers=8) as pool:
        for start in range(0, size_gib * 2048, 16):
            rows = []
            for index in range(start, min(start + 16, size_gib * 2048)):
                data = bytearray()
                while len(data) < BLOCK:
                    part = stream.read(BLOCK - len(data))
                    if not part:
                        raise Refused(
                            "Truncated raw disk; imported snapshot remains unsealed"
                        )
                    data.extend(part)
                h.update(data)
                if data != zero:
                    rows.append((index, bytes(data), hashlib.sha256(data).digest()))
            if batch_writer is not None and rows:
                batch_writer(snapshot, rows)
                checksums = [row[2] for row in rows]
            else:
                checksums = pool.map(upload, rows)
            for checksum in checksums:
                aggregate.update(checksum)
                count += 1
            if batch_writer is not None and start % 2048 == 0:
                print(
                    json.dumps(
                        {
                            "phase": "disk_import_progress",
                            "logical_gib": start // 2048,
                            "volume_gib": size_gib,
                        }
                    ),
                    flush=True,
                )
    if stream.read(1):
        raise Refused("Oversized raw disk")
    return {
        "blocks": count,
        "aggregate": base64.b64encode(aggregate.digest()).decode(),
        "sha256": h.hexdigest(),
    }
