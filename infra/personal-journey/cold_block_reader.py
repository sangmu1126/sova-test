"""Bounded immutable snapshot reads; raw bytes only go to the parent's pipe."""

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
from datetime import UTC, datetime
import re
import struct
import sys

import boto3
from botocore.config import Config


def main():
    raw = sys.stdin.buffer.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("Oversized read request")
    value = json.loads(raw)
    if (
        set(value) != {"snapshot", "blocks"}
        or not re.fullmatch(r"snap-[a-f0-9]{17}", value["snapshot"])
        or not 1 <= len(value["blocks"]) <= 16
    ):
        raise ValueError("Invalid read scope")
    indices = [b["BlockIndex"] for b in value["blocks"]]
    if indices != sorted(set(indices)) or any(
        type(i) is not int or not 0 <= i < 32768 for i in indices
    ):
        raise ValueError("Invalid block indices")
    s = boto3.Session(profile_name="default", region_name="ap-northeast-2")
    cfg = Config(
        connect_timeout=5,
        read_timeout=10,
        retries={"total_max_attempts": 1},
        max_pool_connections=8,
    )
    if s.client("sts", config=cfg).get_caller_identity()["Account"] != "265233844540":
        raise ValueError("Wrong account")
    c = s.client("ebs", config=cfg)

    def get(block):
        result = c.get_snapshot_block(
            SnapshotId=value["snapshot"],
            BlockIndex=block["BlockIndex"],
            BlockToken=block["BlockToken"],
        )
        body = result["BlockData"]
        try:
            data = body.read()
        finally:
            body.close()
        if (
            len(data) != 524288
            or result["DataLength"] != 524288
            or result["ChecksumAlgorithm"] != "SHA256"
            or base64.b64encode(hashlib.sha256(data).digest()).decode()
            != result["Checksum"]
        ):
            raise ValueError("Invalid returned block")
        return block["BlockIndex"], data

    with ThreadPoolExecutor(max_workers=8) as pool:
        rows = list(pool.map(get, value["blocks"]))
    from environment_lifecycle import atomic_json

    progress = (
        Path(__file__).resolve().parents[2]
        / ".local-notes/cold-preparation/read-progress.json"
    )
    atomic_json(
        progress,
        {
            "snapshot": value["snapshot"],
            "parent_pid": os.getppid(),
            "first_block": indices[0],
            "last_block": indices[-1],
            "blocks_in_batch": len(indices),
            "at": datetime.now(UTC).isoformat(),
        },
    )
    header = json.dumps(
        [{"index": i, "sha256": hashlib.sha256(data).hexdigest()} for i, data in rows]
    ).encode()
    sys.stdout.buffer.write(struct.pack(">I", len(header)) + header)
    for _, data in rows:
        sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(
            json.dumps({"failed": True, "error_type": type(error).__name__}),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
