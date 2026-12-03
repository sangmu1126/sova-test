"""One bounded subprocess batch of idempotent writes to a pending snapshot.

Only the parent supplies raw blocks over stdin. Never log payloads. Repeating
an identical snapshot/index/SHA256 write is supported by EBS; this is not a
retry mechanism for application, approval or migration effects.
"""

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import sys

import boto3
from botocore.config import Config


def main():
    data = sys.stdin.buffer.read(12 * 1024 * 1024 + 1)
    if len(data) > 12 * 1024 * 1024:
        raise ValueError("Batch too large")
    value = json.loads(data)
    if (
        set(value) != {"snapshot", "blocks"}
        or not re.fullmatch(r"snap-[a-f0-9]{17}", value["snapshot"])
        or not 1 <= len(value["blocks"]) <= 16
    ):
        raise ValueError("Invalid import batch")
    rows = []
    for row in value["blocks"]:
        if (
            set(row) != {"index", "data", "sha256"}
            or type(row["index"]) is not int
            or not 0 <= row["index"] < 32768
        ):
            raise ValueError("Invalid block scope")
        raw = base64.b64decode(row["data"], validate=True)
        if len(raw) != 524288 or hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise ValueError("Invalid block checksum")
        rows.append((row["index"], raw))
    if [i for i, _ in rows] != sorted({i for i, _ in rows}):
        raise ValueError("Duplicate or unordered blocks")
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

    def put(row):
        index, raw = row
        checksum = base64.b64encode(hashlib.sha256(raw).digest()).decode()
        result = c.put_snapshot_block(
            SnapshotId=value["snapshot"],
            BlockIndex=index,
            BlockData=raw,
            DataLength=len(raw),
            Checksum=checksum,
            ChecksumAlgorithm="SHA256",
        )
        if result["Checksum"] != checksum or result["ChecksumAlgorithm"] != "SHA256":
            raise ValueError("AWS write checksum differs")
        return {"index": index, "sha256": hashlib.sha256(raw).hexdigest()}

    with ThreadPoolExecutor(max_workers=8) as pool:
        result = list(pool.map(put, rows))
    print(json.dumps({"blocks": result}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(
            json.dumps({"failed": True, "error_type": type(error).__name__}),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
