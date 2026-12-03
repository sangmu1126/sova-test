"""Bounded S3 payload I/O for an isolated personal cold restore.

stdout is binary for reads; never log it. Mutating support is restricted to
one part of an already-created multipart upload, with an explicit checksum.
The parent never retries bucket creation or multipart completion this way.
"""

import base64
import hashlib
import json
import re
import sys

import boto3
from botocore.config import Config


def main():
    raw = sys.stdin.buffer.read(12 * 1024 * 1024 + 1)
    if len(raw) > 12 * 1024 * 1024:
        raise ValueError("Oversized request")
    value = json.loads(raw)
    if (
        not re.fullmatch(
            r"(?:sova-cold-trial-[a-f0-9]{12}|sova-journey-b0be270e62-r-[a-f0-9]{12})-265233844540",
            value["bucket"],
        )
        or not 1 <= len(value["key"].encode()) <= 1024
    ):
        raise ValueError("Personal restore scope required")
    cfg = Config(
        connect_timeout=5,
        read_timeout=10,
        retries={"total_max_attempts": 1},
        request_checksum_calculation="when_required",
    )
    session = boto3.Session(profile_name="default", region_name="ap-northeast-2")
    if (
        session.client("sts", config=cfg).get_caller_identity()["Account"]
        != "265233844540"
    ):
        raise ValueError("Wrong account")
    client = session.client("s3", config=cfg)
    if value["operation"] == "read":
        if not (
            type(value["offset"]) is int
            and value["offset"] >= 0
            and type(value["length"]) is int
            and 1 <= value["length"] <= 8 * 1024 * 1024
            and isinstance(value["version"], str)
            and value["version"]
        ):
            raise ValueError("Exact bounded version range required")
        result = client.get_object(
            Bucket=value["bucket"],
            Key=value["key"],
            VersionId=value["version"],
            Range=f"bytes={value['offset']}-{value['offset'] + value['length'] - 1}",
        )
        body = result["Body"]
        try:
            data = body.read(value["length"] + 1)
        finally:
            body.close()
        if len(data) != value["length"] or result["VersionId"] != value["version"]:
            raise ValueError("Truncated or changed version")
        sys.stdout.buffer.write(data)
    elif value["operation"] == "part":
        data = base64.b64decode(value["data"], validate=True)
        checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()
        if not 1 <= len(data) <= 8 * 1024 * 1024 or checksum != value["checksum"]:
            raise ValueError("Invalid payload checksum")
        if type(value["part"]) is not int or not 1 <= value["part"] <= 10000:
            raise ValueError("Invalid part number")
        result = client.upload_part(
            Bucket=value["bucket"],
            Key=value["key"],
            UploadId=value["upload"],
            PartNumber=value["part"],
            Body=data,
            ContentLength=len(data),
            ChecksumSHA256=checksum,
        )
        if result["ChecksumSHA256"] != checksum:
            raise ValueError("AWS part checksum differs")
        print(
            json.dumps({"ETag": result["ETag"], "ChecksumSHA256": checksum}), flush=True
        )
    else:
        raise ValueError("Unsupported payload operation")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(json.dumps({"error_type": type(error).__name__}), file=sys.stderr)
        raise SystemExit(1) from None
