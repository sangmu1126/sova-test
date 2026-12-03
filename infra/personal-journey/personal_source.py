"""Original source identity, or a private binding to a proven cold restoration.

Historical evidence keeps original IDs. Operational scripts resolve only this
fixed private file; no environment variable can redirect them to another EC2.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import stat

ORIGINAL_INSTANCE = "i-04946f0e0c0548c3b"
ORIGINAL_VPC = "vpc-002676b70ba0209fd"
BINDING = (
    Path(__file__).resolve().parents[2] / ".local-notes/environment/source-binding.json"
)


def private_json(path):
    path = Path(path)
    if any(p.is_symlink() for p in (path, *path.absolute().parents)):
        raise ValueError("Source binding symlink refused")
    info = path.stat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or info.st_size > 4 * 1024 * 1024
    ):
        raise ValueError("Source binding must be private and bounded")
    return json.loads(path.read_text())


def resolve(path=BINDING):
    if not path.exists():
        return ORIGINAL_INSTANCE, ORIGINAL_VPC
    value = private_json(path)
    if set(value) != {
        "version",
        "account",
        "run_id",
        "source_instance",
        "vpc_id",
        "archive_id",
        "restore_journal",
        "restore_journal_sha256",
    }:
        raise ValueError("Unexpected source binding fields")
    if (value["version"], value["account"], value["run_id"]) != (
        1,
        "265233844540",
        "b0be270e62",
    ):
        raise ValueError("Source binding scope differs")
    if not re.fullmatch(
        r"i-[a-f0-9]{17}", value["source_instance"]
    ) or not re.fullmatch(r"vpc-[a-f0-9]{17}", value["vpc_id"]):
        raise ValueError("Invalid restored resource identifiers")
    journal = Path(value["restore_journal"])
    state = private_json(journal)
    if (
        hashlib.sha256(journal.read_bytes()).hexdigest()
        != value["restore_journal_sha256"]
        or state["archive_id"] != value["archive_id"]
        or state["mode"] != "recovery"
        or state["phase"] != "READY"
        or state.get("isolated_restore_verified") is not True
        or state["instance"] != value["source_instance"]
        or state["steps"]["vpc"]["result"] != value["vpc_id"]
    ):
        raise ValueError("Proven restored source binding required")
    return value["source_instance"], value["vpc_id"]


def asset_names(path=BINDING):
    if not path.exists():
        return (
            "sova-journey-b0be270e62-265233844540",
            "sova/qualification/b0be270e62/source",
        )
    resolve(path)
    value = private_json(path)
    state = private_json(value["restore_journal"])
    resources = state["resources"]
    bucket, secret = resources["bucket"], resources["secret_name"]
    if not re.fullmatch(
        r"sova-journey-b0be270e62-r-[a-f0-9]{12}-265233844540", bucket
    ) or not re.fullmatch(
        r"sova/qualification/b0be270e62/recovery-[a-f0-9]{12}", secret
    ):
        raise ValueError("Restored asset names must remain in personal Sova scope")
    if state["steps"]["bucket"]["result"] != bucket:
        raise ValueError("Restored bucket proof differs")
    return bucket, secret


INSTANCE, VPC = resolve()
BUCKET, SECRET = asset_names()
