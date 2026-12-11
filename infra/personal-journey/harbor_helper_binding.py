"""Operator-bound qualification helper image; never arbitrary task image selection."""

from datetime import UTC, datetime, timedelta
import hashlib
from pathlib import Path
import re

from sova.adapters.kubernetes.https import private_text
from sova.domain.contracts import ContractError, utc
from sova.domain.json_documents import json_document


def _require_complete_clean_inventory(scan, image_id):
    metadata, rows, scanner = scan.get("Metadata"), scan.get("Results"), scan.get("Trivy")
    if (
        scan.get("SchemaVersion") != 2
        or scan.get("ArtifactType") != "container_image"
        or scan.get("Errors")
        or type(scanner) is not dict
        or not re.fullmatch(r"0\.[0-9]+\.[0-9]+", str(scanner.get("Version", "")))
        or type(metadata) is not dict
        or metadata.get("ImageID") != image_id
        or type(rows) is not list
        or len(rows) != 2
    ):
        raise ContractError("Helper scan must include both complete package inventories")
    required = {
        ("os-pkgs", "alpine"): {"busybox", "libcrypto3", "libssl3"},
        ("lang-pkgs", "gobinary"): {"stdlib", "golang.org/x/net", "github.com/klauspost/compress"},
    }
    for row in rows:
        if type(row) is not dict or type(row.get("Packages")) is not list:
            raise ContractError("Helper scan must include both complete package inventories")
        group = (row.get("Class"), row.get("Type"))
        if all(type(value) is str for value in group) and group in required:
            packages = {item["Name"] for item in row["Packages"] if type(item) is dict
                        and type(item.get("Name")) is str and type(item.get("Version")) is str and item["Version"]}
            if required[group] <= packages and (group[1] != "gobinary" or row.get("Target") == "bin/gost"):
                required.pop(group)
                if not any(row.get(field) for field in ("Vulnerabilities", "ModifiedFindings", "ExperimentalModifiedFindings")):
                    continue
        raise ContractError("Helper scan includes incomplete, modified or vulnerable findings")


def qualified_helper(path, image_inspect, *, now=None):
    now = utc(now or datetime.now(UTC))
    config = json_document(private_text(path), 65536)
    if (
        type(config) is not dict
        or set(config)
        != {
            "version",
            "image_id",
            "scan_file",
            "scan_sha256",
            "database_file",
            "database_sha256",
        }
        or type(config["version"]) is not int
        or config["version"] != 1
    ):
        raise ContractError("Exact private helper configuration required")
    if not isinstance(config["image_id"], str) or not re.fullmatch(
        r"sha256:[a-f0-9]{64}", config["image_id"]
    ):
        raise ContractError("Exact local helper image identity required")
    records = {}
    for kind in ("scan", "database"):
        if (
            type(config[kind + "_file"]) is not str
            or not Path(config[kind + "_file"]).is_absolute()
        ):
            raise ContractError("Operator selected absolute helper receipt required")
        raw = private_text(config[kind + "_file"], limit=4 << 20)
        if hashlib.sha256(raw.encode()).hexdigest() != config[kind + "_sha256"]:
            raise ContractError("Helper inspection receipt changed")
        records[kind] = json_document(raw, 4 << 20)
    scan, db = records["scan"], records["database"]
    _require_complete_clean_inventory(scan, config["image_id"])
    try:
        created = utc(datetime.fromisoformat(scan["CreatedAt"]))
        updated = utc(datetime.fromisoformat(db["UpdatedAt"]))
        next_update = utc(datetime.fromisoformat(db["NextUpdate"]))
    except (KeyError, TypeError, ValueError):
        raise ContractError("Valid helper scan and database timestamps required") from None
    if not (
        db.get("Version") == 2
        and updated <= created <= now < next_update
        and next_update - updated <= timedelta(hours=48)
        and now - created <= timedelta(hours=24)
    ):
        raise ContractError("Fresh helper database and non-future inspection required")
    image = image_inspect(config["image_id"])
    if (
        image["Id"] != config["image_id"]
        or image["Architecture"] != "arm64"
        or image["RootFS"]["Layers"] != scan["Metadata"]["DiffIDs"]
        or not image["RootFS"]["Layers"]
    ):
        raise ContractError("Actual helper image architecture or layers differ")
    return config["image_id"]
