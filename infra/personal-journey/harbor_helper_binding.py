"""Operator-bound qualification helper image; never arbitrary task image selection."""

from datetime import UTC, datetime, timedelta
import hashlib
from pathlib import Path
import re

from sova.adapters.kubernetes.https import private_text
from sova.domain.contracts import ContractError, utc
from sova.domain.json_documents import json_document


_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def _require_complete_clean_inventory(scan, identities):
    metadata, rows, scanner = scan.get("Metadata"), scan.get("Results"), scan.get("Trivy")
    if (
        type(scan.get("SchemaVersion")) is not int
        or scan["SchemaVersion"] != 2
        or scan.get("ArtifactType") != "container_image"
        or scan.get("Errors")
        or type(scanner) is not dict
        or not re.fullmatch(r"0\.[0-9]+\.[0-9]+", str(scanner.get("Version", "")))
        or type(metadata) is not dict
        or metadata.get("ImageID") not in identities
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
                if all(row.get(field) in (None, []) for field in
                       ("Vulnerabilities", "ModifiedFindings", "ExperimentalModifiedFindings")):
                    continue
        raise ContractError("Helper scan includes incomplete, modified or vulnerable findings")


def _archive_binding(config):
    """Join the standalone archive config ID to the loaded manifest ID."""
    blobs = []
    for name in ("oci_manifest_file", "oci_config_file"):
        if type(config[name]) is not str or not Path(config[name]).is_absolute():
            raise ContractError("Operator-selected OCI blob paths required")
        raw = private_text(config[name], limit=262144)
        blobs.append(("sha256:" + hashlib.sha256(raw.encode()).hexdigest(), json_document(raw, 262144)))
    (manifest_id, manifest), (config_id, root) = blobs
    try:
        layers = root["rootfs"]["diff_ids"]
        if (
            manifest_id != config["image_id"]
            or type(manifest["schemaVersion"]) is not int
            or manifest["schemaVersion"] != 2
            or manifest["config"]["digest"] != config_id
            or (root["os"], root["architecture"], root["rootfs"]["type"]) != ("linux", "arm64", "layers")
            or type(layers) is not list or not 1 <= len(layers) <= 32
            or len(manifest["layers"]) != len(layers)
            or any(type(layer) is not str or not _DIGEST.fullmatch(layer) for layer in layers)
            or any(not _DIGEST.fullmatch(layer["digest"]) for layer in manifest["layers"])
        ):
            raise ContractError("Standalone scanner config is outside the mounted helper manifest")
    except (KeyError, TypeError, ValueError):
        raise ContractError("Standalone scanner manifest or config is invalid") from None
    return config_id, layers


def qualified_helper(path, image_inspect, *, now=None):
    now = utc(now or datetime.now(UTC))
    config = json_document(private_text(path), 65536)
    required = {"version", "image_id", "scan_file", "scan_sha256", "database_file", "database_sha256"}
    version = config.get("version") if type(config) is dict else None
    if version == 2:
        required |= {"oci_manifest_file", "oci_config_file"}
    if type(version) is not int or version not in (1, 2) or set(config) != required:
        raise ContractError("Exact private helper configuration required")
    if type(config["image_id"]) is not str or not _DIGEST.fullmatch(config["image_id"]):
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
    identities = (config["image_id"],)
    if version == 2:
        archive_id, archive_layers = _archive_binding(config)
        identities += (archive_id,)
    _require_complete_clean_inventory(scan, identities)
    if version == 2 and archive_layers != scan["Metadata"].get("DiffIDs"):
        raise ContractError("Standalone scanner and image config layers differ")
    try:
        created = utc(datetime.fromisoformat(scan["CreatedAt"]))
        updated = utc(datetime.fromisoformat(db["UpdatedAt"]))
        next_update = utc(datetime.fromisoformat(db["NextUpdate"]))
    except (KeyError, TypeError, ValueError):
        raise ContractError("Valid helper scan and database timestamps required") from None
    if not (
        type(db.get("Version")) is int
        and db["Version"] == 2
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
