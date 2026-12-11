from datetime import UTC, datetime, timedelta
import hashlib
import json
import pytest
from sova.domain.contracts import ContractError
import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "personal_qualification_harbor_helper_binding",
    Path(__file__).resolve().parents[2]
    / "infra/personal-journey/harbor_helper_binding.py",
)
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
qualified_helper = _MODULE.qualified_helper

NOW = datetime(2026, 11, 20, tzinfo=UTC)


def files(tmp_path):
    image = "sha256:" + "a" * 64
    scan = {
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.76.2"},
        "ArtifactType": "container_image",
        "Metadata": {"ImageID": image, "DiffIDs": ["sha256:" + "b" * 64]},
        "Results": [
            {"Class": "os-pkgs", "Type": "alpine", "Target": "os",
             "Packages": [{"Name": name, "Version": "1.2-r1"} for name in ("busybox", "libcrypto3", "libssl3")]},
            {"Class": "lang-pkgs", "Type": "gobinary", "Target": "bin/gost", "Packages": [
                {"Name": name, "Version": "v1.2.3"}
                for name in ("stdlib", "golang.org/x/net", "github.com/klauspost/compress")]},
        ],
        "CreatedAt": NOW.isoformat(),
    }
    db = {
        "Version": 2,
        "UpdatedAt": (NOW - timedelta(hours=1)).isoformat(),
        "NextUpdate": (NOW + timedelta(hours=23)).isoformat(),
    }
    config = {"version": 1, "image_id": image}
    for kind, data in [("scan", scan), ("database", db)]:
        path = tmp_path / (kind + ".json")
        path.write_text(json.dumps(data))
        path.chmod(0o600)
        config[kind + "_file"] = str(path)
        config[kind + "_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    path = tmp_path / "binding.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    actual = {
        "Id": image,
        "Architecture": "arm64",
        "RootFS": {"Layers": scan["Metadata"]["DiffIDs"]},
    }
    return path, config, scan, db, actual


def test_exact_helper_receipts_and_actual_layers_match(tmp_path):
    path, config, _, _, actual = files(tmp_path)
    assert qualified_helper(path, lambda _: actual, now=NOW) == config["image_id"]


@pytest.mark.parametrize("change", [None, "wrong-manifest", "changed-config", "wrong-archive-layers", "wrong-runtime-layers"])
def test_archive_scan_config_is_bound_to_the_loaded_image(tmp_path, change):
    path, binding, scan, _, actual = files(tmp_path)

    def digest(data):
        return "sha256:" + hashlib.sha256(data).hexdigest()

    def blob(name, document):
        target = tmp_path / name
        data = json.dumps(document).encode()
        target.write_bytes(data)
        target.chmod(0o600)
        return str(target), digest(data)

    archive_layers = ["sha256:" + "f" * 64] if change == "wrong-archive-layers" else actual["RootFS"]["Layers"]
    config_file, config_id = blob("oci-config.json", {
        "architecture": "arm64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": archive_layers},
    })
    manifest_file, manifest_id = blob("oci-manifest.json", {
        "schemaVersion": 2, "config": {"digest": config_id},
        "layers": [{"digest": "sha256:" + "e" * 64}],
    })
    scan["Metadata"]["ImageID"] = config_id
    scan_file, scan_id = blob("sealed-scan.json", scan)
    binding.update(version=2, image_id=manifest_id, oci_manifest_file=manifest_file, oci_config_file=config_file,
                   scan_file=scan_file, scan_sha256=scan_id.removeprefix("sha256:"))
    actual["Id"] = manifest_id
    if change == "wrong-manifest":
        binding["image_id"] = config_id
    if change == "changed-config":
        Path(config_file).write_text("{}")
    if change == "wrong-runtime-layers":
        actual["RootFS"] = {"Layers": ["sha256:" + "d" * 64]}
    path.write_text(json.dumps(binding))
    if change is not None:
        with pytest.raises(ContractError):
            qualified_helper(path, lambda _: actual, now=NOW)
    else:
        assert qualified_helper(path, lambda _: actual, now=NOW) == manifest_id


@pytest.mark.parametrize(
    "change",
    [
        "finding",
        "identity",
        "layer",
        "expired",
        "changed_file",
        "symlink",
        "public",
        "future",
        "long_db",
        "missing_os_packages",
        "missing_binary",
        "duplicate_package_source",
        "modified_finding",
        "unknown_finding",
        "scanner_error",
        "old_db_schema",
    ],
)
def test_helper_never_substitutes_unqualified_image(tmp_path, change):
    path, config, scan, db, actual = files(tmp_path)
    if change == "finding":
        scan["Results"][0]["Vulnerabilities"] = [{"Severity": "HIGH"}]
    if change == "unknown_finding":
        scan["Results"][1]["Vulnerabilities"] = [{"Severity": "UNKNOWN"}]
    if change == "modified_finding":
        scan["Results"][1]["ModifiedFindings"] = [{"Status": "ignored"}]
    if change == "missing_os_packages":
        scan["Results"][0]["Packages"] = []
    if change == "missing_binary":
        scan["Results"].pop()
    if change == "duplicate_package_source":
        scan["Results"][1] = scan["Results"][0].copy()
    if change == "scanner_error":
        scan["Errors"] = ["incomplete scan"]
    if change == "old_db_schema":
        db["Version"] = 1
    if change == "identity":
        actual["Id"] = "sha256:" + "c" * 64
    if change == "layer":
        actual["RootFS"]["Layers"] = []
    if change == "expired":
        db["NextUpdate"] = NOW.isoformat()
    if change == "future":
        scan["CreatedAt"] = (NOW + timedelta(seconds=1)).isoformat()
    if change == "long_db":
        db["NextUpdate"] = (NOW + timedelta(days=90)).isoformat()
    for kind, data in [("scan", scan), ("database", db)]:
        p = tmp_path / (kind + ".json")
        p.write_text(json.dumps(data))
        config[kind + "_sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
    path.write_text(json.dumps(config))
    if change == "changed_file":
        (tmp_path / "scan.json").write_text("{}")
    if change == "public":
        path.chmod(0o644)
    if change == "symlink":
        copy = tmp_path / "real"
        path.rename(copy)
        path.symlink_to(copy)
    with pytest.raises(ContractError):
        qualified_helper(path, lambda _: actual, now=NOW)
