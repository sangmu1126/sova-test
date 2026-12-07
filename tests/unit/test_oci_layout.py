import hashlib
import json
from datetime import timedelta

import pytest

from sova.adapters.sandbox.harbor import review_exported_harbor_candidate
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.sandbox import SandboxRequest
from sova.adapters.sandbox.oci_image import image_identity
from sova.adapters.sandbox.trivy_image import project_debian_python_scan, project_go_scan, verify_scratch_go_scan
from sova_security.domain.assessment import AssetInventory, Component, Coverage, ScannerProfile, Severity


@pytest.fixture
def layout(tmp_path):
    hashes = tmp_path / "blobs/sha256"
    hashes.mkdir(parents=True)

    def write(kind, value):
        encoded = value if isinstance(value, bytes) else json.dumps(value).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        (hashes / digest).write_bytes(encoded)
        return {"mediaType": "application/vnd.oci.image." + kind, "size": len(encoded), "digest": "sha256:" + digest}

    layer = write("layer.v1.tar+gzip", b"fixture-layer-content")
    config = write("config.v1+json", {"os": "linux", "architecture": "arm64",
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "1" * 64]}})
    manifest = write("manifest.v1+json", {"schemaVersion": 2, "config": config, "layers": [layer]})
    (tmp_path / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (tmp_path / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [manifest]}))
    return manifest, config, hashes / layer["digest"].split(":")[1]


def test_oci_identity_is_the_manifest_digest_and_binds_the_image_blobs(tmp_path, layout):
    manifest, config, layer = layout
    found = image_identity(tmp_path, architecture="arm64")
    assert found["manifest_digest"] == manifest["digest"]
    assert found["config_digest"] == config["digest"] != found["manifest_digest"]
    with pytest.raises(ContractError, match="platform"):
        image_identity(tmp_path, architecture="amd64")
    layer.write_bytes(b"Fixture-layer-content")
    with pytest.raises(ContractError, match="digest differs"):
        image_identity(tmp_path, architecture="arm64")


def test_oci_identity_refuses_a_symlink_and_an_ambiguous_index(tmp_path, layout):
    manifest, _, layer = layout
    copy = layer.with_name("untampered")
    layer.rename(copy)
    layer.symlink_to(copy)
    with pytest.raises(ContractError, match="unavailable"):
        image_identity(tmp_path, architecture="arm64")
    (tmp_path / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [manifest, manifest]}))
    with pytest.raises(ContractError, match="One platform"):
        image_identity(tmp_path, architecture="arm64")


def test_harbor_candidate_cannot_use_the_container_config_as_its_image_digest(tmp_path, layout, now):
    manifest, config, _ = layout
    registered = now - timedelta(seconds=10)
    finished = now - timedelta(seconds=1)
    request = SandboxRequest(ResourceScope("tenant", "app", "env", "workload"), "rehearsal", "1" * 64,
        "2" * 64, "agent@sha256:" + "3" * 64, "verify@sha256:" + "4" * 64, 30, now + timedelta(seconds=30))
    task_checksum = "5" * 64
    patch = b"fixed test label"
    result = json.dumps({"schema_version": 1, "task_checksum": task_checksum, "exception_info": None,
        "reward_valid": True, "verifier_environment_mode": "separate", "config": {"verifier": {"disable": False}},
        "verifier_result": {"rewards": {"reward": 1}}, "started_at": registered.isoformat(),
        "finished_at": finished.isoformat()}).encode()
    inputs = {"image_layout": tmp_path, "architecture": "arm64", "task_checksum": task_checksum,
              "result_bytes": result, "expected_result_digest": hashlib.sha256(result).hexdigest(),
              "patch_bytes": patch, "verified_patch_digest": hashlib.sha256(patch).hexdigest(),
              "registered_at": registered, "now": now}
    report = review_exported_harbor_candidate(request, candidate_image_digest=manifest["digest"][7:], **inputs)
    assert report.image_digest == manifest["digest"][7:]
    with pytest.raises(ContractError, match="OCI manifest differs"):
        review_exported_harbor_candidate(request, candidate_image_digest=config["digest"][7:], **inputs)


@pytest.mark.parametrize("case", ["good", "finding", "different-layer", "no-stdlib", "different-image", "expired-db"])
def test_trivy_scan_is_current_and_covers_the_exact_oci_binary(tmp_path, layout, now, case):
    manifest, config, _ = layout
    metadata = {"ImageID": config["digest"], "DiffIDs": ["sha256:" + "1" * 64]}
    stdlib = {"Name": "stdlib", "Version": "v1.27.4"}
    doc = {"SchemaVersion": 2, "CreatedAt": now.isoformat(), "Trivy": {"Version": "0.76.2"},
           "ArtifactType": "container_image", "Metadata": metadata, "Results": [{"Target": "server",
                            "Class": "lang-pkgs", "Type": "gobinary", "Packages": [stdlib]}]}
    expires = now + timedelta(days=1) if case != "expired-db" else now
    db = {"Version": 2, "UpdatedAt": (now - timedelta(hours=1)).isoformat(), "NextUpdate": expires.isoformat()}
    if case == "finding":
        doc["Results"][0]["Vulnerabilities"] = [{"Severity": "HIGH"}]
    if case == "no-stdlib":
        stdlib["Name"] = "irrelevant"
    if case == "different-layer":
        metadata["DiffIDs"] = ["sha256:" + "2" * 64]
    if case == "different-image":
        metadata["ImageID"] = "sha256:" + "3" * 64
    report = json.dumps(doc).encode()
    database = json.dumps(db).encode()
    def verify():
        return verify_scratch_go_scan(tmp_path, architecture="arm64", manifest_digest=manifest["digest"],
            binary="server", go_version="v1.27.4", now=now, report=report,
            report_digest=hashlib.sha256(report).hexdigest(), database_metadata=database,
            database_digest=hashlib.sha256(database).hexdigest())
    if case in ("good", "finding"):
        result = verify()
        assert result["result"] == ("pass" if case == "good" else "fail") and result["authorizes_execution"] is False
        assert result["counts"]["HIGH"] == (1 if case == "finding" else 0)
    else:
        with pytest.raises(ContractError):
            verify()


def test_scanner_advisories_require_registered_go_packages_and_keep_coverage(tmp_path, layout, now):
    manifest, config, _ = layout
    scope = ResourceScope("tenant", "app", "source", "go-binary")
    until = now + timedelta(minutes=5)
    inventory = AssetInventory(
        scope, "revision-one", "1" * 64, manifest["digest"][7:], "2" * 64, "3" * 64, "collector", Coverage.PARTIAL,
        (Component("standard-library", "stdlib", "v1.27.0", "go"),), now - timedelta(seconds=1), until,
    )
    profile = ScannerProfile("trivy", "0.76.2", "a" * 64, True, False, False, tuple(Severity))
    finding = {"VulnerabilityID": "TEST-ADVISORY", "PkgName": "stdlib", "InstalledVersion": "v1.27.0",
               "Severity": "HIGH", "FixedVersion": "1.27.4"}
    row = {"Target": "server", "Class": "lang-pkgs", "Type": "gobinary",
           "Packages": [{"Name": "stdlib", "Version": "v1.27.0"}], "Vulnerabilities": [finding]}
    document = {"SchemaVersion": 2, "CreatedAt": now.isoformat(), "Trivy": {"Version": "0.76.2"},
                "ArtifactType": "container_image", "Metadata": {
                    "ImageID": config["digest"], "DiffIDs": ["sha256:" + "1" * 64],
                }, "Results": [row]}
    database = json.dumps({"Version": 2, "UpdatedAt": (now - timedelta(hours=1)).isoformat(),
                           "NextUpdate": (now + timedelta(days=1)).isoformat()}).encode()

    def project(*, database_content=profile.database_digest):
        raw = json.dumps(document).encode()
        return project_go_scan(tmp_path, inventory=inventory, profile=profile, database_content_sha256=database_content,
            architecture="arm64", manifest_digest=manifest["digest"], binary="server", go_version="v1.27.0", now=now,
            report=raw, report_digest=hashlib.sha256(raw).hexdigest(), database_metadata=database,
            database_digest=hashlib.sha256(database).hexdigest())

    scan = project()
    assert scan.coverage == Coverage.PARTIAL and scan.valid_until == until
    assert scan.findings[0].component_id == "standard-library"
    assert scan.findings[0].advisory_id == "TEST-ADVISORY" and scan.findings[0].severity == Severity.HIGH
    with pytest.raises(ContractError, match="registered image or scanner"):
        project(database_content="b" * 64)
    finding["InstalledVersion"] = "v1.27.4"
    with pytest.raises(ContractError, match="findings do not match"):
        project()


@pytest.mark.parametrize("case", ["good", "missing-python", "changed-deb-epoch", "foreign-finding", "suppressed"])
def test_layered_scan_requires_exact_os_and_application_package_evidence(tmp_path, layout, now, case):
    manifest, config, _ = layout
    inventory = AssetInventory(
        ResourceScope("tenant", "app", "source", "image"), "revision-one", "1" * 64, manifest["digest"][7:],
        "2" * 64, "3" * 64, "collector", Coverage.PARTIAL,
        (Component("apt-runtime", "apt", "1:2.0-3", "deb"), Component("python-lib", "library", "1.0", "pypi")),
        now - timedelta(seconds=1), now + timedelta(minutes=2),
    )
    profile = ScannerProfile("trivy", "0.76.2", "a" * 64, True, False, case == "suppressed", tuple(Severity))
    finding = {"VulnerabilityID": "TEST-FINDING", "PkgName": "apt", "InstalledVersion": "1:2.0-3", "Severity": "UNKNOWN"}
    deb = {"Name": "apt", "Version": "2.0", "Epoch": 1, "Release": "3"}
    results = [{"Target": "fixture", "Class": "os-pkgs", "Type": "debian", "Packages": [deb], "Vulnerabilities": [finding]},
               {"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg", "Packages": [{"Name": "library", "Version": "1.0"}]}]
    if case == "missing-python":
        results.pop()
    if case == "changed-deb-epoch":
        deb["Epoch"] = 2
    if case == "foreign-finding":
        finding["PkgName"] = "library"
    document = {"SchemaVersion": 2, "CreatedAt": now.isoformat(), "Trivy": {"Version": "0.76.2"},
                "ArtifactType": "container_image", "Metadata": {"ImageID": config["digest"],
                    "DiffIDs": ["sha256:" + "1" * 64], "OS": {"Family": "debian", "Name": "13.7"}}, "Results": results}
    database = json.dumps({"Version": 2, "UpdatedAt": (now - timedelta(hours=1)).isoformat(),
                           "NextUpdate": (now + timedelta(days=1)).isoformat()}).encode()
    report = json.dumps(document).encode()

    def project():
        return project_debian_python_scan(tmp_path, inventory=inventory, profile=profile,
            database_content_sha256=profile.database_digest, debian_version="13.7", architecture="arm64",
            manifest_digest=manifest["digest"], report=report, report_digest=hashlib.sha256(report).hexdigest(),
            database_metadata=database, database_digest=hashlib.sha256(database).hexdigest(), now=now)

    if case == "good":
        result = project()
        assert result.coverage == Coverage.PARTIAL and result.valid_until == inventory.valid_until
        assert len(result.findings) == 1 and result.findings[0].severity == Severity.UNKNOWN
    else:
        with pytest.raises(ContractError):
            project()
