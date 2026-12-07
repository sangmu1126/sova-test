import hashlib
import json
from datetime import timedelta

import pytest

from sova.adapters.sandbox.harbor import review_exported_harbor_candidate
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.sandbox import SandboxRequest
from sova.adapters.sandbox.oci_image import image_identity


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
    config = write("config.v1+json", {"os": "linux", "architecture": "arm64"})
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
