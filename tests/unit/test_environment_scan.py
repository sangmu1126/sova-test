"""Real OCI bytes and report bindings, without network or provider clients."""
from datetime import UTC, datetime, timedelta
import hashlib
import importlib
import io
import json
from pathlib import Path
import tarfile

import pytest


@pytest.fixture
def specimen(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "infra/personal-journey"))
    module = importlib.import_module("environment_backend")
    now = datetime.now(UTC)
    config = json.dumps({"rootfs": {"diff_ids": ["sha256:" + "a" * 64]}}).encode()
    config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
    manifest = json.dumps({"schemaVersion": 2, "config": {"digest": config_digest}}).encode()
    manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
    with tarfile.open(tmp_path / "canary.oci.tar", "w") as archive:
        for value, content in ((config_digest, config), (manifest_digest, manifest)):
            info = tarfile.TarInfo("blobs/sha256/" + value.removeprefix("sha256:"))
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    scan = {"Metadata": {"ImageID": manifest_digest, "DiffIDs": ["sha256:" + "a" * 64]},
            "Results": [{"Target": "local unit fixture", "Vulnerabilities": []}]}
    (tmp_path / "scan.json").write_text(json.dumps(scan))
    summary = {"preflight": "PASS", "counts": {"HIGH": 0, "UNKNOWN": 0}, "observed_at": now.isoformat(),
               "manifest_digest": manifest_digest, "config_digest": config_digest,
               "scanner_report_sha256": hashlib.sha256((tmp_path / "scan.json").read_bytes()).hexdigest(),
               "suppression_used": False, "vulnerability_db": {"UpdatedAt": (now - timedelta(hours=1)).isoformat(),
               "NextUpdate": (now + timedelta(hours=1)).isoformat()}}
    (tmp_path / "scan-summary.json").write_text(json.dumps(summary))
    image = {"manifest_digest": manifest_digest, "config_digest": config_digest,
             "archive_sha256": hashlib.sha256((tmp_path / "canary.oci.tar").read_bytes()).hexdigest()}
    (tmp_path / "image.json").write_text(json.dumps(image))
    monkeypatch.setattr(module, "PROXY_DIGEST", manifest_digest)
    return module, tmp_path, now


def test_exact_manifest_config_archive_and_fresh_report_are_bound(specimen):
    module, path, now = specimen
    assert module.verify_scan(path, now)["manifest_digest"] == module.PROXY_DIGEST


@pytest.mark.parametrize("change", ["stale_db", "stale_scan", "suppressed", "report_changed", "archive_changed", "manifest_changed", "different_proxy", "findings", "empty_results"])
def test_bad_or_stale_evidence_is_never_replaced_with_an_old_pass(specimen, change):
    module, path, now = specimen
    summary = json.loads((path / "scan-summary.json").read_text())
    if change == "stale_db":
        summary["vulnerability_db"]["NextUpdate"] = (now - timedelta(seconds=1)).isoformat()
    elif change == "stale_scan":
        summary["observed_at"] = (now - timedelta(days=2)).isoformat()
    elif change == "suppressed":
        summary["suppression_used"] = True
    elif change == "report_changed":
        (path / "scan.json").write_text("{}")
    elif change == "archive_changed":
        with (path / "canary.oci.tar").open("ab") as stream:
            stream.write(b"changed")
    elif change == "manifest_changed":
        image = json.loads((path / "image.json").read_text())
        image["manifest_digest"] = "sha256:" + "b" * 64
        summary["manifest_digest"] = image["manifest_digest"]
        (path / "image.json").write_text(json.dumps(image))
    elif change == "different_proxy":
        module.PROXY_DIGEST = "sha256:" + "d" * 64
    else:
        scan = json.loads((path / "scan.json").read_text())
        if change == "findings":
            scan["Results"][0]["Vulnerabilities"] = [{"Severity": "MEDIUM"}]
        else:
            scan["Results"] = []
        (path / "scan.json").write_text(json.dumps(scan))
        summary["scanner_report_sha256"] = hashlib.sha256((path / "scan.json").read_bytes()).hexdigest()
    (path / "scan-summary.json").write_text(json.dumps(summary))
    with pytest.raises((ValueError, RuntimeError, KeyError)):
        module.verify_scan(path, now)
