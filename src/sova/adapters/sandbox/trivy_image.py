"""Validate an independently collected Trivy report for a scratch Go image."""

from datetime import datetime, timedelta
import hashlib
import re

from sova.adapters.sandbox.oci_image import image_identity
from sova.domain.contracts import ContractError, digest, utc
from sova.domain.json_documents import json_document


_REPORT_BYTES = 1048576
_SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def _document(raw, expected_digest, limit):
    digest(expected_digest)
    if type(raw) is not bytes or not 0 < len(raw) <= limit or hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ContractError("The independently pinned scanner input differs")
    try:
        return json_document(raw.decode(), limit)
    except (ValueError, UnicodeError):
        raise ContractError("Valid bounded scanner JSON required") from None


def verify_scratch_go_scan(image_layout, *, architecture, manifest_digest, report, report_digest,
                           database_metadata, database_digest, binary, go_version, now):
    scan = _document(report, report_digest, _REPORT_BYTES)
    database = _document(database_metadata, database_digest, 4096)
    if (type(binary) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", binary)
            or type(go_version) is not str or not re.fullmatch(r"v1\.[0-9]+\.[0-9]+", go_version)):
        raise ContractError("Registered Go binary and toolchain version required")
    image = image_identity(image_layout, architecture=architecture)
    now = utc(now)
    try:
        collected = utc(datetime.fromisoformat(scan["CreatedAt"]))
        db_current = utc(datetime.fromisoformat(database["UpdatedAt"]))
        db_expires = utc(datetime.fromisoformat(database["NextUpdate"]))
        metadata, scanner = scan["Metadata"], scan["Trivy"]["Version"]
        results = scan["Results"]
        if (type(scan["SchemaVersion"]) is not int or scan["SchemaVersion"] != 2
                or type(database["Version"]) is not int or database["Version"] != 2 or scan["ArtifactType"] != "container_image"
                or type(scanner) is not str or not re.fullmatch(r"0\.[0-9]+\.[0-9]+", scanner)
                or not db_current <= collected <= now < min(db_expires, collected + timedelta(minutes=15))
                or image["manifest_digest"] != manifest_digest or image["diff_ids"] is None
                or metadata["ImageID"] not in (image["manifest_digest"], image["config_digest"])
                or metadata["DiffIDs"] != list(image["diff_ids"]) or metadata.get("OS") is not None
                or type(results) is not list or len(results) != 1):
            raise ContractError("Trivy report is stale, incomplete, or for another image")
        entry = results[0]
        packages = entry["Packages"]
        if ((entry["Target"], entry["Class"], entry["Type"]) != (binary, "lang-pkgs", "gobinary")
                or type(packages) is not list or not 1 <= len(packages) <= 1024
                or any(type(package) is not dict or not package.get("Name") or not package.get("Version") for package in packages)
                or [pkg["Version"] for pkg in packages if pkg["Name"] == "stdlib"] != [go_version]):
            raise ContractError("The registered Go binary and standard library must appear in the scan")
        vulnerabilities = entry.get("Vulnerabilities", [])
        if type(vulnerabilities) is not list or len(vulnerabilities) > 4096:
            raise ContractError("Bounded scanner findings required")
        counts = dict.fromkeys(_SEVERITIES, 0)
        for finding in vulnerabilities:
            counts[finding["Severity"]] += 1
    except ContractError:
        raise
    except (KeyError, TypeError, ValueError):
        raise ContractError("Scanner coverage or vulnerability record was invalid") from None
    return {"manifest_digest": manifest_digest, "config_digest": image["config_digest"], "architecture": architecture,
            "scanner_version": scanner, "report_sha256": report_digest, "database_metadata_sha256": database_digest,
            "observed_at": collected.isoformat(), "valid_until": min(db_expires, collected + timedelta(minutes=15)).isoformat(),
            "binary": binary, "go_version": go_version, "package_count": len(packages), "counts": counts,
            "result": "pass" if not vulnerabilities else "fail", "authorizes_execution": False}
