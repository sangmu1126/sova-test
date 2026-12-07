"""Validate independently collected Trivy reports against exact OCI images."""

from datetime import datetime, timedelta
import hashlib
import re

from sova.adapters.sandbox.oci_image import image_identity
from sova.domain.contracts import ContractError, digest, utc
from sova.domain.json_documents import json_document
from sova_security.adapters.vulnerability_reports import trivy_package_version
from sova_security.domain.assessment import AssetInventory, ScannerProfile, Severity, Vulnerability, VulnerabilityScan


_REPORT_BYTES = 1048576
_LAYERED_REPORT_BYTES = 8 * _REPORT_BYTES
_SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_PACKAGE_RESULTS = {("os-pkgs", "debian"): "deb", ("lang-pkgs", "python-pkg"): "pypi"}


def _document(raw, expected_digest, limit):
    digest(expected_digest)
    if type(raw) is not bytes or not 0 < len(raw) <= limit or hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ContractError("The independently pinned scanner input differs")
    try:
        return json_document(raw.decode(), limit)
    except (ValueError, UnicodeError):
        raise ContractError("Valid bounded scanner JSON required") from None


def _bound_scan(image_layout, *, architecture, manifest_digest, report, report_digest, database_metadata,
                database_digest, now, report_limit):
    scan = _document(report, report_digest, report_limit)
    database = _document(database_metadata, database_digest, 4096)
    image = image_identity(image_layout, architecture=architecture)
    now = utc(now)
    try:
        collected = utc(datetime.fromisoformat(scan["CreatedAt"]))
        db_current = utc(datetime.fromisoformat(database["UpdatedAt"]))
        db_expires = utc(datetime.fromisoformat(database["NextUpdate"]))
        metadata, scanner = scan["Metadata"], scan["Trivy"]["Version"]
        expires = min(db_expires, collected + timedelta(minutes=15))
        if (type(scan["SchemaVersion"]) is not int or scan["SchemaVersion"] != 2
                or type(database["Version"]) is not int or database["Version"] != 2 or scan["ArtifactType"] != "container_image"
                or scan.get("Errors")
                or type(scanner) is not str or not re.fullmatch(r"0\.[0-9]+\.[0-9]+", scanner)
                or not db_current <= collected <= now < expires
                or image["manifest_digest"] != manifest_digest or image["diff_ids"] is None
                or metadata["ImageID"] not in (image["manifest_digest"], image["config_digest"])
                or metadata["DiffIDs"] != list(image["diff_ids"])):
            raise ContractError("Trivy report is stale, incomplete, or for another image")
    except ContractError:
        raise
    except (KeyError, TypeError, ValueError):
        raise ContractError("Trivy report or database metadata was invalid") from None
    return scan, image, scanner, collected, expires


def verify_scratch_go_scan(image_layout, *, architecture, manifest_digest, report, report_digest,
                           database_metadata, database_digest, binary, go_version, now):
    if (type(binary) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", binary)
            or type(go_version) is not str or not re.fullmatch(r"v1\.[0-9]+\.[0-9]+", go_version)):
        raise ContractError("Registered Go binary and toolchain version required")
    scan, image, scanner, collected, expires = _bound_scan(
        image_layout, architecture=architecture, manifest_digest=manifest_digest, report=report,
        report_digest=report_digest, database_metadata=database_metadata, database_digest=database_digest,
        now=now, report_limit=_REPORT_BYTES,
    )
    try:
        results = scan["Results"]
        if scan["Metadata"].get("OS") is not None or type(results) is not list or len(results) != 1:
            raise ContractError("A scratch Go scan requires exactly one result without an OS inventory")
        entry = results[0]
        packages = entry["Packages"]
        if ((entry["Target"], entry["Class"], entry["Type"]) != (binary, "lang-pkgs", "gobinary")
                or entry.get("ExperimentalModifiedFindings") or type(packages) is not list or not 1 <= len(packages) <= 1024
                or any(
                    type(package) is not dict or any(type(package.get(field)) is not str or not package[field]
                                                     for field in ("Name", "Version"))
                    for package in packages
                )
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
            "observed_at": collected.isoformat(), "valid_until": expires.isoformat(),
            "binary": binary, "go_version": go_version, "package_count": len(packages), "counts": counts,
            "result": "pass" if not vulnerabilities else "fail", "authorizes_execution": False}


def project_go_scan(image_layout, *, inventory, profile, database_content_sha256, **observation):
    """Bind the scanner's concrete findings to a registered Go inventory.

    The verifier separately authenticates the inventory collection, scanner
    invocation and content digest of the database provided to that scanner.
    This function does not expand the inventory's stated coverage.
    """
    if not isinstance(inventory, AssetInventory) or not isinstance(profile, ScannerProfile) or not profile.unfiltered:
        raise ContractError("A registered unfiltered scanner and Go inventory are required")
    verified = verify_scratch_go_scan(image_layout, **observation)
    manifest = verified["manifest_digest"].removeprefix("sha256:")
    if (inventory.image_digest != manifest
            or profile.scanner_version != verified["scanner_version"]
            or profile.database_digest != digest(database_content_sha256)):
        raise ContractError("The Go scan differs from its registered image or scanner")
    document = _document(observation["report"], verified["report_sha256"], _REPORT_BYTES)["Results"][0]
    packages = {(pkg["Name"], pkg["Version"]) for pkg in document["Packages"]}
    components = {(item.name, item.version): item for item in inventory.components}
    if (len(packages) != verified["package_count"] or len(components) != len(inventory.components)
            or packages != set(components)
            or any(item.ecosystem != "go" for item in inventory.components)):
        raise ContractError("Scanner package coverage differs from the registered Go inventory")
    findings = []
    try:
        for value in document.get("Vulnerabilities", ()):
            identity = value["PkgName"], value["InstalledVersion"]
            component = components[identity]
            findings.append(Vulnerability(value["VulnerabilityID"], component.component_id, component.version,
                                          Severity(value["Severity"].lower()), value.get("FixedVersion") or None))
    except (KeyError, TypeError, AttributeError, ValueError):
        raise ContractError("Trivy findings do not match the registered packages") from None
    observed = datetime.fromisoformat(verified["observed_at"])
    expires = min(datetime.fromisoformat(verified["valid_until"]), inventory.valid_until)
    if not inventory.observed_at <= observed < expires:
        raise ContractError("Scanner and inventory validity do not overlap")
    return VulnerabilityScan(inventory.scope, inventory.fingerprint, manifest, verified["report_sha256"],
                             profile.scanner_id, profile.scanner_version, profile.database_digest,
                             profile.fingerprint, inventory.coverage, tuple(findings), observed, expires)


def _package_identity(package, ecosystem):
    name, version = package["Name"], package["Version"]
    if not all(type(item) is str and 0 < len(item) <= 512 for item in (name, version)):
        raise ContractError("A scanner package is missing a name or version")
    release, epoch = package.get("Release", ""), package.get("Epoch", 0)
    if ecosystem != "deb" and (epoch or release):
        raise ContractError("Unsupported package version representation")
    installed = trivy_package_version(package)
    if len(installed) > 512:
        raise ContractError("Unsupported package version length")
    return ecosystem, name, installed


def project_debian_python_scan(image_layout, *, inventory, profile, database_content_sha256, debian_version, **observation):
    """Bind Debian/Python dependency observations to a separately registered inventory."""
    if not isinstance(inventory, AssetInventory) or not isinstance(profile, ScannerProfile) or not profile.unfiltered:
        raise ContractError("A registered unfiltered scanner and dependency inventory are required")
    if type(debian_version) is not str or not re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,3}", debian_version):
        raise ContractError("Expected the registered Debian release")
    scan, image, scanner, observed, expires = _bound_scan(image_layout, report_limit=_LAYERED_REPORT_BYTES, **observation)
    manifest = image["manifest_digest"].removeprefix("sha256:")
    expires = min(expires, inventory.valid_until)
    if (inventory.image_digest != manifest or profile.scanner_version != scanner
            or profile.database_digest != digest(database_content_sha256) or not inventory.observed_at <= observed < expires):
        raise ContractError("The scan differs from its registered image, inventory or scanner")
    components = {(item.ecosystem, item.name, item.version): item for item in inventory.components}
    if (len(components) != len(inventory.components) or {key[0] for key in components} != {"deb", "pypi"}):
        raise ContractError("Unique Debian and Python components are required")
    matched, findings, ecosystems = set(), [], set()
    try:
        os = scan["Metadata"]["OS"]
        results = scan["Results"]
        if (os["Family"], os["Name"]) != ("debian", debian_version) or type(results) is not list or not 2 <= len(results) <= 32:
            raise ContractError("Expected a scan with both registered Debian and Python packages")
        for entry in results:
            ecosystem = _PACKAGE_RESULTS[entry["Class"], entry["Type"]]
            packages, rows = entry["Packages"], entry.get("Vulnerabilities", [])
            if (entry.get("ExperimentalModifiedFindings") or type(packages) is not list or not 1 <= len(packages) <= 4096
                    or type(rows) is not list or len(rows) > 2048):
                raise ContractError("Bounded package inventory and vulnerability records are required")
            keys = {_package_identity(item, ecosystem) for item in packages}
            if matched & keys or len(keys) != len(packages) or not keys <= components.keys():
                raise ContractError("Scanner package coverage differs from the registered inventory")
            matched.update(keys)
            ecosystems.add(ecosystem)
            for row in rows:
                package = ecosystem, row["PkgName"], row["InstalledVersion"]
                if package not in keys:
                    raise ContractError("Scanner finding does not match a package in its result")
                component = components[package]
                findings.append(Vulnerability(row["VulnerabilityID"], component.component_id, component.version,
                                              Severity(row["Severity"].lower()), row.get("FixedVersion") or None))
    except ContractError:
        raise
    except (KeyError, TypeError, AttributeError, ValueError):
        raise ContractError("Debian/Python scanner coverage or finding was invalid") from None
    if matched != components.keys() or ecosystems != {"deb", "pypi"}:
        raise ContractError("Scanner package coverage differs from the registered inventory")
    return VulnerabilityScan(inventory.scope, inventory.fingerprint, manifest, observation["report_digest"],
                             profile.scanner_id, scanner, profile.database_digest, profile.fingerprint,
                             inventory.coverage, tuple(findings), observed, expires)
