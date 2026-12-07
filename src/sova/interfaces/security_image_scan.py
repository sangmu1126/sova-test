"""Project local, operator-pinned scanner artifacts into a security observation."""

from datetime import UTC, datetime
import hashlib
import os
from pathlib import Path

from sova.adapters.kubernetes.https import private_file, private_text
from sova.adapters.sandbox.trivy_image import project_debian_python_scan
from sova.domain.contracts import ContractError, ResourceScope, canonical_json, digest
from sova.domain.json_documents import json_document
from sova_security.adapters.vulnerability_reports import cyclone_inventory
from sova_security.domain.assessment import Coverage, ScannerProfile, Severity


def add_command(commands):
    command = commands.add_parser("security-project-debian-python-scan",
        help="Bind a local Debian/Python image, SBOM, database and Trivy report; does not approve or deploy")
    command.add_argument("--registration", required=True)
    command.add_argument("--output", required=True)


def _fields(document, names):
    if type(document) is not dict or document.keys() != set(names.split()):
        raise ContractError("Unexpected image-scan registration fields")
    return document


def _path(value):
    if type(value) is not str or not Path(value).is_absolute():
        raise ContractError("Scanner artifacts require absolute local paths")
    return value


def _timestamp(value):
    if type(value) is not str:
        raise ContractError("Scanner evidence requires an ISO timestamp")
    return datetime.fromisoformat(value)


def _read_pinned(spec, *, limit):
    _fields(spec, "file sha256")
    raw = private_text(_path(spec["file"]), limit=limit).encode()
    if hashlib.sha256(raw).hexdigest() != digest(spec["sha256"]):
        raise ContractError("Scanner input differs from its registered digest")
    return raw


def _database_pin(spec):
    _fields(spec, "file sha256 metadata")
    with private_file(_path(spec["file"])) as database:
        length = os.fstat(database.fileno()).st_size
        if not 0 < length <= 2 * 1024**3:
            raise ContractError("Scanner database outside the supported size bound")
        checksum = hashlib.sha256()
        while length:
            chunk = database.read(min(length, 1024**2))
            if not chunk:
                raise ContractError("Scanner database changed during verification")
            checksum.update(chunk)
            length -= len(chunk)
        if database.read(1) or checksum.hexdigest() != digest(spec["sha256"]):
            raise ContractError("Scanner database differs from its registered digest")
    return checksum.hexdigest()


def run(args, now):
    doc = _fields(json_document(private_text(args.registration)),
                  "layout architecture manifest_digest debian_version sbom report database profile inventory")
    registration = _fields(doc["inventory"], "scope resource_revision source_digest configuration_digest "
                           "collector_id coverage observed_at valid_until")
    scope = ResourceScope(**_fields(registration["scope"], "tenant_id application_id environment_id resource_id"))
    manifest = doc["manifest_digest"]
    if type(manifest) is not str or not manifest.startswith("sha256:"):
        raise ContractError("Registered OCI manifest digest required")
    profile = _fields(doc["profile"], "scanner_id scanner_version database_digest include_all_packages "
                      "ignore_unfixed suppressions_enabled severities")
    severities = profile["severities"]
    if type(severities) is not list or len(severities) != len(Severity):
        raise ContractError("Explicit full scanner severity scope required")
    registered_scanner = ScannerProfile(**(profile | {"severities": tuple(Severity(s) for s in severities)}))
    report = _read_pinned(doc["report"], limit=8 * 1024**2)
    database_pin = _database_pin(doc["database"])
    metadata = _read_pinned(doc["database"]["metadata"], limit=4096)
    inventory = cyclone_inventory(_read_pinned(doc["sbom"], limit=2 * 1024**2), scope=scope,
        resource_revision=registration["resource_revision"], source_digest=registration["source_digest"],
        image_digest=digest(manifest[7:]), configuration_digest=registration["configuration_digest"],
        collector_id=registration["collector_id"], coverage=Coverage(registration["coverage"]),
        observed_at=_timestamp(registration["observed_at"]), valid_until=_timestamp(registration["valid_until"]))
    result = project_debian_python_scan(_path(doc["layout"]), inventory=inventory, profile=registered_scanner,
        database_content_sha256=database_pin, debian_version=doc["debian_version"],
        architecture=doc["architecture"], manifest_digest=manifest, report_digest=doc["report"]["sha256"],
        report=report, database_digest=doc["database"]["metadata"]["sha256"], database_metadata=metadata,
        now=max(now, datetime.now(UTC)))
    if max(now, datetime.now(UTC)) >= result.valid_until:
        raise ContractError("The scanner observation expired before publication")
    raw = (canonical_json(result.document, limit=2 * 1024**2) + "\n").encode()
    with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as output:
        output.write(raw)
    print(result.fingerprint)
    return 0
