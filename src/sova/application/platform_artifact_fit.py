"""Check exact OCI index platform descriptors without fetching or launching images."""

from hashlib import sha256
import re

from sova.application.platform_forecast import _fields, forecast_platform
from sova.domain.contracts import ContractError, identifier
from sova.domain.json_documents import json_document


MAX_INDEX_BYTES = 262144
INDEX = "application/vnd.oci.image.index.v1+json"
DOCKER_INDEX = "application/vnd.docker.distribution.manifest.list.v2+json"
IMAGE = "application/vnd.oci.image.manifest.v1+json"
DOCKER_IMAGE = "application/vnd.docker.distribution.manifest.v2+json"
PLATFORM_PART = re.compile(r"[a-z0-9][a-z0-9_.-]{0,31}")
OCI_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def _parts(values):
    if not all(isinstance(value, str) and PLATFORM_PART.fullmatch(value) for value in values):
        raise ContractError("Invalid image platform name")
    return "/".join(values)


def _index_entries(raw, digest):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_INDEX_BYTES:
        raise ContractError("A bounded raw image index is required")
    if not isinstance(digest, str) or not OCI_DIGEST.fullmatch(digest):
        raise ContractError("Expected SHA-256 image index digest required")
    if digest != "sha256:" + sha256(raw).hexdigest():
        raise ContractError("Image index bytes differ from the expected digest")
    document = json_document(raw.decode("utf-8"), limit=MAX_INDEX_BYTES)
    if (
        type(document.get("schemaVersion")) is not int
        or document["schemaVersion"] != 2
        or document.get("mediaType", INDEX) not in (INDEX, DOCKER_INDEX)
        or document.get("artifactType") is not None
    ):
        raise ContractError("OCI image index or Docker manifest list required")
    manifests = document.get("manifests")
    if not isinstance(manifests, list) or len(manifests) > 128:
        raise ContractError("Bounded image index manifests required")
    entries = {}
    unresolved = 0
    for row in manifests:
        if type(row) is not dict:
            raise ContractError("Invalid index descriptor")
        kind = row.get("mediaType")
        if not isinstance(kind, str) or not kind:
            raise ContractError("Descriptor media type required")
        if row.get("artifactType") is not None:
            continue
        if kind not in {IMAGE, DOCKER_IMAGE}:
            unresolved += 1
            continue
        target = row.get("platform")
        if target is None:
            unresolved += 1
            continue
        if type(target) is not dict:
            raise ContractError("Invalid index platform descriptor")
        names = [target.get("os"), target.get("architecture")]
        if "variant" in target:
            names.append(target["variant"])
        platform = _parts(names)
        if names[:2] == ["unknown", "unknown"]:
            continue
        manifest = row.get("digest")
        if not isinstance(manifest, str) or not OCI_DIGEST.fullmatch(manifest):
            raise ContractError("SHA-256 image manifest digest required")
        size = row.get("size")
        if type(size) is not int or not 0 < size <= 2**53 - 1:
            raise ContractError("Invalid image manifest size")
        additional_requirements = any(target.get(key) for key in ("os.version", "os.features", "features"))
        entries.setdefault(platform, []).append((manifest, additional_requirements))
    return entries, unresolved


def _platform_result(platform, matches, unresolved):
    manifest = None
    if len(matches) > 1:
        status = "AMBIGUOUS_PLATFORM"
    elif not matches:
        status = "DESCRIPTORS_UNRESOLVED" if unresolved else "PLATFORM_MISSING"
    elif matches[0][1]:
        status = "PLATFORM_REQUIREMENTS_UNRESOLVED"
    else:
        manifest = matches[0][0]
        status = "DESCRIPTOR_PRESENT"
    return {"platform": platform, "status": status, "manifest_digest": manifest}


def assess_image_fit(document, binding, raw_index, *, expect_digest):
    forecast = forecast_platform(document)
    _fields(binding, "version scenario_digest candidate_id resource_id target_offer_id index_digest platforms")
    if type(binding["version"]) is not int or binding["version"] != 1:
        raise ContractError("Unsupported image fit binding version")
    if binding["scenario_digest"] != forecast["scenario_digest"] or expect_digest != forecast["scenario_digest"]:
        raise ContractError("Image binding belongs to a different placement scenario")
    candidate_id = identifier(binding["candidate_id"], "candidate ID")
    resource_id = identifier(binding["resource_id"], "resource ID")
    candidate = next((row for row in forecast["candidates"] if row["id"] == candidate_id), None)
    resources = candidate["resources"] if candidate else []
    component = next((row for row in resources if row["id"] == resource_id), None)
    if component is None or component["offer_id"] != binding["target_offer_id"]:
        raise ContractError("Image binding does not match the planned component offering")
    required = binding["platforms"]
    if not isinstance(required, list) or not 1 <= len(required) <= 8:
        raise ContractError("At least one and up to eight required image platforms")
    for platform in required:
        parts = platform.split("/") if isinstance(platform, str) else []
        if len(parts) not in {2, 3} or parts[:2] == ["unknown", "unknown"]:
            raise ContractError("A required image platform must specify OS and architecture")
        _parts(parts)
    if len(set(required)) != len(required):
        raise ContractError("Required image platforms must be unique")
    entries, unresolved = _index_entries(raw_index, binding["index_digest"])
    results = [_platform_result(name, entries.get(name, []), unresolved) for name in required]
    return {
        "schema_version": 1,
        "mode": "local_image_descriptor_review",
        "scenario_digest": forecast["scenario_digest"],
        "candidate_id": candidate_id,
        "component": resource_id,
        "target_offer_id": component["offer_id"],
        "target_environment": component["environment"],
        "index_digest": binding["index_digest"],
        "status": "DESCRIPTORS_PRESENT" if all(row["manifest_digest"] for row in results) else "NEEDS_IMAGE_REVIEW",
        "platforms": results,
        "unresolved_descriptors": unresolved,
        "execution_verified": False,
        "signature_verified": False,
        "live_verified": False,
        "authorizes_execution": False,
    }
