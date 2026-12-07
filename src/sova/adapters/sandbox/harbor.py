"""Prepare restrictive Harbor task config, without starting a runner or an agent.

The caller must independently admit/qualify a runner, verify artifact digests,
prepare source/test images, transfer sanitized outputs and enforce residency.
No credentials, arbitrary shell commands or uploaded task config are accepted.
"""

import hashlib
import json
from datetime import datetime

from sova.adapters.sandbox.oci_image import image_identity
from sova.domain.contracts import ContractError, canonical_json, digest, utc
from sova.domain.json_documents import json_document
from sova.domain.sandbox import SandboxRequest
from sova.domain.sandbox_artifacts import SandboxArtifact


def prepare_task(request: SandboxRequest, *, now):
    request.require_current(now)
    # Baseline is restrictive even during agent.setup(), not only agent.run().
    config = f"""schema_version = "1.4"

[environment]
docker_image = {json.dumps(request.agent_image)}
network_mode = "no-network"
cpus = 1
memory_mb = 2048
storage_mb = 4096

[agent]
timeout_sec = {request.timeout_seconds}

[verifier]
environment_mode = "separate"
timeout_sec = {request.timeout_seconds}

[verifier.environment]
docker_image = {json.dumps(request.verifier_image)}
network_mode = "no-network"
cpus = 1
memory_mb = 2048
storage_mb = 4096
"""
    binding = {
        "request_id": request.request_id,
        "request_digest": request.fingerprint,
        "scope": {
            k: getattr(request.scope, k)
            for k in ("tenant_id", "application_id", "environment_id", "resource_id")
        },
        "source_digest": request.source_digest,
        "tests_digest": request.tests_digest,
        "config_digest": hashlib.sha256(config.encode()).hexdigest(),
        "valid_until": request.valid_until.isoformat(),
    }
    return {
        "status": "prepared-not-executed",
        "executable": False,
        "binding": binding,
        "binding_digest": hashlib.sha256(canonical_json(binding).encode()).hexdigest(),
        "task_toml": config,
        "requirements": [
            "qualify-provider-isolation-and-network-before-start",
            "verify-source-and-tests-digests-against-images",
            "preinstall-offline-agent-no-model-key-in-guest",
            "independent-verifier-image-must-contain-tests-test.sh",
            "sanitize-and-bind-output-artifacts-before-verifier",
            "external-policy-model-gateway-integration-required-for-ai",
            "independent-approval-and-signing-before-promotion",
        ],
    }


def review_harbor_candidate(request, *, task_checksum, result_bytes, expected_result_digest,
                            patch_bytes, verified_patch_digest, candidate_image_digest, registered_at, now):
    """Parse a completed Harbor trial against the host's registered receipt.

    The caller must supply the independently observed task, result and image
    digests. Harbor's reward does not replace signed Sova assertions, human
    approval, or production deploy readback.
    """
    if not isinstance(request, SandboxRequest):
        raise ContractError("Registered sandbox request required")
    now = utc(now)
    registered_at = utc(registered_at)
    request.require_current(now)
    digest(task_checksum)
    digest(expected_result_digest)
    digest(verified_patch_digest)
    digest(candidate_image_digest)
    if (type(result_bytes) is not bytes or not 0 < len(result_bytes) <= 262144
            or hashlib.sha256(result_bytes).hexdigest() != expected_result_digest
            or type(patch_bytes) is not bytes or not 0 < len(patch_bytes) <= 65536
            or hashlib.sha256(patch_bytes).hexdigest() != verified_patch_digest):
        raise ContractError("Bounded trial receipt and candidate patch with matching provenance required")
    try:
        trial = json_document(result_bytes.decode(), 262144)
        if type(trial) is not dict or type(trial["schema_version"]) is not int or trial["schema_version"] != 1:
            raise ContractError("Unsupported Harbor trial result schema")
        finished = utc(datetime.fromisoformat(trial["finished_at"]))
        started = utc(datetime.fromisoformat(trial["started_at"]))
        reward = trial["verifier_result"]["rewards"]["reward"]
        verifier = trial["config"]["verifier"]
        if (trial["task_checksum"] != task_checksum or trial["exception_info"] is not None
                or trial["reward_valid"] is not True or trial["verifier_environment_mode"] != "separate"
                or verifier["disable"] is not False or type(reward) not in (int, float) or reward != 1
                or not registered_at <= started < finished <= now < request.valid_until):
            raise ContractError("Harbor trial did not complete independent verification")
    except ContractError:
        raise
    except (TypeError, ValueError, KeyError, AttributeError) as exc:
        raise ContractError("Malformed Harbor trial result") from exc
    return SandboxArtifact(
        request.request_id, request.fingerprint, request.source_digest,
        verified_patch_digest, candidate_image_digest, request.tests_digest,
        finished, request.valid_until,
    )


def review_exported_harbor_candidate(request, *, image_layout, architecture, task_checksum, result_bytes,
                                    expected_result_digest, patch_bytes, verified_patch_digest,
                                    candidate_image_digest, registered_at, now):
    """Bind a registered image manifest to all of the locally exported OCI bytes."""
    digest(candidate_image_digest)
    identity = image_identity(image_layout, architecture=architecture)
    if identity["manifest_digest"] != "sha256:" + candidate_image_digest:
        raise ContractError("OCI manifest differs from the registered Harbor candidate")
    return review_harbor_candidate(request, task_checksum=task_checksum, result_bytes=result_bytes,
        expected_result_digest=expected_result_digest, patch_bytes=patch_bytes, verified_patch_digest=verified_patch_digest,
        candidate_image_digest=candidate_image_digest, registered_at=registered_at, now=now)
