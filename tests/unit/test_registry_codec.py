"""Every registry kind decodes to its typed value and back to the same document."""

from datetime import timedelta

from contract_world import build_world
import pytest

from sova.adapters.registration import registry_codec as codecs
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.sandbox import SandboxRequest
from sova.domain.sandbox_artifacts import HarborPatchRegistration, SandboxArtifact, artifact_obligations


@pytest.fixture
def values(now):
    w = build_world(now)
    scope = ResourceScope(w["contract"].tenant_id, "example-app", "target", "app-image")
    end = now + timedelta(minutes=3)
    sandbox = SandboxRequest(scope, "registry-test", "a" * 64, "b" * 64, "agent@sha256:" + "c" * 64,
                             "verifier@sha256:" + "d" * 64, 60, end)
    artifact = SandboxArtifact(sandbox.request_id, sandbox.fingerprint, sandbox.source_digest,
                               "e" * 64, "f" * 64, sandbox.tests_digest, now, end)
    harbor = HarborPatchRegistration("0" * 64, sandbox, artifact, "1" * 64,
                                    tuple((item.verifier_version, "fixture") for item in artifact_obligations(sandbox)))
    return {"service_contract": w["contract"], "dependency_snapshot": w["snapshot"],
            "environment_profile": w["source"], "capability_manifest": w["manifest"],
            "strategy_qualification": w["qualification"], "harbor_patch": harbor}


@pytest.mark.parametrize("kind", codecs.KINDS)
def test_documents_round_trip_to_the_same_fingerprint(values, kind):
    value = values[kind]
    document = codecs.encode(value)
    assert codecs.kind_of(value) == kind
    decoded = codecs.decode(kind, document)
    assert decoded.fingerprint == value.fingerprint
    assert codecs.encode(decoded) == document


@pytest.mark.parametrize("kind", ["environment_profile", "capability_manifest",
                                  "strategy_qualification", "harbor_patch"])
def test_unknown_or_missing_fields_are_refused(values, kind):
    document = codecs.encode(values[kind])
    with pytest.raises(ContractError):
        codecs.decode(kind, {**document, "unexpected": 1})
    trimmed = dict(document)
    trimmed.pop("schema_version")
    with pytest.raises(ContractError):
        codecs.decode(kind, trimmed)


def test_only_the_normalized_form_is_accepted(values):
    document = codecs.encode(values["environment_profile"])
    shuffled = {**document, "versions": dict(reversed(list(document["versions"].items())))}
    # Same facts, but a document is stored exactly as the compiler will read it.
    assert codecs.decode("environment_profile", shuffled).fingerprint == \
        values["environment_profile"].fingerprint
    qualification = codecs.encode(values["strategy_qualification"])
    with pytest.raises(ContractError, match="normalized"):
        codecs.decode("strategy_qualification",
                      {**qualification, "issued_at": qualification["issued_at"].replace(
                          "+00:00", "Z")})


def test_subjects_and_tenants(values):
    assert codecs.subject_of(values["capability_manifest"]) == "pg-offline-copy.offline-copy"
    assert codecs.tenant_of(values["environment_profile"]) is None
    assert codecs.tenant_of(values["service_contract"]) == values["service_contract"].tenant_id
