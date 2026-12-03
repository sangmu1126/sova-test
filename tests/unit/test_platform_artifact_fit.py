"""Only exact, unambiguous descriptors can support a portability claim."""

from hashlib import sha256
import json
from pathlib import Path

import pytest

from sova.application.platform_artifact_fit import INDEX, assess_image_fit
from sova.domain.contracts import ContractError
from sova.interfaces.cli import main


EXAMPLES = Path(__file__).resolve().parents[2] / "examples/platform"
SCENARIO = EXAMPLES / "order-summary-forecast.json"
BINDING = EXAMPLES / "order-api-image-binding.json"
INDEX_FILE = EXAMPLES / "order-api-oci-index.json"


@pytest.fixture
def inputs():
    return json.loads(SCENARIO.read_text()), json.loads(BINDING.read_text()), json.loads(INDEX_FILE.read_text())


def assess(scenario, binding, index):
    raw = json.dumps(index).encode()
    binding["index_digest"] = "sha256:" + sha256(raw).hexdigest()
    return assess_image_fit(scenario, binding, raw, expect_digest=binding["scenario_digest"])


def test_cli_reuses_raw_index_digest_without_fetching_or_authenticating_image(inputs, capsys):
    _, binding, _ = inputs
    assert main(["platform-image-fit", str(SCENARIO), str(BINDING), str(INDEX_FILE),
                 "--expect-digest", binding["scenario_digest"]]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "DESCRIPTORS_PRESENT"
    assert {row["platform"]: row["manifest_digest"] for row in report["platforms"]} == {
        "linux/amd64": "sha256:" + "a" * 64, "linux/arm64/v8": "sha256:" + "b" * 64,
    }
    assert report["execution_verified"] is report["signature_verified"] is report["authorizes_execution"] is False


def test_unmatched_variant_and_nested_index_never_imply_runtime_support(inputs):
    scenario, binding, index = inputs
    binding["platforms"] = ["linux/arm64"]
    assert assess(scenario, binding, index)["platforms"][0]["status"] == "PLATFORM_MISSING"
    index["manifests"].append({"mediaType": INDEX, "digest": "sha256:" + "c" * 64, "size": 100})
    assert assess(scenario, binding, index)["platforms"][0]["status"] == "DESCRIPTORS_UNRESOLVED"


def test_missing_platform_constraints_or_ambiguous_descriptors_do_not_produce_manifest(inputs):
    scenario, binding, index = inputs
    index["manifests"][0]["platform"]["os.features"] = ["runtime-required"]
    platform = assess(scenario, binding, index)["platforms"][0]
    assert platform["status"] == "PLATFORM_REQUIREMENTS_UNRESOLVED"
    assert platform["manifest_digest"] is None
    index["manifests"].append(dict(index["manifests"][0], digest="sha256:" + "d" * 64))
    assert assess(scenario, binding, index)["platforms"][0]["status"] == "AMBIGUOUS_PLATFORM"


def test_bytes_hash_scope_and_selected_offering_cannot_be_substituted(inputs):
    scenario, binding, index = inputs
    with pytest.raises(ContractError, match="index bytes differ"):
        assess_image_fit(scenario, binding, INDEX_FILE.read_bytes() + b"\n", expect_digest=binding["scenario_digest"])
    binding["target_offer_id"] = "gcp-api"
    with pytest.raises(ContractError, match="component offering"):
        assess(scenario, binding, index)


def test_attestation_with_unknown_platform_is_not_a_runnable_target(inputs):
    scenario, binding, index = inputs
    index["manifests"][1]["platform"] = {"os": "unknown", "architecture": "unknown"}
    assert assess(scenario, binding, index)["platforms"][1]["status"] == "PLATFORM_MISSING"
    binding["platforms"].append("unknown/unknown")
    with pytest.raises(ContractError, match="required image platform"):
        assess(scenario, binding, index)
