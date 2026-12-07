from datetime import timedelta

import pytest
from contract_world import build_world

from sova.domain.contracts import ContractError


def test_regenerate_fixture_evidence_after_login_preserves_registered_authority(now):
    original = build_world(now)
    old = original["sign"](original["snapshot"])
    after_readiness = now + timedelta(minutes=5)
    signing_authority = (original["signer"], original["trust"])
    fresh = build_world(after_readiness, contract=original["contract"], signing_authority=signing_authority)
    renewed = fresh["sign"](fresh["snapshot"])

    assert renewed.evidence.valid_until - after_readiness == old.evidence.valid_until - now
    assert fresh["trust"] is original["trust"]
    assert renewed.evidence.artifact_digest != old.evidence.artifact_digest
    original["trust"].require_authorized(renewed, after_readiness)
    with pytest.raises(ContractError, match="Evidence/key expired"):
        original["trust"].require_authorized(old, after_readiness)
