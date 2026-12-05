from contextlib import nullcontext
from datetime import timedelta

from botocore.session import get_session
from botocore.stub import Stubber
import pytest

from sova.adapters.ai_text_routes import BedrockTextRoute
from sova.domain.ai_residency import AIEndpointFacts, DataPhase, LocationRule
from sova.domain.contracts import ContractError


MODEL = "amazon.nova-lite-v1:0"
TOKYO = f"arn:aws:bedrock:ap-northeast-1::foundation-model/{MODEL}"
SEOUL = f"arn:aws:bedrock:ap-northeast-2::foundation-model/{MODEL}"
PROFILE = "arn:aws:bedrock:ap-northeast-2:111122223333:inference-profile/apac.amazon.nova-lite-v1:0"


@pytest.mark.parametrize("mode", ["allowed", "drift", "region-denied", "expired", "truncated"])
def test_bedrock_uses_only_the_verified_model_and_complete_text(scope, now, mode):
    route = BedrockTextRoute(PROFILE, (TOKYO, SEOUL), 64)
    locations = ("ap-northeast-2",) if mode == "region-denied" else ("ap-northeast-1", "ap-northeast-2")
    facts = AIEndpointFacts(
        scope, "bedrock-chat", "deployment", "bedrock", ("chat",),
        tuple(LocationRule(p, locations if p is DataPhase.PROCESSING else ()) for p in DataPhase),
        now - timedelta(minutes=1), now + timedelta(minutes=1),
    )
    session = get_session()
    service = {
        name: session.create_client(name, region_name="ap-northeast-2",
                                    aws_access_key_id="testing", aws_secret_access_key="testing")
        for name in ("bedrock", "bedrock-runtime")
    }
    with Stubber(service["bedrock"]) as control, Stubber(service["bedrock-runtime"]) as runtime:
        requested = []

        def factory(name, region):
            assert region == "ap-northeast-2"
            requested.append(name)
            return nullcontext(service[name])

        if mode != "region-denied":
            control.add_response("get_inference_profile", {
                "inferenceProfileName": "qualification",
                "status": "ACTIVE", "type": "SYSTEM_DEFINED", "inferenceProfileId": "qualification",
                "inferenceProfileArn": PROFILE,
                "models": [{"modelArn": v} for v in ((SEOUL,) if mode == "drift" else (SEOUL, TOKYO))],
            }, {"inferenceProfileIdentifier": PROFILE})
        if mode in {"allowed", "truncated"}:
            runtime.add_response("converse", {
                "output": {"message": {"role": "assistant", "content": [{"text": "summary"}]}},
                "stopReason": "end_turn" if mode == "allowed" else "max_tokens",
                "usage": {"inputTokens": 3, "outputTokens": 5, "totalTokens": 8},
                "metrics": {"latencyMs": 3},
            }, {"modelId": PROFILE, "messages": [{"role": "user", "content": [{"text": "synthetic"}]}],
                "inferenceConfig": {"maxTokens": 64}})
        when = facts.valid_until if mode == "expired" else now
        if mode == "allowed":
            assert route.invoke(facts, "synthetic", client_factory=factory, clock=lambda: when) == "summary"
        else:
            with pytest.raises(ContractError):
                route.invoke(facts, "synthetic", client_factory=factory, clock=lambda: when)
        control.assert_no_pending_responses()
        runtime.assert_no_pending_responses()
        assert len(requested) == {"region-denied": 0, "drift": 1}.get(mode, 2)
