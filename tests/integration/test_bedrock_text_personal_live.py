"""Opt-in one-request Bedrock smoke test through the hosted AI API."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path

from fastapi.testclient import TestClient
import psycopg
import pytest

from sova.adapters.ai_text_routes import bedrock_client
from sova.adapters.postgres_ai_dispatch import PostgresAIDispatch
from sova.domain.ai_residency import DataPhase
from sova.service.ai_text import HostedTextAI
from sova.service.api import create_app
from sova.service.control_plane import Principal, Role

pytestmark = [pytest.mark.postgres, pytest.mark.aws_live, pytest.mark.skipif(
    os.environ.get("SOVA_TEST_BEDROCK_ONE_SEND") != "1", reason="One-charge Bedrock smoke test is opt-in",
)]
REGION = "ap-northeast-2"
PROFILE_ID = "apac.amazon.nova-lite-v1:0"
DESTINATIONS = ("ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1",
                "ap-southeast-1", "ap-southeast-2")
MODELS = tuple(f"arn:aws:bedrock:{region}::foundation-model/amazon.nova-lite-v1:0"
               for region in DESTINATIONS)


def test_one_synthetic_sentence_via_typed_api_and_bedrock(postgres_database, tmp_path):
    from boto3 import Session

    expected_account = os.environ["SOVA_TEST_BEDROCK_EXPECTED_ACCOUNT"]
    marker = Path(os.environ["SOVA_TEST_BEDROCK_ATTEMPT_RECEIPT"])
    assert marker.is_absolute() and marker.parent.stat().st_mode & 0o077 == 0
    assert not marker.exists(), "The operator-approved inference attempt was already reserved"
    assert Session().client("sts", region_name=REGION).get_caller_identity()["Account"] == expected_account
    with bedrock_client("bedrock", REGION) as client:
        profile = client.get_inference_profile(inferenceProfileIdentifier=PROFILE_ID)
    assert profile["status"] == "ACTIVE"
    assert sorted(row["modelArn"] for row in profile["models"]) == sorted(MODELS)
    tenant, app, environment, endpoint = "personal-ai-smoke", "synthetic-app", "aws-seoul", "text"
    input_text = "Synthetic test: A blue notebook order is ready for pickup. Summarize this in one short English sentence."
    now = datetime.now(UTC)
    # Non-processing location facts in this fixture are synthetic test data,
    # not observations of Bedrock's storage, logging, replication or support.
    rules = {str(phase): list(DESTINATIONS) if phase is DataPhase.PROCESSING
             else ["synthetic-boundary-not-operationally-qualified"] for phase in DataPhase}
    config = {"daily_dispatch_limit": 1, "routes": [{
        "tenant_id": tenant, "application_id": app, "environment_id": environment,
        "endpoint_id": endpoint, "provider": "bedrock", "subjects": ["personal-smoke"],
        "purpose": "synthetic-summary",
        "policy": {"id": "synthetic-one-call", "revision": 1, "rules": rules,
                   "issued_at": now.isoformat(), "valid_until": (now + timedelta(minutes=2)).isoformat(),
                   "max_input_bytes": 256},
        "facts": {"rules": rules, "observed_at": now.isoformat(),
                  "valid_until": (now + timedelta(minutes=2)).isoformat(),
                  "evidence_sha256": "a" * 64, "deployment_sha256": "b" * 64},
        "transport": {"model_arn": profile["inferenceProfileArn"], "profile_models": list(MODELS),
                      "max_tokens": 64},
    }]}
    approved = tmp_path / "approved.json"
    approved.write_text(json.dumps(config))
    approved.chmod(0o600)
    sends = []

    @contextmanager
    def client_factory(service, region):
        with bedrock_client(service, region) as client:
            if service == "bedrock-runtime":
                original = client.converse

                def converse(**request):
                    assert request["inferenceConfig"] == {"maxTokens": 64}
                    assert request["messages"] == [{"role": "user", "content": [{"text": input_text}]}]
                    with os.fdopen(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                        json.dump({"attempt_reserved": True, "max_output_tokens": 64}, file)
                        file.flush()
                        os.fsync(file.fileno())
                    sends.append(True)
                    return original(**request)

                client.converse = converse
            yield client

    dsn, role = postgres_database
    ledger = PostgresAIDispatch(lambda: psycopg.connect(dsn, user=role))
    gateway = HostedTextAI(str(approved), reserve=ledger.reserve, clock=lambda: datetime.now(UTC),
                           client_factory=client_factory)
    principal = Principal("personal-smoke", tenant, frozenset({Role.AI_INVOKER}))
    api = create_app(None, lambda _: principal, ai_text=gateway)
    url = f"/v1/tenants/{tenant}/applications/{app}/environments/{environment}/ai/{endpoint}"
    with TestClient(api) as http:
        route = http.get(url).json()
        body = {"request_id": "bedrock-once", "text": input_text,
                **{k: route[k] for k in ("policy_digest", "deployment_revision")}}
        result = http.post(url, json=body)
        assert result.status_code == 200, result.json().get("error")
        response = result.json()
        assert "notebook" in response["response"].casefold()
        assert response["receipt"]["automatic_fallback"] is False
        assert http.post(url, json=body).status_code == 409
    assert len(sends) == 1
