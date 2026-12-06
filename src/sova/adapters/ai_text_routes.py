"""Bounded provider transports for the approved text-only AI gateway."""

import asyncio
from contextlib import closing
from dataclasses import dataclass
import hashlib
import re
import ssl
from urllib.parse import urlsplit

from sova.adapters.kubernetes.https import private_text
from sova.domain.ai_residency import DataPhase
from sova.domain.contracts import ContractError, digest, utc
from sova.domain.json_documents import json_document

_FOUNDATION = re.compile(r"arn:aws:bedrock:([a-z]{2}(?:-[a-z]+)+-[0-9]+)::foundation-model/([a-zA-Z0-9.:-]{1,128})")
_PROFILE = re.compile(r"arn:aws:bedrock:([a-z]{2}(?:-[a-z]+)+-[0-9]+):[0-9]{12}:(?:application-)?inference-profile/[a-zA-Z0-9.:-]{1,128}")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}")
_BODY_LIMIT = 65536
_LOCAL_RESPONSE_SECONDS = 15


def _tokens(value, limit):
    if type(value) is not int or not 1 <= value <= limit:
        raise ContractError("AI output token count outside the approved limit")


def _text(value):
    if type(value) is not str or not value.strip() or len(value.encode()) > _BODY_LIMIT:
        raise ContractError("Bounded assistant text required")
    return value


def _require_current(endpoint, clock):
    current = utc(clock())
    if not endpoint.observed_at <= current < endpoint.valid_until:
        raise ContractError("AI endpoint facts expired before provider dispatch")
    return current


@dataclass(frozen=True, slots=True)
class BedrockTextRoute:
    model_arn: str
    profile_models: tuple[str, ...]
    max_tokens: int

    def __post_init__(self):
        _tokens(self.max_tokens, 512)
        model = _FOUNDATION.fullmatch(self.model_arn)
        if model and not self.profile_models:
            return
        models = tuple(_FOUNDATION.fullmatch(arn) for arn in self.profile_models)
        if (not _PROFILE.fullmatch(self.model_arn) or not 1 <= len(models) <= 64
                or not all(models) or len({m[2] for m in models}) != 1
                or len(self.profile_models) != len(set(self.profile_models))):
            raise ContractError("Exact AWS regional model or approved inference profile required")

    def invoke(self, endpoint, payload, *, client_factory, clock):
        expected_models = self.profile_models or (self.model_arn,)
        regions = {_FOUNDATION.fullmatch(model)[1] for model in expected_models}
        processing = next(rule.locations for rule in endpoint.rules if rule.phase is DataPhase.PROCESSING)
        if endpoint.provider != "bedrock" or regions != set(processing):
            raise ContractError("Bedrock processing destinations differ from the approved facts")
        region = (_PROFILE if self.profile_models else _FOUNDATION).fullmatch(self.model_arn)[1]
        try:
            if self.profile_models:
                with client_factory("bedrock", region) as control:
                    profile = control.get_inference_profile(inferenceProfileIdentifier=self.model_arn)
                current = [model["modelArn"] for model in profile["models"]]
                if (profile["status"] != "ACTIVE" or profile["inferenceProfileArn"] != self.model_arn
                        or sorted(current) != sorted(expected_models)):
                    raise ContractError("Bedrock inference profile destinations changed")
            with client_factory("bedrock-runtime", region) as runtime:
                _require_current(endpoint, clock)
                response = runtime.converse(
                    modelId=self.model_arn, messages=[{"role": "user", "content": [{"text": payload}]}],
                    inferenceConfig={"maxTokens": self.max_tokens},
                )
            message = response["output"]["message"]
            if (response["stopReason"] != "end_turn" or message["role"] != "assistant"
                    or type(message["content"]) is not list or not message["content"]
                    or any(type(part) is not dict or set(part) != {"text"} for part in message["content"])):
                raise ContractError("Bedrock did not return complete assistant text")
            _tokens(response["usage"]["outputTokens"], self.max_tokens)
            return _text("".join(part["text"] for part in message["content"]))
        except ContractError:
            raise
        except Exception:
            raise ContractError("Bedrock route unavailable or response unverified") from None


def bedrock_client(service, region):
    from boto3 import Session
    from botocore.config import Config

    return closing(Session().client(service, region_name=region, verify=True, config=Config(
        connect_timeout=3, read_timeout=12, ignore_configured_endpoint_urls=True,
        proxies={}, retries={"total_max_attempts": 1, "mode": "standard"},
    )))


@dataclass(frozen=True, slots=True)
class VLLMTextRoute:
    origin: str
    model: str
    ca_file: str
    ca_sha256: str
    token_file: str
    max_tokens: int

    provider = "vllm"

    def __post_init__(self):
        _tokens(self.max_tokens, 512)
        digest(self.ca_sha256)
        parts = urlsplit(self.origin)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.path or parts.query or parts.fragment
                or not parts.netloc.isascii() or any(c.isspace() for c in self.origin)
                or not _MODEL.fullmatch(self.model)):
            raise ContractError("Registered local model HTTPS authority and model required")

    async def _request(self, payload, tls, token, seconds):
        import httpx

        async with asyncio.timeout(seconds):
            async with httpx.AsyncClient(verify=tls, trust_env=False, follow_redirects=False,
                                         timeout=httpx.Timeout(4, read=10)) as client:
                async with client.stream("POST", self.origin + "/v1/chat/completions",
                                         headers={"authorization": "Bearer " + token, "accept-encoding": "identity"},
                                         json={"model": self.model, "stream": False, "n": 1,
                                               "max_tokens": self.max_tokens,
                                               "messages": [{"role": "user", "content": payload}]}) as response:
                    if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                        raise ContractError("Registered local model request refused")
                    raw = bytearray()
                    async for chunk in response.aiter_raw(chunk_size=4096):
                        raw.extend(chunk)
                        if len(raw) > _BODY_LIMIT:
                            raise ContractError("Local model output exceeds response budget")
                    return raw

    def invoke(self, endpoint, payload, *, clock):
        import httpx

        if endpoint.provider != self.provider:
            raise ContractError("Local model route does not match the approved provider")
        try:
            ca = private_text(self.ca_file)
            if hashlib.sha256(ca.encode()).hexdigest() != self.ca_sha256:
                raise ContractError("Registered local model CA digest mismatch")
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_verify_locations(cadata=ca)
            token = private_text(self.token_file, limit=4096).strip()
            if not re.fullmatch(r"[!-~]{32,4096}", token):
                raise ContractError("Scoped local model credential required")
            current = _require_current(endpoint, clock)
            budget = min(_LOCAL_RESPONSE_SECONDS, (endpoint.valid_until - current).total_seconds())
            raw = asyncio.run(self._request(payload, tls, token, budget))
            output = json_document(raw.decode(), _BODY_LIMIT)
            if output["model"] != self.model or type(output["choices"]) is not list or len(output["choices"]) != 1:
                raise ContractError("Local response does not match the approved model")
            choice = output["choices"][0]
            message = choice["message"]
            if (choice["finish_reason"] != "stop" or message["role"] != "assistant"
                    or message.get("tool_calls") or message.get("function_call") or message.get("refusal")):
                raise ContractError("Local model did not return complete assistant text")
            _tokens(output["usage"]["completion_tokens"], self.max_tokens)
            return _text(message["content"])
        except ContractError:
            raise
        except (ValueError, TypeError, OSError, KeyError, httpx.HTTPError):
            raise ContractError("Local model route unavailable or response unverified") from None


class LlamaCppTextRoute(VLLMTextRoute):
    """Apply the same bounded local serving protocol to a registered llama.cpp endpoint."""

    __slots__ = ()
    provider = "llama-cpp"
