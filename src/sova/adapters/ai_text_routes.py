"""Bounded provider transports for the approved text-only AI gateway."""

import asyncio
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
from ipaddress import ip_address, ip_network
from pathlib import Path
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
_VERTEX_PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
_VERTEX_MODEL = re.compile(r"gemini-3(?:\.[0-9]+)?-(?:flash(?:-lite)?|pro)(?:-[0-9]{3})?")
_VERTEX_HOSTS = {"us": "aiplatform.us.rep.googleapis.com", "eu": "aiplatform.eu.rep.googleapis.com"}
_LOCAL_NETWORKS = tuple(map(ip_network, (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7",
)))


def _tokens(value, limit):
    if type(value) is not int or not 1 <= value <= limit:
        raise ContractError("AI output token count outside the approved limit")


def _text(value):
    if type(value) is not str or not value.strip() or len(value.encode()) > _BODY_LIMIT:
        raise ContractError("Bounded assistant text required")
    return value


def _openai_text(output, *, model, max_tokens):
    if output["model"] != model or type(output["choices"]) is not list or len(output["choices"]) != 1:
        raise ContractError("Text response does not match the approved model")
    choice = output["choices"][0]
    message = choice["message"]
    if (choice["finish_reason"] != "stop" or message["role"] != "assistant"
            or any(message.get(field) for field in ("tool_calls", "function_call", "refusal", "audio"))):
        raise ContractError("Model did not return complete assistant text")
    _tokens(output["usage"]["completion_tokens"], max_tokens)
    return _text(message["content"])


def _require_current(endpoint, clock):
    current = utc(clock())
    if not endpoint.observed_at <= current < endpoint.valid_until:
        raise ContractError("AI endpoint facts expired before provider dispatch")
    return current


def _registered_tls(ca_file, ca_sha256):
    ca = private_text(ca_file)
    if hashlib.sha256(ca.encode()).hexdigest() != ca_sha256:
        raise ContractError("Registered model CA digest mismatch")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_verify_locations(cadata=ca)
    return tls


async def _bounded_post(url, body, *, tls, token, seconds, transport=None, host=None, tls_name=None):
    import httpx

    headers = {"authorization": "Bearer " + token, "accept-encoding": "identity"}
    if host is not None:
        headers["host"] = host
    extensions = {"sni_hostname": tls_name} if tls_name is not None else None
    async with asyncio.timeout(seconds):
        async with httpx.AsyncClient(verify=tls, trust_env=False, follow_redirects=False, transport=transport,
                                     timeout=httpx.Timeout(4, read=10)) as client:
            async with client.stream("POST", url, headers=headers, json=body, extensions=extensions) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise ContractError("Registered model request refused")
                raw = bytearray()
                async for chunk in response.aiter_raw(chunk_size=4096):
                    raw.extend(chunk)
                    if len(raw) > _BODY_LIMIT:
                        raise ContractError("Model output exceeds response budget")
    return json_document(raw.decode(), _BODY_LIMIT)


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
    network_address: str | None = None

    provider = "vllm"

    def __post_init__(self):
        _tokens(self.max_tokens, 512)
        digest(self.ca_sha256)
        if type(self.origin) is not str or not re.fullmatch(r"[!-~]{1,512}", self.origin):
            raise ContractError("Registered local model HTTPS authority required")
        try:
            parts = urlsplit(self.origin)
            port = parts.port
        except ValueError:
            raise ContractError("Registered local model HTTPS authority required") from None
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.path or parts.query or parts.fragment
                or "%" in parts.hostname or (port is not None and not 1 <= port <= 65535)
                or not _MODEL.fullmatch(self.model)):
            raise ContractError("Registered local model HTTPS authority and model required")
        try:
            literal = ip_address(parts.hostname)
        except ValueError:
            literal = None
        selected = self.network_address
        if selected is None and literal is not None:
            selected = str(literal)
        elif selected is None and parts.hostname == "localhost":
            selected = "127.0.0.1"
        if type(selected) is not str or "%" in selected:
            raise ContractError("A registered private address is required for the model host")
        try:
            address = ip_address(selected)
        except ValueError:
            raise ContractError("A registered private address is required for the model host") from None
        if ((literal is not None and literal != address)
                or (parts.hostname == "localhost" and not address.is_loopback)
                or not any(address in network for network in _LOCAL_NETWORKS)):
            raise ContractError("Model address differs from its private network registration")
        object.__setattr__(self, "network_address", str(address))

    def invoke(self, endpoint, payload, *, clock):
        import httpx

        if endpoint.provider != self.provider:
            raise ContractError("Local model route does not match the approved provider")
        try:
            tls = _registered_tls(self.ca_file, self.ca_sha256)
            token = private_text(self.token_file, limit=4096).strip()
            if not re.fullmatch(r"[!-~]{32,4096}", token):
                raise ContractError("Scoped local model credential required")
            current = _require_current(endpoint, clock)
            budget = min(_LOCAL_RESPONSE_SECONDS, (endpoint.valid_until - current).total_seconds())
            parts = urlsplit(self.origin)
            address = self.network_address
            authority = f"[{address}]" if ":" in address else address
            if parts.port is not None:
                authority += f":{parts.port}"
            output = asyncio.run(_bounded_post(f"https://{authority}/v1/chat/completions", {
                "model": self.model, "stream": False, "n": 1, "max_tokens": self.max_tokens,
                "messages": [{"role": "user", "content": payload}],
            }, tls=tls, token=token, seconds=budget, host=parts.netloc, tls_name=parts.hostname))
            return _openai_text(output, model=self.model, max_tokens=self.max_tokens)
        except ContractError:
            raise
        except (ValueError, TypeError, OSError, KeyError, httpx.HTTPError):
            raise ContractError("Local model route unavailable or response unverified") from None


class LlamaCppTextRoute(VLLMTextRoute):
    """Apply the same bounded local serving protocol to a registered llama.cpp endpoint."""

    __slots__ = ()
    provider = "llama-cpp"


@dataclass(frozen=True, slots=True)
class VertexGeminiTextRoute:
    project_id: str
    jurisdiction: str
    model: str
    model_version: str
    ca_file: str
    ca_sha256: str
    token_file: str
    max_tokens: int

    def __post_init__(self):
        _tokens(self.max_tokens, 512)
        digest(self.ca_sha256)
        if (self.jurisdiction not in _VERTEX_HOSTS or not _VERTEX_PROJECT.fullmatch(self.project_id)
                or not _VERTEX_MODEL.fullmatch(self.model) or not _MODEL.fullmatch(self.model_version)
                or any(not Path(path).is_absolute() for path in (self.ca_file, self.token_file))):
            raise ContractError("Jurisdictional first-party Gemini text endpoint required")

    def invoke(self, endpoint, payload, *, clock, transport=None):
        import httpx

        processing = next(rule.locations for rule in endpoint.rules if rule.phase is DataPhase.PROCESSING)
        if endpoint.provider != "vertex-gemini" or set(processing) != {self.jurisdiction}:
            raise ContractError("Gemini processing must stay in the approved jurisdiction")
        try:
            credential = json_document(private_text(self.token_file, limit=8192), 8192)
            if (set(credential) != {"project_id", "jurisdiction", "access_token", "expires_at"}
                    or (credential["project_id"], credential["jurisdiction"]) != (self.project_id, self.jurisdiction)
                    or type(credential["access_token"]) is not str
                    or not re.fullmatch(r"[A-Za-z0-9._~+/-]{32,4096}={0,2}", credential["access_token"])):
                raise ContractError("Gemini credential scope invalid")
            expires = utc(datetime.fromisoformat(credential["expires_at"]))
            tls = _registered_tls(self.ca_file, self.ca_sha256)
            current = _require_current(endpoint, clock)
            if not timedelta(0) < expires - current <= timedelta(hours=1):
                raise ContractError("Current short-lived Gemini credential required")
            budget = min(_LOCAL_RESPONSE_SECONDS, (min(expires, endpoint.valid_until) - current).total_seconds())
            target = (f"https://{_VERTEX_HOSTS[self.jurisdiction]}/v1/projects/{self.project_id}"
                      f"/locations/{self.jurisdiction}/publishers/google/models/{self.model}:generateContent")
            response = asyncio.run(_bounded_post(target, {
                "contents": [{"role": "user", "parts": [{"text": payload}]}],
                "generationConfig": {"candidateCount": 1, "maxOutputTokens": self.max_tokens},
            }, tls=tls, token=credential["access_token"], seconds=budget, transport=transport))
            candidates = response["candidates"]
            if response["modelVersion"] != self.model_version or type(candidates) is not list or len(candidates) != 1:
                raise ContractError("Gemini returned a different model or candidate count")
            item = candidates[0]
            if item["finishReason"] != "STOP" or item["content"]["role"] != "model":
                raise ContractError("Gemini did not complete the registered text request")
            parts = item["content"]["parts"]
            if (type(parts) is not list or not parts or any(type(part) is not dict or set(part) != {"text"}
                                                           or type(part["text"]) is not str for part in parts)):
                raise ContractError("Gemini returned content outside the text contract")
            usage = response["usageMetadata"]
            count, thoughts = usage["candidatesTokenCount"], usage.get("thoughtsTokenCount", 0)
            _tokens(count, self.max_tokens)
            if type(thoughts) is not int or not 0 <= thoughts <= self.max_tokens - count:
                raise ContractError("Gemini response exceeds the approved output budget")
            return _text("".join(part["text"] for part in parts))
        except ContractError:
            raise
        except (ValueError, TypeError, OSError, KeyError, AttributeError, httpx.HTTPError):
            raise ContractError("Gemini route unavailable or response unverified") from None
