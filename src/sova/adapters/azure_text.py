"""Narrow Azure OpenAI text inference after fresh ARM deployment checks."""

import asyncio
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from time import monotonic

from sova.adapters.ai_text_routes import _bounded_post, _openai_text, _registered_tls, _require_current, _tokens
from sova.adapters.azure_arm_inventory import (
    ARM_SCOPE, OPENAI_SCOPE, AzureArmBinding, AzureArmInventory, AzureFileCredential, AzureResourceKind,
)
from sova.domain.ai_residency import DataPhase
from sova.domain.contracts import ContractError, digest


_GEOGRAPHY = {"koreacentral": "azure-korea", "koreasouth": "azure-korea",
              "japaneast": "azure-japan", "japanwest": "azure-japan"}


@dataclass(frozen=True, slots=True)
class AzureOpenAITextRoute:
    binding: AzureArmBinding
    model_descriptor_sha256: str
    response_model: str
    arm_token_file: str
    inference_token_file: str
    ca_file: str
    ca_sha256: str
    max_tokens: int

    def __post_init__(self):
        _tokens(self.max_tokens, 512)
        digest(self.ca_sha256)
        digest(self.model_descriptor_sha256)
        bound = self.binding
        if (not isinstance(bound, AzureArmBinding) or bound.kind is not AzureResourceKind.FOUNDRY_DEPLOYMENT
                or bound.region not in _GEOGRAPHY or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}[a-z0-9]", bound.account)
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", self.response_model)
                or self.arm_token_file == self.inference_token_file or any(not Path(value).is_absolute()
                    for value in (self.arm_token_file, self.inference_token_file, self.ca_file))):
            raise ContractError("A registered Azure geography and separate ARM and inference credentials are required")

    def invoke(self, endpoint, payload, *, clock, inventory_transport=None, inference_transport=None):
        import httpx

        started = monotonic()
        bound = self.binding
        expected_scope = (bound.scope.tenant_id, bound.scope.application_id, bound.scope.environment_id)
        requested_scope = (endpoint.scope.tenant_id, endpoint.scope.application_id, endpoint.scope.environment_id)
        processing = next(rule.locations for rule in endpoint.rules if rule.phase is DataPhase.PROCESSING)
        if (endpoint.provider != "azure-openai" or expected_scope != requested_scope
                or set(processing) != {_GEOGRAPHY[bound.region]}):
            raise ContractError("Azure model processing differs from the registered service geography")
        origin = f"https://{bound.account}.openai.azure.com"
        inventory = AzureArmInventory(
            credential=AzureFileCredential(self.arm_token_file, ARM_SCOPE),
            authorize=lambda actor, supplied: actor == endpoint.scope and supplied == bound,
            clock=clock, transport=inventory_transport,
        )
        try:
            observed = inventory.collect(endpoint.scope, bound)
            facts = observed["declarations"]
            if (facts["sku"] != "Standard" or facts["declared_processing_scope"] != "azure_geography"
                    or facts["model_descriptor_sha256"] != self.model_descriptor_sha256
                    or facts["openai_endpoint_sha256"] != hashlib.sha256(origin.encode()).hexdigest()
                    or facts["provisioned"] != "Succeeded" or facts["model_upgrade_policy"] != "NoAutoUpgrade"
                    or facts["local_key_disabled"] is not True or facts["public_network_access"] != "Disabled"):
                raise ContractError("Azure model inventory differs from the registered private deployment")
            credential = AzureFileCredential(self.inference_token_file, OPENAI_SCOPE).get_token(OPENAI_SCOPE)
            tls = _registered_tls(self.ca_file, self.ca_sha256)
            current = _require_current(endpoint, clock)
            token_lifetime = credential.expires_on - current.timestamp()
            budget = min(15 - (monotonic() - started), token_lifetime,
                         (endpoint.valid_until - current).total_seconds())
            if not 0 < token_lifetime <= 5400 or budget <= 0:
                raise ContractError("Current short-lived Azure inference credential required")
            response = asyncio.run(_bounded_post(origin + "/openai/v1/chat/completions", {
                "model": bound.name, "stream": False, "store": False, "n": 1,
                "max_completion_tokens": self.max_tokens, "messages": [{"role": "user", "content": payload}],
            }, tls=tls, token=credential.token, seconds=budget, transport=inference_transport))
            return _openai_text(response, model=self.response_model, max_tokens=self.max_tokens)
        except ContractError:
            raise
        except (ValueError, TypeError, OSError, KeyError, AttributeError, httpx.HTTPError):
            raise ContractError("Azure model route unavailable or response unverified") from None
