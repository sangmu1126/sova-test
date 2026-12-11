"""Hosted fixed-purpose inference through the existing residency gate."""

from dataclasses import dataclass
from datetime import datetime
import hashlib
from pathlib import Path

from psycopg import Error as PostgresError

from sova.adapters.ai_text_routes import BedrockTextRoute, LlamaCppTextRoute, VLLMTextRoute, VertexGeminiTextRoute, bedrock_client
from sova.adapters.azure_arm_inventory import AzureArmBinding, AzureResourceKind
from sova.adapters.azure_text import AzureOpenAITextRoute
from sova.adapters.kubernetes.https import private_text
from sova.application.ai_gateway import AIGateway
from sova.domain.ai_residency import AIEndpointFacts, AIResidencyPolicy, DataClass, DataPhase, LocationRule
from sova.domain.contracts import ContractError, ResourceScope, canonical_json, digest, identifier, utc
from sova.domain.json_documents import json_document
from sova.service.control_plane import Forbidden, NotFound, Role


def _exact(value, fields):
    if type(value) is not dict or set(value) != set(fields.split()):
        raise ContractError("AI route fields do not match the schema")


def _rules(value):
    if type(value) is not dict or set(value) != {str(phase) for phase in DataPhase}:
        raise ContractError("Every AI data phase needs location facts")
    if any(type(locations) is not list for locations in value.values()):
        raise ContractError("Explicit AI locations must be lists")
    return tuple(LocationRule(phase, tuple(value[str(phase)])) for phase in DataPhase)


def _instant(value):
    return utc(datetime.fromisoformat(value))


@dataclass(frozen=True, slots=True)
class Binding:
    subjects: frozenset[str]
    purpose: str
    policy: AIResidencyPolicy
    endpoint: AIEndpointFacts
    transport: BedrockTextRoute | VLLMTextRoute | VertexGeminiTextRoute | AzureOpenAITextRoute


def _binding(raw):
    _exact(raw, "tenant_id application_id environment_id endpoint_id provider subjects purpose policy facts transport")
    _exact(raw["policy"], "id revision rules issued_at valid_until max_input_bytes")
    _exact(raw["facts"], "rules observed_at valid_until evidence_sha256 deployment_sha256")
    facts, policy, route = (raw[key] for key in ("facts", "policy", "transport"))
    digest(facts["evidence_sha256"])
    digest(facts["deployment_sha256"])
    endpoint_id, purpose = identifier(raw["endpoint_id"]), identifier(raw["purpose"])
    scope = ResourceScope(raw["tenant_id"], raw["application_id"], raw["environment_id"], endpoint_id)
    provider = raw["provider"]
    if provider == "bedrock":
        _exact(route, "model_arn profile_models max_tokens")
        if type(route["profile_models"]) is not list:
            raise ContractError("Expected registered Bedrock model list")
        transport = BedrockTextRoute(route["model_arn"], tuple(route["profile_models"]), route["max_tokens"])
    elif provider in ("vllm", "llama-cpp"):
        if type(route) is not dict:
            raise ContractError("Expected a local model transport registration")
        _exact({key: value for key, value in route.items() if key != "network_address"},
               "origin model ca_file ca_sha256 token_file max_tokens")
        if any(not Path(route[key]).is_absolute() for key in ("ca_file", "token_file")):
            raise ContractError("Use absolute credential references for the local model")
        local_route = VLLMTextRoute if provider == "vllm" else LlamaCppTextRoute
        transport = local_route(**route)
    elif provider == "vertex-gemini":
        _exact(route, "project_id jurisdiction model model_version ca_file ca_sha256 token_file max_tokens")
        transport = VertexGeminiTextRoute(**route)
    elif provider == "azure-openai":
        _exact(route, "arm model_descriptor_sha256 response_model arm_token_file inference_token_file ca_file ca_sha256 max_tokens")
        arm = route["arm"]
        _exact(arm, "resource_id subscription resource_group account name region")
        arm_scope = ResourceScope(scope.tenant_id, scope.application_id, scope.environment_id, arm["resource_id"])
        inventory = AzureArmBinding(arm_scope, arm["subscription"], arm["resource_group"], AzureResourceKind.FOUNDRY_DEPLOYMENT,
                                    arm["name"], arm["region"], _instant(facts["valid_until"]), account=arm["account"])
        transport = AzureOpenAITextRoute(binding=inventory, **{key: value for key, value in route.items() if key != "arm"})
    else:
        raise ContractError("Unsupported AI provider adapter")
    if type(raw["subjects"]) is not list or not 1 <= len(raw["subjects"]) <= 64:
        raise ContractError("Explicit bounded AI caller subjects required")
    subjects = frozenset(identifier(subject) for subject in raw["subjects"])
    deployment = hashlib.sha256(canonical_json(raw, limit=65536).encode()).hexdigest()
    return Binding(
        subjects, purpose,
        AIResidencyPolicy(scope, policy["id"], policy["revision"], DataClass.RESTRICTED,
                          (purpose,), (endpoint_id,), _rules(policy["rules"]),
                          _instant(policy["issued_at"]), _instant(policy["valid_until"]),
                          policy["max_input_bytes"]),
        AIEndpointFacts(scope, endpoint_id, deployment, provider, ("chat",), _rules(facts["rules"]),
                        _instant(facts["observed_at"]), _instant(facts["valid_until"])),
        transport,
    )


class HostedTextAI:
    def __init__(self, path, *, ledger, clock, client_factory=bedrock_client, gemini_transport=None,
                 azure_inventory_transport=None, azure_inference_transport=None):
        if not Path(path).is_absolute():
            raise ContractError("Private AI configuration needs an absolute path")
        self.path, self.ledger, self.clock, self.client_factory = path, ledger, clock, client_factory
        self.gemini_transport = gemini_transport
        self.azure_inventory_transport = azure_inventory_transport
        self.azure_inference_transport = azure_inference_transport

    def _binding(self, principal, scope):
        if (Role.AI_INVOKER not in principal.roles or principal.tenant_id != scope.tenant_id):
            raise Forbidden("AI inference requires the registered caller identity")
        try:
            doc = json_document(private_text(self.path), 65536)
            if type(doc) is not dict or set(doc) - {"dispatch_budget"} != {"daily_dispatch_limit", "routes"}:
                raise ContractError("AI configuration fields do not match the schema")
            limit, routes = doc["daily_dispatch_limit"], doc["routes"]
            if (type(limit) is not int or not 1 <= limit <= 10000
                    or type(routes) is not list or not 1 <= len(routes) <= 32):
                raise ContractError("Bounded AI routes and daily dispatch limit required")
            budget = doc.get("dispatch_budget", {"daily_output_tokens": limit * 512, "unresolved_requests": None})
            _exact(budget, "daily_output_tokens unresolved_requests")
            tokens, unresolved = budget["daily_output_tokens"], budget["unresolved_requests"]
            if (type(tokens) is not int or not 1 <= tokens <= limit * 512
                    or ("dispatch_budget" in doc and (type(unresolved) is not int or not 1 <= unresolved <= 64))):
                raise ContractError("Bounded AI output token and unsettled dispatch budgets required")
            bindings = tuple(_binding(route) for route in routes)
            if len({item.endpoint.scope for item in bindings}) != len(bindings):
                raise ContractError("Duplicate AI route registration")
        except (ValueError, TypeError, OverflowError, OSError):
            raise ContractError("AI route configuration invalid or unavailable") from None
        binding = next((item for item in bindings if item.endpoint.scope == scope), None)
        if binding is None or principal.subject not in binding.subjects:
            raise NotFound("AI route not available to this application and caller")
        return binding, (limit, tokens, unresolved)

    def describe(self, principal, scope):
        binding, _ = self._binding(principal, scope)
        return {"endpoint_id": binding.endpoint.endpoint_id, "policy_digest": binding.policy.fingerprint,
                "deployment_revision": binding.endpoint.deployment_revision, "purpose": binding.purpose,
                "valid_until": min(binding.policy.valid_until, binding.endpoint.valid_until).isoformat()}

    def receipt(self, principal, scope, request_id):
        if Role.AUDITOR not in principal.roles or principal.tenant_id != scope.tenant_id:
            raise Forbidden("AI receipt requires the tenant's auditor role")
        result = self.ledger.read_receipt(scope, request_id)
        if result is None:
            raise NotFound("No reservation in this AI endpoint scope")
        return result

    def complete(self, principal, scope, body):
        _exact(body, "request_id deployment_revision policy_digest text")
        binding, limits = self._binding(principal, scope)
        daily_limit, daily_token_limit, unresolved_limit = limits
        for key in ("deployment_revision", "policy_digest"):
            digest(body[key])

        def read_current():
            if self._binding(principal, scope) != (binding, limits):
                raise ContractError("Approved AI route changed during request")

        def authorize(actor, supplied_scope, action):
            if (actor, supplied_scope, action) != (principal, scope, "ai:invoke"):
                raise Forbidden("AI caller or scope changed")
            read_current()

        def invoke(endpoint, payload, *, request_id):
            self.ledger.reserve(scope, request_id=request_id, endpoint=endpoint, policy=binding.policy,
                daily_limit=daily_limit, output_tokens=binding.transport.max_tokens,
                daily_token_limit=daily_token_limit, unresolved_limit=unresolved_limit)

            def authorize_dispatch():
                read_current()
                current = utc(self.clock())
                if not binding.policy.issued_at <= current < binding.policy.valid_until:
                    raise ContractError("AI policy expired before send")
                return current

            if isinstance(binding.transport, BedrockTextRoute):
                return binding.transport.invoke(endpoint, payload, client_factory=self.client_factory,
                                                clock=authorize_dispatch)
            if isinstance(binding.transport, VertexGeminiTextRoute):
                return binding.transport.invoke(endpoint, payload, clock=authorize_dispatch, transport=self.gemini_transport)
            if isinstance(binding.transport, AzureOpenAITextRoute):
                return binding.transport.invoke(endpoint, payload, clock=authorize_dispatch,
                    inventory_transport=self.azure_inventory_transport, inference_transport=self.azure_inference_transport)
            return binding.transport.invoke(endpoint, payload, clock=authorize_dispatch)

        gateway = AIGateway(
            policy_provider=lambda *_: binding.policy, endpoint_provider=lambda *_: binding.endpoint,
            classify=lambda *_: DataClass.RESTRICTED, authorize=authorize,
            authenticate_policy=lambda policy: policy == binding.policy,
            authenticate_endpoint=lambda endpoint: endpoint == binding.endpoint,
            invoke=invoke, clock=self.clock,
        )
        result = gateway.complete(
            principal, scope=scope, request_id=body["request_id"], endpoint_id=scope.resource_id,
            expected_deployment=body["deployment_revision"], expected_policy_digest=body["policy_digest"],
            purpose=binding.purpose, capability="chat", payload=body["text"],
        )
        def check_delivery():
            read_current()
            returned = utc(self.clock())
            if not _instant(result["receipt"]["dispatched_at"]) <= returned < min(
                binding.policy.valid_until, binding.endpoint.valid_until
            ):
                raise ContractError("AI authorization expired before response delivery")

        check_delivery()
        try:
            validated = self.ledger.record_validated(
                scope, request_id=body["request_id"], endpoint=binding.endpoint, policy=binding.policy,
            )
        except (PostgresError, OSError):
            raise ContractError("AI response validation receipt unavailable") from None
        check_delivery()
        result["receipt"]["validated_at"] = validated.isoformat()
        return result
