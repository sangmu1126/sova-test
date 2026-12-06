"""Operator entry point for a pinned Azure ARM resource observation."""

from datetime import datetime
import hashlib
from types import SimpleNamespace

from sova.adapters.azure_arm_inventory import ARM_SCOPE, AzureArmBinding, AzureArmInventory, AzureResourceKind
from sova.adapters.kubernetes.https import private_text
from sova.domain.contracts import ContractError, ResourceScope, canonical_json, digest
from sova.domain.json_documents import json_document


class _OperatorArmToken:
    def __init__(self, path):
        self.path = path

    def get_token(self, scope):
        data = json_document(private_text(self.path, limit=12288), 12288)
        if (type(data) is not dict or set(data) != {"scope", "token", "expires_on"}
                or data["scope"] != scope or scope != ARM_SCOPE):
            raise ContractError("Private, ARM-scoped operator credential required")
        return SimpleNamespace(token=data["token"], expires_on=data["expires_on"])


def collect_registered_azure(path, sha256, token_file):
    digest(sha256)

    def registration():
        data = json_document(private_text(path, limit=16384), 16384)
        if hashlib.sha256(canonical_json(data, limit=16384).encode()).hexdigest() != sha256:
            raise ContractError("Azure registration differs from the operator's pin")
        return data

    value = registration()
    fields = {"version", "scope", "subscription", "resource_group", "kind", "name", "region", "valid_until"}
    required = fields | {"account"} if type(value) is dict and value.get("kind") == AzureResourceKind.FOUNDRY_DEPLOYMENT else fields
    if (type(value) is not dict or set(value) != required
            or type(value["version"]) is not int or value["version"] != 1 or type(value["scope"]) is not dict
            or set(value["scope"]) != {"tenant_id", "application_id", "environment_id", "resource_id"}
            or type(value["valid_until"]) is not str):
        raise ContractError("Exact Azure registration version 1 required")
    bound = AzureArmBinding(ResourceScope(**value["scope"]), value["subscription"], value["resource_group"],
                            AzureResourceKind(value["kind"]), value["name"], value["region"],
                            datetime.fromisoformat(value["valid_until"]), account=value.get("account"))
    reader = AzureArmInventory(credential=_OperatorArmToken(token_file),
                              authorize=lambda actor, binding: actor == "local-operator" and binding == bound and registration() == value)
    return reader.collect("local-operator", bound)
