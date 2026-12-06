"""Read registered Azure resource declarations without retaining provider secrets."""

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
import hashlib
import re

from sova.domain.contracts import ContractError, ResourceScope, canonical_json, utc
from sova.domain.json_documents import json_document
from sova_security.contracts.authority import require_accept


class AzureResourceKind(StrEnum):
    CONTAINER_APP = "Microsoft.App/containerApps"
    POSTGRESQL = "Microsoft.DBforPostgreSQL/flexibleServers"
    STORAGE_ACCOUNT = "Microsoft.Storage/storageAccounts"


API_VERSION = {
    AzureResourceKind.CONTAINER_APP: "2025-07-01",
    AzureResourceKind.POSTGRESQL: "2024-08-01",
    AzureResourceKind.STORAGE_ACCOUNT: "2025-08-01",
}
_NAMES = {
    AzureResourceKind.CONTAINER_APP: r"[a-z][a-z0-9-]{0,30}[a-z0-9]|[a-z]",
    AzureResourceKind.POSTGRESQL: r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]",
    AzureResourceKind.STORAGE_ACCOUNT: r"[a-z0-9]{3,24}",
}
ARM_ORIGIN = "https://management.azure.com"
ARM_SCOPE = ARM_ORIGIN + "/.default"
_MAX_BODY = 262144


@dataclass(frozen=True, slots=True)
class AzureArmBinding:
    scope: ResourceScope
    subscription: str
    resource_group: str
    kind: AzureResourceKind
    name: str
    region: str
    valid_until: datetime

    def __post_init__(self):
        if (not isinstance(self.scope, ResourceScope) or not isinstance(self.kind, AzureResourceKind)
                or type(self.subscription) is not str
                or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", self.subscription)
                or self.subscription.replace("-", "") == "0" * 32
                or type(self.resource_group) is not str or not re.fullmatch(r"[A-Za-z0-9_.()-]{1,90}", self.resource_group)
                or self.resource_group.endswith(".")
                or type(self.name) is not str or not re.fullmatch(_NAMES[self.kind], self.name)
                or type(self.region) is not str or not re.fullmatch(r"[a-z][a-z0-9]{1,37}", self.region)):
            raise ContractError("An exact Azure ARM resource registration is required")
        if self.scope.resource_id != self.resource_id:
            raise ContractError("Azure scope resource ID must match its registered ARM path")
        object.__setattr__(self, "valid_until", utc(self.valid_until))

    @property
    def resource_id(self):
        return f"/subscriptions/{self.subscription}/resourceGroups/{self.resource_group}/providers/{self.kind}/{self.name}"


def _mapping(value):
    return value if type(value) is dict else {}


def _explicit_bool(value):
    return value if type(value) is bool else None


def _enum(value, *values):
    return value if type(value) is str and value in values else None


def _facts(kind, properties):
    if kind is AzureResourceKind.CONTAINER_APP:
        configuration = _mapping(properties.get("configuration"))
        ingress = _mapping(configuration.get("ingress"))
        containers = _mapping(properties.get("template")).get("containers")
        revisions = (properties.get("latestRevisionName"), properties.get("latestReadyRevisionName"))
        mode = _enum(configuration.get("activeRevisionsMode"), "Single", "Multiple")
        pinned = None
        if type(containers) is list and 1 <= len(containers) <= 64 and all(type(_mapping(c).get("image")) is str for c in containers):
            pinned = all(re.search(r"@sha256:[0-9a-f]{64}\Z", c["image"]) is not None for c in containers)
        return {
            "provisioned": properties.get("provisioningState") == "Succeeded" if "provisioningState" in properties else None,
            "latest_revision_reported_ready": revisions[0] == revisions[1] if all(type(r) is str and r for r in revisions) else None,
            "single_revision_mode": None if mode is None else mode == "Single",
            "external_ingress": _explicit_bool(ingress.get("external")),
            "plaintext_ingress_allowed": _explicit_bool(ingress.get("allowInsecure")),
            "all_images_digest_pinned": pinned,
        }
    if kind is AzureResourceKind.POSTGRESQL:
        backup = _mapping(properties.get("backup"))
        days = backup.get("backupRetentionDays")
        auth = _mapping(properties.get("authConfig"))
        network = _mapping(properties.get("network"))
        return {
            "public_network_access": _enum(network.get("publicNetworkAccess"), "Enabled", "Disabled"),
            "entra_authentication": _enum(auth.get("activeDirectoryAuth"), "Enabled", "Disabled"),
            "password_authentication": _enum(auth.get("passwordAuth"), "Enabled", "Disabled"),
            "backup_retention_days": days if type(days) is int and 7 <= days <= 35 else None,
            "geo_redundant_backup": _enum(backup.get("geoRedundantBackup"), "Enabled", "Disabled"),
            "ha_mode": _enum(_mapping(properties.get("highAvailability")).get("mode"), "Disabled", "SameZone", "ZoneRedundant"),
        }
    return {
        "public_network_access": _enum(properties.get("publicNetworkAccess"), "Enabled", "Disabled", "SecuredByPerimeter"),
        "https_only": _explicit_bool(properties.get("supportsHttpsTrafficOnly")),
        "public_blob_access": _explicit_bool(properties.get("allowBlobPublicAccess")),
        "shared_key_access": _explicit_bool(properties.get("allowSharedKeyAccess")),
        "minimum_tls": _enum(properties.get("minimumTlsVersion"), "TLS1_0", "TLS1_1", "TLS1_2"),
        "network_default_action": _enum(_mapping(properties.get("networkAcls")).get("defaultAction"), "Allow", "Deny"),
    }


class AzureArmInventory:
    def __init__(self, *, credential, authorize, clock=lambda: datetime.now(UTC), transport=None):
        if not callable(getattr(credential, "get_token", None)) or not callable(authorize) or not callable(clock):
            raise ContractError("Explicit Azure ARM credential and registration authority required")
        self.credential, self.authorize, self.clock = credential, authorize, clock
        self.transport = transport

    async def _get(self, binding, token, seconds):
        import httpx

        async with asyncio.timeout(seconds):
            async with httpx.AsyncClient(transport=self.transport, trust_env=False, follow_redirects=False,
                                         timeout=httpx.Timeout(4, read=5)) as client:
                async with client.stream("GET", ARM_ORIGIN + binding.resource_id,
                    params={"api-version": API_VERSION[binding.kind]},
                    headers={"authorization": "Bearer " + token, "accept": "application/json", "accept-encoding": "identity"}) as response:
                    if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                        raise ContractError("Registered Azure inventory request unavailable")
                    body = bytearray()
                    async for part in response.aiter_raw(chunk_size=8192):
                        body.extend(part)
                        if len(body) > _MAX_BODY:
                            raise ContractError("Azure inventory response exceeds its size limit")
        return json_document(body.decode(), _MAX_BODY)

    def collect(self, actor, binding):
        import httpx

        if not isinstance(binding, AzureArmBinding):
            raise ContractError("Typed Azure ARM registration required")
        require_accept(self.authorize, actor, binding)
        begun = utc(self.clock())
        if begun >= binding.valid_until:
            raise ContractError("Azure registration expired")
        try:
            token = self.credential.get_token(ARM_SCOPE)
        except Exception:
            raise ContractError("Azure ARM credential unavailable") from None
        require_accept(self.authorize, actor, binding)
        start = utc(self.clock())
        credential = getattr(token, "token", None)
        expires = getattr(token, "expires_on", None)
        if (type(credential) is not str or not re.fullmatch(r"[A-Za-z0-9_.~/+\-=]{32,8192}", credential)
                or type(expires) is not int or not begun <= start < binding.valid_until or expires <= start.timestamp()):
            raise ContractError("Current scoped Azure credential required")
        try:
            budget = min(12, expires - start.timestamp(), (binding.valid_until - start).total_seconds())
            response = asyncio.run(self._get(binding, credential, budget))
        except (httpx.HTTPError, OSError, UnicodeError):
            raise ContractError("Azure inventory could not be read within the authorized connection") from None
        require_accept(self.authorize, actor, binding)
        finish = utc(self.clock())
        if not start <= finish < binding.valid_until or finish.timestamp() >= expires:
            raise ContractError("Azure inventory authorization expired during collection")
        if (type(response) is not dict or type(response.get("id")) is not str
                or response["id"].casefold() != binding.resource_id.casefold() or type(response.get("type")) is not str
                or response["type"].casefold() != binding.kind.casefold() or type(response.get("location")) is not str
                or response["location"].replace(" ", "").casefold() != binding.region
                or type(response.get("properties")) is not dict):
            raise ContractError("Provider response does not match the registered Azure resource")
        result = {"version": 1, "source": "azure_arm", "api_version": API_VERSION[binding.kind],
                  "tenant_id": binding.scope.tenant_id, "application_id": binding.scope.application_id,
                  "environment_id": binding.scope.environment_id, "resource_id": binding.resource_id,
                  "resource_kind": str(binding.kind), "location": binding.region, "observed_at": finish.isoformat(),
                  "valid_until": min(binding.valid_until, finish + timedelta(minutes=10)).isoformat(),
                  "assurance": "provider_configuration", "authorizes_execution": False,
                  "declarations": _facts(binding.kind, response["properties"])}
        return result | {"observation_sha256": hashlib.sha256(canonical_json(result).encode()).hexdigest()}
