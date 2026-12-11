"""Read registered Azure resource declarations without retaining provider secrets."""

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
import hashlib
import re
from types import SimpleNamespace

from sova.adapters.kubernetes.https import private_text
from sova.domain.contracts import ContractError, ResourceScope, canonical_json, utc
from sova.domain.json_documents import json_document
from sova_security.contracts.authority import require_accept


class AzureResourceKind(StrEnum):
    CONTAINER_APP = "Microsoft.App/containerApps"
    POSTGRESQL = "Microsoft.DBforPostgreSQL/flexibleServers"
    STORAGE_ACCOUNT = "Microsoft.Storage/storageAccounts"
    KEY_VAULT = "Microsoft.KeyVault/vaults"
    KUBERNETES_CLUSTER = "Microsoft.ContainerService/managedClusters"
    VIRTUAL_MACHINE = "Microsoft.Compute/virtualMachines"
    FOUNDRY_DEPLOYMENT = "Microsoft.CognitiveServices/accounts/deployments"


API_VERSION = {
    AzureResourceKind.CONTAINER_APP: "2025-07-01",
    AzureResourceKind.POSTGRESQL: "2024-08-01",
    AzureResourceKind.STORAGE_ACCOUNT: "2025-08-01",
    AzureResourceKind.KEY_VAULT: "2024-11-01",
    AzureResourceKind.KUBERNETES_CLUSTER: "2026-02-01",
    AzureResourceKind.VIRTUAL_MACHINE: "2025-04-01",
    AzureResourceKind.FOUNDRY_DEPLOYMENT: "2025-06-01",
}
_NAMES = {
    AzureResourceKind.CONTAINER_APP: r"[a-z][a-z0-9-]{0,30}[a-z0-9]|[a-z]",
    AzureResourceKind.POSTGRESQL: r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]",
    AzureResourceKind.STORAGE_ACCOUNT: r"[a-z0-9]{3,24}",
    AzureResourceKind.KEY_VAULT: r"(?![a-z0-9-]*--)[a-z][a-z0-9-]{1,22}[a-z0-9]",
    AzureResourceKind.KUBERNETES_CLUSTER: r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?",
    AzureResourceKind.VIRTUAL_MACHINE: r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?",
    AzureResourceKind.FOUNDRY_DEPLOYMENT: r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]|[A-Za-z0-9]",
}
FOUNDRY_ACCOUNT_KIND = "Microsoft.CognitiveServices/accounts"
BLOB_SERVICE_KIND = "Microsoft.Storage/storageAccounts/blobServices"
DIAGNOSTIC_KIND = "Microsoft.Insights/diagnosticSettings"
DIAGNOSTIC_API_VERSION = "2021-05-01-preview"
DIAGNOSTIC_RESOURCES = {AzureResourceKind.KEY_VAULT, AzureResourceKind.KUBERNETES_CLUSTER}
_SUBSCRIPTION_ID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_WORKSPACE_ID = (rf"/subscriptions/{_SUBSCRIPTION_ID}/resourceGroups/[A-Za-z0-9_.()-]{{1,90}}"
                 r"/providers/Microsoft\.OperationalInsights/workspaces/[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]")
_FOUNDRY_PROCESSING = {
    "GlobalStandard": "global", "GlobalProvisionedManaged": "global", "GlobalBatch": "global",
    "DataZoneStandard": "provider_data_zone", "DataZoneProvisionedManaged": "provider_data_zone",
    "DataZoneBatch": "provider_data_zone", "Standard": "azure_geography",
    "ProvisionedManaged": "azure_geography",
}
ARM_ORIGIN = "https://management.azure.com"
ARM_SCOPE = ARM_ORIGIN + "/.default"
OPENAI_SCOPE = "https://cognitiveservices.azure.com/.default"
_MAX_BODY = 262144


class AzureFileCredential:
    def __init__(self, path, required_scope):
        if required_scope not in (ARM_SCOPE, OPENAI_SCOPE):
            raise ContractError("Explicit Azure credential audience required")
        self.path, self.required_scope = path, required_scope

    def get_token(self, scope):
        data = json_document(private_text(self.path, limit=12288), 12288)
        if (type(data) is not dict or set(data) != {"scope", "token", "expires_on"}
                or data["scope"] != scope or scope != self.required_scope
                or type(data["expires_on"]) is not int or type(data["token"]) is not str
                or not re.fullmatch(r"[A-Za-z0-9_.~/+\-=]{32,8192}", data["token"])):
            raise ContractError("Private Azure credential scope or format rejected")
        return SimpleNamespace(token=data["token"], expires_on=data["expires_on"])


@dataclass(frozen=True, slots=True)
class AzureArmBinding:
    scope: ResourceScope
    subscription: str
    resource_group: str
    kind: AzureResourceKind
    name: str
    region: str
    valid_until: datetime
    account: str | None = None
    diagnostic_name: str | None = None
    diagnostic_workspace_id: str | None = None
    inspect_blob_service: bool = False

    def __post_init__(self):
        if (not isinstance(self.scope, ResourceScope) or not isinstance(self.kind, AzureResourceKind)
                or type(self.subscription) is not str
                or not re.fullmatch(_SUBSCRIPTION_ID, self.subscription)
                or self.subscription.replace("-", "") == "0" * 32
                or type(self.resource_group) is not str or not re.fullmatch(r"[A-Za-z0-9_.()-]{1,90}", self.resource_group)
                or self.resource_group.endswith(".")
                or type(self.name) is not str or not re.fullmatch(_NAMES[self.kind], self.name)
                or type(self.region) is not str or not re.fullmatch(r"[a-z][a-z0-9]{1,37}", self.region)):
            raise ContractError("An exact Azure ARM resource registration is required")
        if self.kind is AzureResourceKind.FOUNDRY_DEPLOYMENT:
            if type(self.account) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]", self.account):
                raise ContractError("An exact Foundry parent account is required")
        elif self.account is not None:
            raise ContractError("An account name is allowed only for a Foundry deployment")
        if self.diagnostic_name is not None or self.diagnostic_workspace_id is not None:
            if (self.kind not in DIAGNOSTIC_RESOURCES
                    or type(self.diagnostic_name) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", self.diagnostic_name)
                    or type(self.diagnostic_workspace_id) is not str or not re.fullmatch(_WORKSPACE_ID, self.diagnostic_workspace_id, re.I)
                    or self.diagnostic_workspace_id.split("/")[2].lower() != self.subscription):
                raise ContractError("Azure diagnostics require an explicit name and same-subscription workspace")
        if (type(self.inspect_blob_service) is not bool
                or (self.inspect_blob_service and self.kind is not AzureResourceKind.STORAGE_ACCOUNT)):
            raise ContractError("Blob service inspection is available only for a registered Storage Account")
        if self.scope.resource_id != self.resource_id:
            raise ContractError("Azure scope resource ID must match its registered ARM path")
        object.__setattr__(self, "valid_until", utc(self.valid_until))

    @property
    def resource_id(self):
        if self.kind is AzureResourceKind.FOUNDRY_DEPLOYMENT:
            return f"{self.account_id}/deployments/{self.name}"
        return f"/subscriptions/{self.subscription}/resourceGroups/{self.resource_group}/providers/{self.kind}/{self.name}"

    @property
    def account_id(self):
        return f"/subscriptions/{self.subscription}/resourceGroups/{self.resource_group}/providers/{FOUNDRY_ACCOUNT_KIND}/{self.account}"

    @property
    def diagnostic_id(self):
        return f"{self.resource_id}/providers/{DIAGNOSTIC_KIND}/{self.diagnostic_name}"

    @property
    def blob_service_id(self):
        return f"{self.resource_id}/blobServices/default"


def _mapping(value):
    return value if type(value) is dict else {}


def _explicit_bool(value):
    return value if type(value) is bool else None


def _enum(value, *values):
    return value if type(value) is str and value in values else None


def _resource_properties(document, *, identity, kind, region=None):
    if (type(document) is not dict or type(document.get("id")) is not str
            or document["id"].casefold() != identity.casefold() or type(document.get("type")) is not str
            or document["type"].casefold() != kind.casefold() or type(document.get("properties")) is not dict):
        raise ContractError("Provider response does not match the registered Azure resource")
    location = document.get("location")
    if region is not None and (type(location) is not str or location.replace(" ", "").casefold() != region):
        raise ContractError("Provider location does not match the registered Azure region")
    return document["properties"]


def _foundry_facts(deployment, properties, account):
    model = _mapping(properties.get("model"))
    identity = {name: model.get(name) for name in ("format", "name", "version")}
    identified = all(type(value) is str and re.fullmatch(r"[A-Za-z0-9._:/-]{1,120}", value)
                     for value in identity.values())
    sku = _enum(_mapping(deployment.get("sku")).get("name"), *_FOUNDRY_PROCESSING)
    endpoint = account.get("endpoint")
    endpoint_hash = None
    if type(endpoint) is str and re.fullmatch(r"https://[a-z0-9-]{2,64}\.openai\.azure\.com/?", endpoint, re.I):
        endpoint_hash = hashlib.sha256(endpoint.lower().removesuffix("/").encode()).hexdigest()
    return {
        "sku": sku,
        "declared_processing_scope": _FOUNDRY_PROCESSING.get(sku),
        "model_descriptor_sha256": hashlib.sha256(canonical_json(identity).encode()).hexdigest() if identified else None,
        "openai_endpoint_sha256": endpoint_hash,
        "model_upgrade_policy": _enum(properties.get("versionUpgradeOption"), "NoAutoUpgrade",
                                      "OnceNewDefaultVersionAvailable", "OnceCurrentVersionExpired"),
        "provisioned": _enum(properties.get("provisioningState"), "Succeeded", "Failed", "Canceled"),
        "public_network_access": _enum(account.get("publicNetworkAccess"), "Enabled", "Disabled"),
        "local_key_disabled": _explicit_bool(account.get("disableLocalAuth")),
        "inference_regions_verified": False,
        "data_retention_verified": False,
    }


def _aks_facts(properties):
    access = _mapping(properties.get("apiServerAccessProfile"))
    identity = _mapping(properties.get("aadProfile"))
    security = _mapping(properties.get("securityProfile"))
    network = _mapping(properties.get("networkProfile"))
    version = properties.get("currentKubernetesVersion")
    return {
        "observed_kubernetes_version": version if type(version) is str and re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,4}", version) else None,
        "public_network_access": _enum(properties.get("publicNetworkAccess"), "Enabled", "Disabled"),
        "api_server_private": _explicit_bool(access.get("enablePrivateCluster")),
        "api_server_run_command_disabled": _explicit_bool(access.get("disableRunCommand")),
        "local_accounts_disabled": _explicit_bool(properties.get("disableLocalAccounts")),
        "kubernetes_rbac": _explicit_bool(properties.get("enableRBAC")),
        "managed_entra": _explicit_bool(identity.get("managed")),
        "azure_rbac": _explicit_bool(identity.get("enableAzureRBAC")),
        "oidc_issuer_enabled": _explicit_bool(_mapping(properties.get("oidcIssuerProfile")).get("enabled")),
        "workload_identity_enabled": _explicit_bool(_mapping(security.get("workloadIdentity")).get("enabled")),
        "key_vault_kms_enabled": _explicit_bool(_mapping(security.get("azureKeyVaultKms")).get("enabled")),
        "network_policy": _enum(network.get("networkPolicy"), "none", "calico", "azure", "cilium"),
        "network_data_plane": _enum(network.get("networkDataplane"), "azure", "cilium"),
        "workload_controls_verified": False,
    }


def _vm_facts(properties, identity):
    security = _mapping(properties.get("securityProfile"))
    security_type = _enum(security.get("securityType"), "Standard", "TrustedLaunch", "ConfidentialVM")
    uefi = _mapping(security.get("uefiSettings")) if security_type in ("TrustedLaunch", "ConfidentialVM") else {}
    os_disk = _mapping(_mapping(properties.get("storageProfile")).get("osDisk"))
    os_type = _enum(os_disk.get("osType"), "Linux", "Windows")
    os_profile = _mapping(properties.get("osProfile"))
    linux = _mapping(os_profile.get("linuxConfiguration")) if os_type == "Linux" else {}
    identity_type = _enum(_mapping(identity).get("type"), "None", "SystemAssigned", "UserAssigned",
                          "SystemAssigned, UserAssigned")
    return {
        "os_type": os_type,
        "security_type": security_type,
        "secure_boot_enabled": _explicit_bool(uefi.get("secureBootEnabled")),
        "virtual_tpm_enabled": _explicit_bool(uefi.get("vTpmEnabled")),
        "host_encryption_enabled": _explicit_bool(security.get("encryptionAtHost")),
        "managed_identity_type": identity_type,
        "linux_password_authentication_disabled": _explicit_bool(linux.get("disablePasswordAuthentication")),
        "linux_vm_agent_requested": _explicit_bool(linux.get("provisionVMAgent")),
        "guest_controls_verified": False,
    }


def _postgresql_facts(properties):
    backup = _mapping(properties.get("backup"))
    days = backup.get("backupRetentionDays")
    geo_backup = _enum(backup.get("geoRedundantBackup"), "Enabled", "Disabled")
    auth = _mapping(properties.get("authConfig"))
    network = _mapping(properties.get("network"))
    availability = _mapping(properties.get("highAvailability"))
    ha_mode = _enum(availability.get("mode"), "Disabled", "SameZone", "ZoneRedundant")
    availability_state = availability.get("state")
    ha_state = None
    if ha_mode in ("SameZone", "ZoneRedundant"):
        ha_state = _enum(availability_state, "CreatingStandby", "ReplicatingData", "FailingOver",
                         "Healthy", "RemovingStandby")
    elif ha_mode == "Disabled":
        ha_state = _enum(availability_state, "NotEnabled")

    encryption = _mapping(properties.get("dataEncryption"))
    key_type = _enum(encryption.get("type"), "SystemManaged", "AzureKeyVault")
    primary_key_state = geo_backup_key_state = None
    if key_type == "AzureKeyVault":
        primary_key_state = _enum(encryption.get("primaryEncryptionKeyStatus"), "Valid", "Invalid")
        if geo_backup == "Enabled":
            geo_backup_key_state = _enum(encryption.get("geoBackupEncryptionKeyStatus"), "Valid", "Invalid")
    return {
        "public_network_access": _enum(network.get("publicNetworkAccess"), "Enabled", "Disabled"),
        "entra_authentication": _enum(auth.get("activeDirectoryAuth"), "Enabled", "Disabled"),
        "password_authentication": _enum(auth.get("passwordAuth"), "Enabled", "Disabled"),
        "backup_retention_days": days if type(days) is int and 7 <= days <= 35 else None,
        "geo_redundant_backup": geo_backup,
        "ha_mode": ha_mode,
        "ha_state": ha_state,
        "encryption_key_type": key_type,
        "primary_customer_key_state": primary_key_state,
        "geo_backup_customer_key_state": geo_backup_key_state,
        "backup_restore_verified": False,
        "encryption_controls_verified": False,
    }


def _facts(kind, properties, *, identity=None):
    if kind is AzureResourceKind.KUBERNETES_CLUSTER:
        return _aks_facts(properties)
    if kind is AzureResourceKind.VIRTUAL_MACHINE:
        return _vm_facts(properties, identity)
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
        return _postgresql_facts(properties)
    if kind is AzureResourceKind.KEY_VAULT:
        days = properties.get("softDeleteRetentionInDays")
        network = _mapping(properties.get("networkAcls"))
        return {
            "data_plane_rbac": _explicit_bool(properties.get("enableRbacAuthorization")),
            "public_network_access": _enum(properties.get("publicNetworkAccess"), "Enabled", "Disabled", "SecuredByPerimeter"),
            "network_default_action": _enum(network.get("defaultAction"), "Allow", "Deny"),
            "trusted_service_bypass": _enum(network.get("bypass"), "AzureServices", "None"),
            "soft_delete": _explicit_bool(properties.get("enableSoftDelete")),
            "purge_protection": _explicit_bool(properties.get("enablePurgeProtection")),
            "soft_delete_retention_days": days if type(days) is int and 7 <= days <= 90 else None,
        }
    return {
        "public_network_access": _enum(properties.get("publicNetworkAccess"), "Enabled", "Disabled", "SecuredByPerimeter"),
        "https_only": _explicit_bool(properties.get("supportsHttpsTrafficOnly")),
        "public_blob_access": _explicit_bool(properties.get("allowBlobPublicAccess")),
        "shared_key_access": _explicit_bool(properties.get("allowSharedKeyAccess")),
        "minimum_tls": _enum(properties.get("minimumTlsVersion"), "TLS1_0", "TLS1_1", "TLS1_2"),
        "network_default_action": _enum(_mapping(properties.get("networkAcls")).get("defaultAction"), "Allow", "Deny"),
    }


def _diagnostic_facts(properties, binding):
    logs = properties.get("logs")
    enabled = None
    if type(logs) is list and len(logs) <= 64 and all(
        type(item) is dict and type(item.get("enabled")) is bool
        and any(type(item.get(key)) is str and item[key] for key in ("category", "categoryGroup")) for item in logs
    ):
        enabled = [item for item in logs if item["enabled"]]
    if binding.kind is AzureResourceKind.KUBERNETES_CLUSTER:
        categories = {"kubernetes_audit_enabled": "kube-audit", "kubernetes_admin_audit_enabled": "kube-audit-admin"}
        if enabled is None:
            declarations = dict.fromkeys(categories)
        else:
            explicit = {item.get("category") for item in enabled if type(item.get("category")) is str}
            grouped = any(item.get("categoryGroup") in ("allLogs", "audit") for item in enabled)
            declarations = {key: True if category in explicit else None if grouped else False
                            for key, category in categories.items()}
    else:
        declarations = {"audit_event_enabled": (any(item.get("category") == "AuditEvent"
                         or item.get("categoryGroup") in ("audit", "allLogs") for item in enabled)
                        if enabled is not None else None)}
    workspace = properties.get("workspaceId")
    return {
        "api_version": DIAGNOSTIC_API_VERSION,
        **declarations,
        "workspace_matches_registration": (workspace.casefold() == binding.diagnostic_workspace_id.casefold()
                                           if type(workspace) is str else None),
        "additional_destination_configured": any(bool(properties.get(key)) for key in (
            "storageAccountId", "eventHubAuthorizationRuleId", "serviceBusRuleId", "marketplacePartnerId")),
        "delivery_verified": False,
    }


def _blob_service_facts(properties):
    def policy(key, field="days", maximum=365):
        value = _mapping(properties.get(key))
        enabled = _explicit_bool(value.get("enabled"))
        days = value.get(field)
        return enabled, days if enabled and type(days) is int and 1 <= days <= maximum else None

    blob, blob_days = policy("deleteRetentionPolicy")
    container, container_days = policy("containerDeleteRetentionPolicy")
    feed, feed_days = policy("changeFeed", "retentionInDays", 146000)
    retention = _mapping(properties.get("changeFeed"))
    indefinite = feed is True and "retentionInDays" in retention and retention["retentionInDays"] is None
    restore, restore_days = policy("restorePolicy")
    return {
        "api_version": API_VERSION[AzureResourceKind.STORAGE_ACCOUNT],
        "versioning_enabled": _explicit_bool(properties.get("isVersioningEnabled")),
        "blob_soft_delete_enabled": blob,
        "blob_soft_delete_days": blob_days,
        "container_soft_delete_enabled": container,
        "container_soft_delete_days": container_days,
        "change_feed_enabled": feed,
        "change_feed_retention_days": feed_days,
        "change_feed_retention_indefinite": True if indefinite else False if feed_days is not None else None,
        "point_in_time_restore_enabled": restore,
        "point_in_time_restore_days": (restore_days if restore_days is not None and blob_days is not None
                                       and restore_days < blob_days else None),
        "restore_test_verified": False,
    }


class AzureArmInventory:
    def __init__(self, *, credential, authorize, clock=lambda: datetime.now(UTC), transport=None):
        if not callable(getattr(credential, "get_token", None)) or not callable(authorize) or not callable(clock):
            raise ContractError("Explicit Azure ARM credential and registration authority required")
        self.credential, self.authorize, self.clock = credential, authorize, clock
        self.transport = transport

    async def _get(self, binding, token, seconds, reauthorize):
        import httpx

        async def get(client, path, version=API_VERSION[binding.kind]):
            async with client.stream("GET", ARM_ORIGIN + path,
                params={"api-version": version},
                headers={"authorization": "Bearer " + token, "accept": "application/json", "accept-encoding": "identity"}) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise ContractError("Registered Azure inventory request unavailable")
                body = bytearray()
                async for part in response.aiter_raw(chunk_size=8192):
                    body.extend(part)
                    if len(body) > _MAX_BODY:
                        raise ContractError("Azure inventory response exceeds its size limit")
            return json_document(body.decode(), _MAX_BODY)

        async with asyncio.timeout(seconds):
            async with httpx.AsyncClient(transport=self.transport, trust_env=False, follow_redirects=False,
                                         timeout=httpx.Timeout(4, read=5)) as client:
                account = None
                if binding.kind is AzureResourceKind.FOUNDRY_DEPLOYMENT:
                    parent = await get(client, binding.account_id)
                    account = _resource_properties(parent, identity=binding.account_id,
                                                   kind=FOUNDRY_ACCOUNT_KIND, region=binding.region)
                    if _enum(parent.get("kind"), "AIServices", "OpenAI") is None:
                        raise ContractError("Registered parent is not a Foundry model account")
                    reauthorize()
                response = await get(client, binding.resource_id)
                child_properties = None
                if binding.diagnostic_name is not None or binding.inspect_blob_service:
                    _resource_properties(response, identity=binding.resource_id, kind=binding.kind, region=binding.region)
                    reauthorize()
                    identity, kind, version = (
                        (binding.blob_service_id, BLOB_SERVICE_KIND, API_VERSION[binding.kind])
                        if binding.inspect_blob_service else
                        (binding.diagnostic_id, DIAGNOSTIC_KIND, DIAGNOSTIC_API_VERSION)
                    )
                    settings = await get(client, identity, version)
                    child_properties = _resource_properties(settings, identity=identity, kind=kind)
                return response, account, child_properties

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

        def reauthorize():
            require_accept(self.authorize, actor, binding)
            now = utc(self.clock())
            if not start <= now < binding.valid_until or now.timestamp() >= expires:
                raise ContractError("Azure inventory authorization expired during collection")
            return now

        try:
            budget = min(12, expires - start.timestamp(), (binding.valid_until - start).total_seconds())
            response, account, child = asyncio.run(self._get(binding, credential, budget, reauthorize))
        except (httpx.HTTPError, OSError, UnicodeError):
            raise ContractError("Azure inventory could not be read within the authorized connection") from None
        finish = reauthorize()
        properties = _resource_properties(response, identity=binding.resource_id, kind=binding.kind,
                                          region=None if account is not None else binding.region)
        result = {"version": 1, "source": "azure_arm", "api_version": API_VERSION[binding.kind],
                  "tenant_id": binding.scope.tenant_id, "application_id": binding.scope.application_id,
                  "environment_id": binding.scope.environment_id, "resource_id": binding.resource_id,
                  "resource_kind": str(binding.kind), "location": binding.region, "observed_at": finish.isoformat(),
                  "valid_until": min(binding.valid_until, finish + timedelta(minutes=10)).isoformat(),
                  "assurance": "provider_configuration", "authorizes_execution": False,
                  "declarations": _foundry_facts(response, properties, account) if account is not None
                  else _facts(binding.kind, properties, identity=response.get("identity"))}
        if child is not None:
            if binding.inspect_blob_service:
                result["declarations"]["blob_service"] = _blob_service_facts(child)
            else:
                result["declarations"]["diagnostics"] = _diagnostic_facts(child, binding)
        return result | {"observation_sha256": hashlib.sha256(canonical_json(result).encode()).hexdigest()}
