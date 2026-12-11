"""Azure contract tests use an in-process transport and synthetic credentials."""

from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
import hashlib
import json
from types import SimpleNamespace

import httpx
import pytest

from sova.adapters.azure_arm_inventory import (
    API_VERSION, ARM_SCOPE, BLOB_SERVICE_KIND, DIAGNOSTIC_API_VERSION, DIAGNOSTIC_KIND, FOUNDRY_ACCOUNT_KIND,
    AzureArmBinding, AzureArmInventory, AzureResourceKind,
)
from sova.domain.contracts import ContractError, ResourceScope, canonical_json

SUBSCRIPTION = "e7b524b1-a8e8-43c2-996b-f8f8c44728f5"
GROUP = "Sova-Read-Evidence"


@pytest.fixture
def azure_scope(now):
    def bind(kind):
        name = "sovaprobe1"
        arm = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}/providers/{kind}/{name}"
        return AzureArmBinding(ResourceScope("tenant", "app", "azure", arm), SUBSCRIPTION, GROUP, kind, name,
                               "eastus", now + timedelta(minutes=5))

    return bind


class Body(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


def reader(binding, now, *, properties=None, identity=None, mode=None, authorize=lambda *_: True):
    credentials, requests = [], []

    def get_token(scope):
        credentials.append(scope)
        return SimpleNamespace(token="s" * 32, expires_on=int(now.timestamp()) + 600)

    async def get(request):
        requests.append(request)
        assert request.method == "GET" and request.url.host == "management.azure.com"
        assert request.url.path == binding.resource_id
        assert list(request.url.params.multi_items()) == [("api-version", API_VERSION[binding.kind])]
        assert request.headers["authorization"] == "Bearer " + "s" * 32
        raw = {"id": binding.resource_id, "type": str(binding.kind), "location": "East US", "properties": properties or {}}
        if identity is not None:
            raw["identity"] = identity
        if mode == "other-resource":
            raw["id"] = raw["id"].replace(GROUP, "different-resource-group")
        if mode == "wrong-region":
            raw["location"] = "westus"
        if mode == "redirect":
            return httpx.Response(307, headers={"location": "https://unregistered.example/secret"})
        if mode == "oversize":
            return httpx.Response(200, stream=Body(b"0" * 262145))
        return httpx.Response(200, stream=Body(json.dumps(raw).encode()))

    return AzureArmInventory(credential=SimpleNamespace(get_token=get_token), authorize=authorize, clock=lambda: now,
                             transport=httpx.MockTransport(get)), credentials, requests


@pytest.mark.parametrize("kind", [kind for kind in AzureResourceKind if kind is not AzureResourceKind.FOUNDRY_DEPLOYMENT])
def test_projects_only_registered_azure_declarations(azure_scope, now, kind):
    binding = azure_scope(kind)
    properties = {"configuration": {"ingress": {"allowInsecure": False, "external": True},
                                    "secrets": [{"name": "private-credential", "value": "private-plaintext"}]},
                  "template": {"containers": [{"image": "registry.azurecr.io/app@sha256:" + "a" * 64}]},
                  "backup": {"backupRetentionDays": 10}, "authConfig": {"passwordAuth": "Disabled"},
                  "network": {"publicNetworkAccess": "Disabled"}, "supportsHttpsTrafficOnly": True,
                  "allowBlobPublicAccess": False, "allowSharedKeyAccess": False, "minimumTlsVersion": "TLS1_2",
                  "enableRbacAuthorization": True, "enablePurgeProtection": False,
                  "accessPolicies": [{"secret": "private-credential"}]}
    authority = []
    port, fetched, requests = reader(binding, now, properties=properties,
                                   authorize=lambda actor, subject: authority.append((actor, subject)))
    report = port.collect("auditor", binding)
    assert report["authorizes_execution"] is False and report["assurance"] == "provider_configuration"
    assert report["resource_id"] == binding.resource_id and report["location"] == "eastus"
    digest = report.pop("observation_sha256")
    assert digest == hashlib.sha256(canonical_json(report).encode()).hexdigest()
    assert len(fetched) == len(requests) == 1 and fetched == [ARM_SCOPE]
    assert authority == [("auditor", binding)] * 3
    assert all(value not in repr(report) for value in ("private-plaintext", "private-credential", "registry.azurecr.io"))
    if kind is AzureResourceKind.CONTAINER_APP:
        assert report["declarations"]["all_images_digest_pinned"] is True
        assert report["declarations"]["latest_revision_reported_ready"] is None
    elif kind is AzureResourceKind.POSTGRESQL:
        assert report["declarations"]["password_authentication"] == "Disabled"
        assert report["declarations"]["geo_redundant_backup"] is None
        assert report["declarations"]["encryption_key_type"] is None
        assert report["declarations"]["ha_state"] is None
    elif kind is AzureResourceKind.KEY_VAULT:
        assert report["declarations"]["data_plane_rbac"] is True
        assert report["declarations"]["purge_protection"] is False
        assert report["declarations"]["soft_delete"] is None
    elif kind is AzureResourceKind.KUBERNETES_CLUSTER:
        assert report["declarations"]["workload_controls_verified"] is False
        assert report["declarations"]["local_accounts_disabled"] is None
        assert report["declarations"]["observed_kubernetes_version"] is None
    elif kind is AzureResourceKind.VIRTUAL_MACHINE:
        assert report["declarations"]["guest_controls_verified"] is False
        assert report["declarations"]["os_type"] is None
        assert report["declarations"]["host_encryption_enabled"] is None
    else:
        assert report["declarations"]["public_blob_access"] is False
        assert report["declarations"]["network_default_action"] is None


@pytest.mark.parametrize(
    ("key_type", "geo_backup", "mode", "state", "primary", "secondary", "reported_ha"),
    [
        ("AzureKeyVault", "Enabled", "ZoneRedundant", "FailingOver", "Valid", "Invalid", "FailingOver"),
        ("AzureKeyVault", "Disabled", "SameZone", "Healthy", "Valid", None, "Healthy"),
        ("SystemManaged", "Enabled", "Disabled", "Healthy", None, None, None),
        ("unknown", "Enabled", "Disabled", "NotEnabled", None, None, "NotEnabled"),
    ],
)
def test_postgresql_observes_key_and_standby_states_without_proving_restore(
    azure_scope, now, key_type, geo_backup, mode, state, primary, secondary, reported_ha
):
    binding = azure_scope(AzureResourceKind.POSTGRESQL)
    properties = {
        "backup": {"backupRetentionDays": 10, "geoRedundantBackup": geo_backup, "private-data": "private-restore"},
        "highAvailability": {"mode": mode, "state": state, "standbyAvailabilityZone": "private-zone"},
        "dataEncryption": {
            "type": key_type,
            "primaryEncryptionKeyStatus": "Valid",
            "geoBackupEncryptionKeyStatus": "Invalid",
            "primaryKeyURI": "https://private-vault.vault.azure.net/keys/private-primary-key",
            "geoBackupKeyURI": "https://private-vault.vault.azure.net/keys/private-backup-key",
            "primaryUserAssignedIdentityId": "private-identity",
        },
    }
    port, _, requests = reader(binding, now, properties=properties)
    report = port.collect("auditor", binding)
    assert len(requests) == 1 and "private-" not in repr(report)
    declarations = report["declarations"]
    assert declarations["encryption_key_type"] == (None if key_type == "unknown" else key_type)
    assert declarations["primary_customer_key_state"] == primary
    assert declarations["geo_backup_customer_key_state"] == secondary
    assert declarations["ha_state"] == reported_ha
    assert declarations["backup_restore_verified"] is False
    assert declarations["encryption_controls_verified"] is False
    assert report["authorizes_execution"] is False


@pytest.mark.parametrize("explicit", (True, False))
def test_virtual_machine_facts_omit_guest_identity_and_credentials(azure_scope, now, explicit):
    binding = azure_scope(AzureResourceKind.VIRTUAL_MACHINE)
    properties = {
        "storageProfile": {"osDisk": {"osType": "Linux" if explicit else "Windows",
                                      "managedDisk": {"id": "private-disk-reference"}}},
        "osProfile": {"adminUsername": "private-username", "adminPassword": "private-password",
                      "linuxConfiguration": {"disablePasswordAuthentication": True, "provisionVMAgent": False,
                                             "ssh": {"publicKeys": [{"keyData": "private-ssh-identity"}]}}},
        "securityProfile": {"securityType": "TrustedLaunch" if explicit else "Standard",
                            "encryptionAtHost": True if explicit else "true",
                            "uefiSettings": {"secureBootEnabled": True, "vTpmEnabled": False}},
    }
    identity = {"type": "SystemAssigned, UserAssigned" if explicit else "surprise",
                "principalId": "private-principal", "tenantId": "private-tenant",
                "userAssignedIdentities": {"private-identity-path": {"clientId": "private-client"}}}
    port, _, requests = reader(binding, now, properties=properties, identity=identity)
    report = port.collect("auditor", binding)
    assert len(requests) == 1 and "private-" not in repr(report)
    assert report["declarations"] == {
        "os_type": "Linux" if explicit else "Windows",
        "security_type": "TrustedLaunch" if explicit else "Standard",
        "secure_boot_enabled": True if explicit else None,
        "virtual_tpm_enabled": False if explicit else None,
        "host_encryption_enabled": True if explicit else None,
        "managed_identity_type": "SystemAssigned, UserAssigned" if explicit else None,
        "linux_password_authentication_disabled": True if explicit else None,
        "linux_vm_agent_requested": False if explicit else None,
        "guest_controls_verified": False,
    }


@pytest.mark.parametrize("kind", [AzureResourceKind.KEY_VAULT, AzureResourceKind.KUBERNETES_CLUSTER])
@pytest.mark.parametrize("mode", ["current", "other-workspace", "wrong-parent", "disallowed-before-child", "malformed"])
def test_diagnostic_scope_and_redaction(azure_scope, now, mode, kind):
    workspace = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}/providers/Microsoft.OperationalInsights/workspaces/private-logs"
    binding = replace(azure_scope(kind), diagnostic_name="audit-export", diagnostic_workspace_id=workspace)
    paths = []
    authority = []

    def authorize(*_):
        authority.append(True)
        return not (mode == "disallowed-before-child" and len(authority) == 3)

    async def get(request):
        assert request.method == "GET" and request.url.host == "management.azure.com"
        paths.append((request.url.path, request.url.params["api-version"]))
        if request.url.path == binding.resource_id:
            return httpx.Response(200, stream=Body(json.dumps({"id": binding.resource_id, "type": str(binding.kind),
                "location": "East US", "properties": {"publicNetworkAccess": "Disabled", "enableSoftDelete": True,
                    "softDeleteRetentionInDays": 45, "enablePurgeProtection": True, "networkAcls": {
                        "defaultAction": "Deny", "bypass": "None", "ipRules": ["private-addresses"]}}}).encode()))
        assert request.url.path == binding.diagnostic_id
        returned_id = binding.diagnostic_id if mode != "wrong-parent" else binding.diagnostic_id.replace(binding.name, "different-vault")
        category = "AuditEvent" if kind is AzureResourceKind.KEY_VAULT else "kube-audit-admin"
        properties = {"workspaceId": workspace if mode != "other-workspace" else workspace + "-wrong",
                      "logs": [{"category": category, "enabled": "true" if mode == "malformed" else True}],
                      "storageAccountId": "private-archive"}
        return httpx.Response(200, stream=Body(json.dumps({"id": returned_id, "type": DIAGNOSTIC_KIND,
                                                          "properties": properties}).encode()))

    credential = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="s" * 32, expires_on=int(now.timestamp()) + 600))
    port = AzureArmInventory(credential=credential, authorize=authorize, clock=lambda: now, transport=httpx.MockTransport(get))
    primary = (binding.resource_id, API_VERSION[binding.kind])
    child = (binding.diagnostic_id, DIAGNOSTIC_API_VERSION)
    if mode in {"wrong-parent", "disallowed-before-child"}:
        with pytest.raises(ContractError):
            port.collect("auditor", binding)
        assert paths == ([primary] if mode == "disallowed-before-child" else [primary, child])
        return
    result = port.collect("auditor", binding)
    assert paths == [primary, child]
    enabled = None if mode == "malformed" else True
    if kind is AzureResourceKind.KEY_VAULT:
        assert result["declarations"]["soft_delete_retention_days"] == 45
        audit = {"audit_event_enabled": enabled}
    else:
        audit = {"kubernetes_audit_enabled": None if enabled is None else False,
                 "kubernetes_admin_audit_enabled": enabled}
    assert result["declarations"]["diagnostics"] == {
        "api_version": DIAGNOSTIC_API_VERSION,
        **audit,
        "workspace_matches_registration": mode != "other-workspace",
        "additional_destination_configured": True,
        "delivery_verified": False,
    }
    assert not result["authorizes_execution"]
    assert all(value not in repr(result) for value in ("private-logs", "private-archive", "private-addresses"))


def test_aks_reports_configuration_without_inferring_identity_or_firewall_enforcement(azure_scope, now):
    port, tokens, reqs = reader(azure_scope(AzureResourceKind.KUBERNETES_CLUSTER), now, properties={
        "currentKubernetesVersion": "1.32.6", "kubernetesVersion": "1.34",
        "publicNetworkAccess": "Disabled", "enableRBAC": True, "disableLocalAccounts": "true",
        "apiServerAccessProfile": {"enablePrivateCluster": True, "disableRunCommand": False, "subnetId": "private-network"},
        "aadProfile": {"managed": True, "enableAzureRBAC": True, "adminGroupObjectIDs": ["private-group"]},
        "oidcIssuerProfile": {"enabled": True, "issuerURL": "private-issuer"},
        "securityProfile": {"workloadIdentity": {"enabled": False}, "azureKeyVaultKms": {"enabled": True, "keyId": "private-key-id"}},
        "networkProfile": {"networkPolicy": "cilium", "networkDataplane": "cilium"},
    })
    report = port.collect("auditor", azure_scope(AzureResourceKind.KUBERNETES_CLUSTER))
    assert len(reqs) == len(tokens) == 1
    facts = report["declarations"]
    assert facts["observed_kubernetes_version"] == "1.32.6" and facts["public_network_access"] == "Disabled"
    assert facts["local_accounts_disabled"] is None and facts["api_server_run_command_disabled"] is False
    assert facts["api_server_private"] and facts["kubernetes_rbac"] and facts["azure_rbac"]
    assert facts["oidc_issuer_enabled"] and facts["workload_identity_enabled"] is False
    assert facts["network_policy"] == "cilium" and facts["key_vault_kms_enabled"]
    assert not facts["workload_controls_verified"] and not report["authorizes_execution"]
    assert all(value not in repr(report) for value in ("private-network", "private-group", "private-issuer", "private-key-id"))


@pytest.mark.parametrize("mode", ["other-resource", "wrong-region", "redirect", "oversize"])
def test_rejects_misdirected_or_unbounded_response_without_refetch(azure_scope, now, mode):
    binding = azure_scope(AzureResourceKind.STORAGE_ACCOUNT)
    port, _, requests = reader(binding, now, mode=mode)
    with pytest.raises(ContractError):
        port.collect("auditor", binding)
    assert len(requests) == 1


def test_rechecks_operator_authorization_before_request_and_publish(azure_scope, now):
    binding = azure_scope(AzureResourceKind.POSTGRESQL)
    for allowed in (0, 1, 2):
        approvals = iter([True] * allowed + [False])
        port, credentials, network = reader(binding, now, authorize=lambda *_: next(approvals))
        with pytest.raises(ContractError):
            port.collect("auditor", binding)
        assert len(credentials) == int(allowed > 0)
        assert len(network) == int(allowed > 1)
    with pytest.raises(ContractError):
        replace(binding, resource_group="../outside")
    port, credentials, network = reader(binding, now)
    with pytest.raises(ContractError, match="expired"):
        port.collect("auditor", replace(binding, valid_until=now))
    assert not credentials and not network


@pytest.fixture
def foundry(now):
    name, account = "consultation-v1", "sova-research"
    parent_id = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}/providers/{FOUNDRY_ACCOUNT_KIND}/{account}"
    scope = ResourceScope("tenant", "app", "azure", f"{parent_id}/deployments/{name}")
    return AzureArmBinding(scope, SUBSCRIPTION, GROUP, AzureResourceKind.FOUNDRY_DEPLOYMENT,
                           name, "eastus", now + timedelta(minutes=5), account=account)


def foundry_reader(binding, now, *, sku, mode=None, authorize=lambda *_: True):
    calls = []

    async def get(request):
        calls.append(request.url.path)
        assert request.method == "GET" and request.url.host == "management.azure.com"
        assert request.url.params["api-version"] == API_VERSION[binding.kind]
        if request.url.path == binding.account_id:
            parent = {"id": binding.account_id, "type": FOUNDRY_ACCOUNT_KIND, "kind": "AIServices",
                      "location": "westus" if mode == "other-region" else "eastus",
                      "properties": {"publicNetworkAccess": "Disabled", "disableLocalAuth": True,
                                     "endpoint": "https://private.example"}}
            return httpx.Response(200, stream=Body(json.dumps(parent).encode()))
        assert request.url.path == binding.resource_id
        row = {"id": binding.resource_id if mode != "other-deployment" else binding.resource_id + "-other",
               "type": str(binding.kind), "sku": {"name": sku},
               "properties": {"model": {"format": "OpenAI", "name": "gpt-test", "version": "2026-01-01"},
                              "provisioningState": "Succeeded"}}
        return httpx.Response(200, stream=Body(json.dumps(row).encode()))

    credential = SimpleNamespace(get_token=lambda _: SimpleNamespace(token="s" * 32, expires_on=int(now.timestamp()) + 60))
    return AzureArmInventory(credential=credential, authorize=authorize, clock=lambda: now,
                             transport=httpx.MockTransport(get)), calls


@pytest.mark.parametrize(("sku", "scope"), [("GlobalStandard", "global"), ("DataZoneStandard", "provider_data_zone"),
                                            ("Standard", "azure_geography"), ("Private-Tier", None)])
def test_foundry_sku_describes_scope_without_proving_data_residency(foundry, now, sku, scope):
    port, calls = foundry_reader(foundry, now, sku=sku)
    report = port.collect("auditor", foundry)
    assert calls == [foundry.account_id, foundry.resource_id]
    facts = report["declarations"]
    assert facts["declared_processing_scope"] == scope
    assert facts["local_key_disabled"] is True and facts["public_network_access"] == "Disabled"
    assert facts["inference_regions_verified"] is False and facts["data_retention_verified"] is False
    assert len(facts["model_descriptor_sha256"]) == 64 and report["authorizes_execution"] is False
    assert "private.example" not in repr(report)


@pytest.mark.parametrize(("mode", "count"), [("other-region", 1), ("other-deployment", 2), ("revoked", 1)])
def test_foundry_rejects_unbound_responses_and_rechecks_before_child(foundry, now, mode, count):
    decisions = iter([True, True, False] if mode == "revoked" else [True] * 5)
    port, calls = foundry_reader(foundry, now, sku="Standard", mode=mode, authorize=lambda *_: next(decisions))
    with pytest.raises(ContractError):
        port.collect("auditor", foundry)
    assert len(calls) == count


@pytest.mark.parametrize("mode", ["configured", "unknown", "inconsistent", "wrong-child", "wrong-region", "revoked"])
def test_blob_recovery_settings_are_read_only_and_resource_bound(azure_scope, now, mode):
    binding = replace(azure_scope(AzureResourceKind.STORAGE_ACCOUNT), inspect_blob_service=True)
    requests, decisions = [], []

    def authorize(*_):
        decisions.append(True)
        return mode != "revoked" or len(decisions) < 3

    async def get(request):
        assert request.method == "GET" and request.url.host == "management.azure.com"
        assert tuple(request.url.params.multi_items()) == (("api-version", API_VERSION[binding.kind]),)
        assert request.headers["authorization"] == "Bearer " + "s" * 32
        requests.append(request.url.path)
        if request.url.path == binding.resource_id:
            document = {"id": binding.resource_id, "type": str(binding.kind),
                        "location": "westus" if mode == "wrong-region" else "East US",
                        "properties": {"supportsHttpsTrafficOnly": True}}
        else:
            assert request.url.path == binding.blob_service_id
            properties = {
                "isVersioningEnabled": True, "deleteRetentionPolicy": {"enabled": True, "days": 30},
                "containerDeleteRetentionPolicy": {"enabled": False, "days": 15},
                "changeFeed": {"enabled": True, "retentionInDays": None},
                "restorePolicy": {"enabled": True, "days": 21},
            }
            if mode == "unknown":
                properties = {"isVersioningEnabled": "true", "changeFeed": {"enabled": True}}
            elif mode == "inconsistent":
                properties["restorePolicy"]["days"] = 30
                properties["containerDeleteRetentionPolicy"] = {"enabled": True, "days": True}
                properties["changeFeed"]["retentionInDays"] = 31
            properties["cors"] = {"corsRules": [{"allowedOrigins": ["https://private-origin.example"]}]}
            document = {"id": binding.blob_service_id.replace(binding.name, "otheraccount") if mode == "wrong-child"
                        else binding.blob_service_id, "type": BLOB_SERVICE_KIND, "properties": properties}
        return httpx.Response(200, stream=Body(json.dumps(document).encode()))

    credential = SimpleNamespace(get_token=lambda _: SimpleNamespace(token="s" * 32, expires_on=int(now.timestamp()) + 600))
    reader = AzureArmInventory(credential=credential, authorize=authorize, clock=lambda: now,
                               transport=httpx.MockTransport(get))
    if mode in {"wrong-child", "wrong-region", "revoked"}:
        with pytest.raises(ContractError):
            reader.collect("auditor", binding)
        assert requests == [binding.resource_id, binding.blob_service_id][:2 if mode == "wrong-child" else 1]
        return
    report = reader.collect("auditor", binding)
    assert requests == [binding.resource_id, binding.blob_service_id]
    assert len(decisions) == 4
    assert report["authorizes_execution"] is False
    assert "private-origin" not in repr(report)
    assert report["declarations"]["https_only"] is True
    facts = report["declarations"]["blob_service"]
    assert facts["restore_test_verified"] is False
    if mode == "configured":
        assert facts["versioning_enabled"] is True
        assert facts["blob_soft_delete_days"] == 30
        assert facts["container_soft_delete_enabled"] is False and facts["container_soft_delete_days"] is None
        assert facts["change_feed_retention_indefinite"] is True and facts["change_feed_retention_days"] is None
        assert facts["point_in_time_restore_days"] == 21
    else:
        assert facts["point_in_time_restore_days"] is None and facts["container_soft_delete_days"] is None
        assert facts["versioning_enabled"] is (True if mode == "inconsistent" else None)
        assert facts["change_feed_retention_indefinite"] is (False if mode == "inconsistent" else None)


@pytest.mark.parametrize(("kind", "inspect_blob"), [
    (AzureResourceKind.STORAGE_ACCOUNT, False), (AzureResourceKind.STORAGE_ACCOUNT, True),
    (AzureResourceKind.KEY_VAULT, False), (AzureResourceKind.KUBERNETES_CLUSTER, False),
])
def test_azure_cli_reads_only_the_pinned_private_registration(azure_scope, tmp_path, monkeypatch, capsys, kind, inspect_blob):
    from sova.interfaces.cli import main

    now = datetime.now(UTC)
    binding = replace(azure_scope(kind), valid_until=now + timedelta(minutes=2), inspect_blob_service=inspect_blob)
    if kind in {AzureResourceKind.KEY_VAULT, AzureResourceKind.KUBERNETES_CLUSTER}:
        workspace = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}/providers/Microsoft.OperationalInsights/workspaces/target-logs"
        binding = replace(binding, diagnostic_name="audit-export", diagnostic_workspace_id=workspace)
    doc = {"version": 1, **asdict(binding), "kind": str(binding.kind), "valid_until": binding.valid_until.isoformat()}
    del doc["account"]
    if not inspect_blob:
        del doc["inspect_blob_service"]
    diagnostic_name, diagnostic_workspace_id = doc.pop("diagnostic_name"), doc.pop("diagnostic_workspace_id")
    if diagnostic_name:
        doc["diagnostics"] = {"name": diagnostic_name, "workspace_resource_id": diagnostic_workspace_id}
    path, token = tmp_path / "azure.json", tmp_path / "arm-token.json"
    path.write_text(canonical_json(doc))
    token.write_text(json.dumps({"scope": ARM_SCOPE, "token": "s" * 32, "expires_on": int(now.timestamp()) + 60}))
    for private in (path, token):
        private.chmod(0o600)
    called = []

    async def response(_, actual, secret, _budget, _reauthorize):
        assert actual == binding and secret == "s" * 32
        called.append(actual)
        return {"id": binding.resource_id, "type": str(binding.kind), "location": binding.region, "properties": {}}, None, None

    monkeypatch.setattr(AzureArmInventory, "_get", response)
    pin = hashlib.sha256(path.read_bytes()).hexdigest()
    command = ["discover-azure-arm", "--registration", str(path), "--access-token-file", str(token)]
    assert main([*command, "--registration-sha256", pin]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["authorizes_execution"] is False
    assert main([*command, "--registration-sha256", "0" * 64]) != 0
    captured = capsys.readouterr()
    assert "invalid, expired or unreadable" in captured.err and called == [binding] and "s" * 32 not in captured.err


def test_optional_blob_inspection_is_a_typed_storage_account_setting(azure_scope):
    with pytest.raises(ContractError, match="Blob service inspection"):
        replace(azure_scope(AzureResourceKind.KEY_VAULT), inspect_blob_service=True)
    with pytest.raises(ContractError, match="Blob service inspection"):
        replace(azure_scope(AzureResourceKind.STORAGE_ACCOUNT), inspect_blob_service=1)
