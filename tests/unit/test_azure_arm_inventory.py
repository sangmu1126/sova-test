"""Azure contract tests use an in-process transport and synthetic credentials."""

from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
import hashlib
import json
from types import SimpleNamespace

import httpx
import pytest

from sova.adapters.azure_arm_inventory import API_VERSION, ARM_SCOPE, AzureArmBinding, AzureArmInventory, AzureResourceKind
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


def reader(binding, now, *, properties=None, mode=None, authorize=lambda *_: True):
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


@pytest.mark.parametrize("kind", list(AzureResourceKind))
def test_projects_only_registered_azure_declarations(azure_scope, now, kind):
    binding = azure_scope(kind)
    properties = {"configuration": {"ingress": {"allowInsecure": False, "external": True},
                                    "secrets": [{"name": "private-credential", "value": "private-plaintext"}]},
                  "template": {"containers": [{"image": "registry.azurecr.io/app@sha256:" + "a" * 64}]},
                  "backup": {"backupRetentionDays": 10}, "authConfig": {"passwordAuth": "Disabled"},
                  "network": {"publicNetworkAccess": "Disabled"}, "supportsHttpsTrafficOnly": True,
                  "allowBlobPublicAccess": False, "allowSharedKeyAccess": False, "minimumTlsVersion": "TLS1_2"}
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
    else:
        assert report["declarations"]["public_blob_access"] is False
        assert report["declarations"]["network_default_action"] is None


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


def test_azure_cli_reads_only_the_pinned_private_registration(azure_scope, tmp_path, monkeypatch, capsys):
    from sova.interfaces.cli import main

    now = datetime.now(UTC)
    binding = replace(azure_scope(AzureResourceKind.STORAGE_ACCOUNT), valid_until=now + timedelta(minutes=2))
    doc = {"version": 1, **asdict(binding), "kind": str(binding.kind), "valid_until": binding.valid_until.isoformat()}
    path, token = tmp_path / "azure.json", tmp_path / "arm-token.json"
    path.write_text(canonical_json(doc))
    token.write_text(json.dumps({"scope": ARM_SCOPE, "token": "s" * 32, "expires_on": int(now.timestamp()) + 60}))
    for private in (path, token):
        private.chmod(0o600)
    called = []

    async def response(_, actual, secret, _budget):
        assert actual == binding and secret == "s" * 32
        called.append(actual)
        return {"id": binding.resource_id, "type": str(binding.kind), "location": binding.region, "properties": {}}

    monkeypatch.setattr(AzureArmInventory, "_get", response)
    pin = hashlib.sha256(path.read_bytes()).hexdigest()
    command = ["discover-azure-arm", "--registration", str(path), "--access-token-file", str(token)]
    assert main([*command, "--registration-sha256", pin]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["authorizes_execution"] is False
    assert main([*command, "--registration-sha256", "0" * 64]) != 0
    captured = capsys.readouterr()
    assert "invalid, expired or unreadable" in captured.err and called == [binding] and "s" * 32 not in captured.err
