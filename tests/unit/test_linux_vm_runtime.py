from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from sova.adapters.linux_vm_runtime import BACKEND, LinuxVmOciRuntime
from sova.domain.capability_catalog import EnvironmentProfile
from sova.domain.contracts import ContractError


@pytest.fixture
def registration():
    now = datetime(2026, 12, 5, tzinfo=UTC)
    profile = EnvironmentProfile(
        "test-vm", 1, "on_prem", BACKEND, "postgresql",
        "customer-owned", "app-private-bridge", "arm64", (("docker", "29.9.2"),),
    )
    document = {
        "version": 1, "tenant_id": "tenant", "application_id": "orders",
        "environment_id": "test-vm", "profile_digest": profile.fingerprint,
        "image_id": "sha256:" + "1" * 64, "network_id": "2" * 64,
        "daemon_id": "test-engine", "socket": "/run/docker.sock",
        "host_port": 8443, "container_port": 8080, "health_path": "/healthz",
        "config_volume": None, "expires_at": (now + timedelta(minutes=10)).isoformat(),
    }
    return document, profile, lambda: now


@pytest.mark.parametrize("changes", [
    {"socket": "ssh://elsewhere"}, {"image_id": "repo:latest"}, {"network_id": "shared"},
    {"health_path": "http://other"}, {"environment_id": "different-vm"},
    {"host_port": False}, {"config_volume": "/srv/../etc"}, {"profile_digest": "b" * 64},
])
def test_registration_refuses_implicit_or_mismatched_inputs(registration, changes):
    document, profile, clock = registration
    with pytest.raises(ContractError):
        LinuxVmOciRuntime(document | changes, profile, clock=clock)


def test_cannot_use_kubernetes_profile_even_with_matching_fingerprint(registration):
    document, profile, clock = registration
    profile = replace(profile, compute_backend="rke2-linux-vm")
    with pytest.raises(ContractError, match="Linux VM OCI profile"):
        LinuxVmOciRuntime(document | {"profile_digest": profile.fingerprint}, profile, clock=clock)


def test_renewal_keeps_ownership_but_change_does_not(registration):
    document, profile, clock = registration
    runtime = LinuxVmOciRuntime(document, profile, clock=clock)
    renewed = LinuxVmOciRuntime(
        document | {"expires_at": (clock() + timedelta(minutes=20)).isoformat()},
        profile, clock=clock,
    )
    updated = LinuxVmOciRuntime(document | {"host_port": 9443}, profile, clock=clock)
    assert runtime.name == renewed.name == updated.name
    assert runtime.labels == renewed.labels
    assert runtime.labels != updated.labels


def test_expiry_holds_before_runtime_contact(registration):
    document, profile, clock = registration
    runtime = LinuxVmOciRuntime(document, profile, clock=lambda: clock() + timedelta(hours=1))
    with pytest.raises(ContractError, match="expired"):
        runtime.prepare()


@pytest.mark.parametrize("alteration, expected", [
    ("wrong_version", "version differs"), ("wrong_owner", "application-owned"),
    ("masquerade", "application-owned"), ("unsafe_volume", "configuration volume"),
])
def test_engine_readback_rejects_mismatched_runtime_or_dependency(
    registration, monkeypatch, alteration, expected
):
    document, profile, clock = registration
    runtime = LinuxVmOciRuntime(document | {"config_volume": "owned-config"}, profile, clock=clock)
    network = {"Id": document["network_id"], "Driver": "bridge", "Scope": "local",
               "Internal": False, "EnableIPv6": False,
               "Name": "owned-net", "Options": {"com.docker.network.bridge.enable_ip_masquerade": "false"},
               "Labels": dict(runtime.labels)}
    info = {"ID": document["daemon_id"], "OSType": "linux", "Architecture": "aarch64",
            "ServerVersion": "29.9.2"}
    volume = {"Name": "owned-config", "Scope": "local", "Driver": "local",
              "Options": None, "Labels": dict(runtime.labels)}
    if alteration == "wrong_version":
        info["ServerVersion"] = "29.9.3"
    elif alteration == "wrong_owner":
        network["Labels"]["io.sova.application_id"] = "other"
    elif alteration == "masquerade":
        network["Options"]["com.docker.network.bridge.enable_ip_masquerade"] = "true"
    else:
        volume["Options"] = {"type": "none", "device": "/unrelated", "o": "bind"}

    def read(*args):
        return {"info": info, "network": network, "volume": volume}[args[0]]

    monkeypatch.setattr(runtime, "_document", read)
    with pytest.raises(ContractError, match=expected):
        runtime.inspect()
