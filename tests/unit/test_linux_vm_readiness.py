from datetime import UTC, datetime, timedelta
import json

import pytest

from sova.domain.contracts import ContractError
from sova.domain.environments import LINUX_VM_OCI, VM_READINESS
from sova.domain.plan_compiler import PlanRevision
from sova.service.directional_catalog import DirectionalCatalog
from sova.service.linux_vm_readiness import LinuxVmReadiness


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    now = datetime(2026, 12, 5, tzinfo=UTC)
    report = tmp_path / "observe.json"
    report.touch(mode=0o600)
    binding = {"environment_id": "vm", "profile_digest": "d" * 64, "image_id": "sha256:" + "a" * 64}
    doc = {**binding, "tenant_id": "tenant", "application_id": "orders",
           "compute_backend": LINUX_VM_OCI, "container_state": "running",
           "health_status": 200, "engine_health": "healthy", "runtime_healthy": True, "observed_at": now.isoformat(),
           "authorizes_execution": False}
    observer = LinuxVmReadiness({
        "observation_file": str(report), "url": "https://localhost:9443/healthz",
        "ca_file": str(tmp_path / "ca"), "client_cert_file": str(tmp_path / "cert"),
        "client_key_file": str(tmp_path / "key"),
    }, clock=lambda: now)
    seen = []
    monkeypatch.setattr(observer, "_probe", lambda: seen.append(True) or (200, "orders", binding["image_id"], "target"))
    return doc, report, observer, {**binding, "app_side": "target"}, now, seen


@pytest.mark.parametrize("field,value", [
    ("environment_id", "other"), ("application_id", "other"), ("profile_digest", "c" * 64),
    ("image_id", "sha256:" + "b" * 64), ("runtime_healthy", 1), ("authorizes_execution", True),
    ("container_state", "exited"), ("health_status", 503), ("engine_health", "unhealthy"),
])
def test_readiness_rejects_different_runtime_before_network(runtime, field, value):
    doc, report, observer, binding, _, seen = runtime
    report.write_text(json.dumps(doc | {field: value}))
    passed, evidence = observer.measure("tenant", "orders", binding)
    assert not passed and evidence["reason"] == "vm_observation_missing_invalid_or_stale"
    assert not seen


def test_readiness_checks_freshness_and_private_file_permissions(runtime):
    doc, report, observer, binding, now, seen = runtime
    report.write_text(json.dumps(doc))
    assert observer.measure("tenant", "orders", binding)[0]
    for time in (now + timedelta(seconds=1), now - timedelta(seconds=60)):
        report.write_text(json.dumps(doc | {"observed_at": time.isoformat()}))
        assert not observer.measure("tenant", "orders", binding)[0]
    report.write_text(json.dumps(doc))
    report.chmod(0o644)
    assert not observer.measure("tenant", "orders", binding)[0]
    assert len(seen) == 1


def test_private_edge_cannot_return_the_source_even_with_the_same_image(runtime, monkeypatch):
    doc, report, observer, binding, _, _ = runtime
    report.write_text(json.dumps(doc))
    monkeypatch.setattr(observer, "_probe", lambda: (200, "orders", binding["image_id"], "source"))
    passed, evidence = observer.measure("tenant", "orders", binding)
    assert not passed and evidence["reason"] == "private_edge_unavailable_or_mismatched"


@pytest.mark.parametrize("has_checks, configured, detail", [
    (True, False, "registered private readiness"),
    (False, True, "compiled readiness checks"),
])
def test_directional_worker_refuses_vm_gate_mismatches(has_checks, configured, detail):
    code = "a" * 64
    revision = PlanRevision(json.dumps({
        "tenant_id": "tenant", "service_id": "orders",
        "environments": {"source": "aws", "target": "vm"},
        "obligations": [{"kind": VM_READINESS}] if has_checks else [],
        "operations": [{"adapter": {"adapter_id": "pg", "adapter_digest": code}}],
    }))
    built = []
    direction = "tenant", "orders", "pg", "aws", "vm"
    catalog = DirectionalCatalog({direction: lambda *a: built.append(a)},
                                 expected_digest=code, measure=lambda: {"digest": code},
                                 vm_directions={direction} if configured else set())
    with pytest.raises(ContractError, match=detail):
        catalog.build("tenant", "orders", "pg", revision)
    assert not built
