"""Operator lifecycle guards; these are local tests, not AWS recovery evidence."""
import base64
from datetime import UTC, datetime, timedelta
import hashlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

INFRA = Path(__file__).resolve().parents[2] / "infra/personal-journey"


@pytest.fixture
def module(monkeypatch):
    monkeypatch.syspath_prepend(str(INFRA))
    return importlib.import_module("environment_lifecycle")


@pytest.fixture
def config(tmp_path):
    return {"version": 1, "run_id": "b0be270e62", "account": "265233844540",
            "source_instance": "i-04946f0e0c0548c3b", "vm": "sova-rke2-target",
            "python": sys.executable, "inputs": str(tmp_path / "old-inputs"),
            "proxy_image": str(tmp_path / "image"), "proxy_scan": str(tmp_path / "image/scan.json"),
            "workspace": str(tmp_path / "workspace"), "trivy": str(tmp_path / "trivy"),
            "trivy_sha256": "a" * 64, "security_source": str(tmp_path / "security/src")}


class Backend:
    def __init__(self, fail=None):
        self.calls, self.fail, self.source = [], fail, "stopped"
        self.workload_writes = 0

    def effect(self, name):
        self.calls.append(name)
        if name == self.fail:
            raise RuntimeError("sensitive sentinel: should never be logged")

    def preflight(self, *_):
        self.effect("preflight")
        return {"source_state": self.source, "input_generation": 4, "entry_generation": 3}

    def inspect(self):
        return {"source_state": self.source}

    def renew_inputs(self, *_):
        self.effect("inputs")

    def unlock_volume(self, *_):
        self.effect("volume")

    def renew_source(self, *_):
        self.source = "running"
        self.effect("source")

    def renew_target(self, *_):
        self.effect("target")

    def network(self, mode, *_):
        self.effect(mode)

    def connect(self, *_):
        self.effect("TLS")
        return "connections"

    def renew_entry(self, *_):
        self.effect("entry")
        return "entry"

    def verify_entry(self, *_):
        self.effect("verify")
        return {"verified": True}

    def verify_source(self):
        self.effect("verify_scope")

    def assert_idle(self):
        self.effect("idle")

    def stop_source(self):
        self.effect("stop")
        self.source = "stopped"

    def remove_ingress(self, *_):
        self.effect("remove_ingress")

    def stop_bridges(self, *_):
        self.effect("stop_bridges")


def test_default_plan_requires_no_provider_and_admits_no_migration(module, config):
    value = module.plan(config, 2)
    assert value["cloud_mutations_performed"] is False
    assert value["cold_restore_supported"] is False
    assert value["storage_costs_remain"] is True
    assert value["platform_API_IdP_worker_started"] is False


@pytest.mark.parametrize("hours", [0, 9, -1, 1.5, True])
def test_invalid_window_has_no_provider_call(module, config, hours):
    backend = Backend()
    with pytest.raises(module.Refused):
        module.Lifecycle(config, backend).up(hours)
    assert backend.calls == []


def test_ready_requires_every_observation_and_repeat_up_has_no_effect(module, config):
    backend = Backend()
    driver = module.Lifecycle(config, backend)
    state = driver.up(2)
    assert state["state"] == "READY" and state["generation"] == 5
    assert state["entry_generation"] == 4  # independent from DB/app generation
    assert all(s["status"] == "CONFIRMED" for s in state["steps"])
    assert backend.workload_writes == 0
    calls = list(backend.calls)
    with pytest.raises(module.Refused, match="never replay"):
        driver.up(2)
    assert backend.calls == calls
    assert driver.down()["state"] == "DOWN"
    assert backend.source == "stopped"
    assert driver.up(2)["state"] == "READY"


@pytest.mark.parametrize("failure", ["source", "target", "prepare", "apply", "TLS", "entry", "verify"])
def test_lost_or_failed_effect_stops_compute_and_never_replays(module, config, failure):
    backend = Backend(failure)
    driver = module.Lifecycle(config, backend)
    with pytest.raises(RuntimeError):
        driver.up(2)
    state = module.read_private(driver.active)
    assert state["state"] == "NEEDS_RECONCILIATION"
    assert state["compute_start_attempted"] and state["source_stopped_after_failure"]
    assert state["steps"][-1]["status"] == "RUNNING"
    assert "sensitive sentinel" not in driver.active.read_text()
    calls = list(backend.calls)
    with pytest.raises(module.Refused):
        driver.up(2)
    assert backend.calls == calls
    assert backend.source == "stopped"


def test_pki_failure_does_not_start_compute(module, config):
    backend = Backend("inputs")
    driver = module.Lifecycle(config, backend)
    with pytest.raises(RuntimeError):
        driver.up(2)
    assert "source" not in backend.calls and "stop" not in backend.calls


def test_existing_running_source_is_not_interfered_with(module, config):
    backend = Backend()
    backend.source = "running"
    with pytest.raises(module.Refused, match="another session"):
        module.Lifecycle(config, backend).up(2)
    assert backend.calls == ["preflight"]


def test_false_verification_never_becomes_ready(module, config):
    backend = Backend()
    backend.verify_entry = lambda *_: {"verified": False}
    driver = module.Lifecycle(config, backend)
    with pytest.raises(module.Refused):
        driver.up(2)
    assert module.read_private(driver.active)["state"] == "NEEDS_RECONCILIATION"


def test_stop_failure_is_not_recorded_as_down(module, config):
    backend = Backend()
    driver = module.Lifecycle(config, backend)
    driver.up(2)
    backend.fail = "stop"
    with pytest.raises(RuntimeError):
        driver.down()
    assert module.read_private(driver.active)["state"] != "DOWN"


def test_cleanup_failure_still_stops_compute_and_is_not_hidden(module, config):
    backend = Backend()
    driver = module.Lifecycle(config, backend)
    driver.up(2)
    backend.fail = "remove_ingress"
    with pytest.raises(module.Refused, match="Source stopped"):
        driver.down()
    assert backend.source == "stopped"
    assert module.read_private(driver.active)["state"] == "NEEDS_RECONCILIATION"


def test_scope_refusal_prevents_stop(module, config):
    backend = Backend("verify_scope")
    with pytest.raises(RuntimeError):
        module.Lifecycle(config, backend).down()
    assert backend.calls == ["verify_scope"]


def test_changed_journal_scope_cannot_stop_or_start_other_resources(module, config):
    backend = Backend()
    driver = module.Lifecycle(config, backend)
    state = driver.up(2)
    state["account"] = "other"
    state["state"] = "DOWN"
    module.atomic_json(driver.active, state)
    calls = list(backend.calls)
    with pytest.raises(module.Refused, match="scope"):
        driver.up(2)
    assert backend.calls == calls
    with pytest.raises(module.Refused, match="scope"):
        driver.down()
    assert backend.calls == calls + ["verify_scope", "idle"]


def test_competing_process_cannot_acquire_local_operation_lock(module, config):
    with module.exclusive(config["workspace"]):
        code = "import sys;sys.path.insert(0,sys.argv[1]);from environment_lifecycle import exclusive;\nwith exclusive(sys.argv[2]):pass"
        result = subprocess.run([sys.executable, "-c", code, str(INFRA), config["workspace"]], capture_output=True)
    assert result.returncode != 0 and b"Another environment operation" in result.stderr


def test_private_config_rejects_symlinks_public_mode_and_other_account(module, config, tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    assert module.load_config(path)["run_id"] == module.RUN
    symlink = tmp_path / "linked"
    symlink.symlink_to(path)
    with pytest.raises(module.Refused, match="Symlink"):
        module.load_config(symlink)
    path.chmod(0o644)
    with pytest.raises(module.Refused, match="mode"):
        module.load_config(path)
    path.chmod(0o600)
    config["account"] = "other"
    path.write_text(json.dumps(config))
    with pytest.raises(module.Refused, match="scope"):
        module.load_config(path)


def test_operator_close_can_be_reopened_but_early_expiry_cannot(module):
    endpoint = importlib.import_module("wireguard_endpoint")
    now = datetime.now(UTC)
    state = {"run_id": module.RUN, "side": "target", "applied": False, "private_key_persistent": False,
             "public_key": base64.b64encode(bytes(range(32))).decode(),
             "expires_at": (now + timedelta(hours=1)).isoformat(), "removed_at": now.isoformat()}
    with pytest.raises(ValueError):
        endpoint.expired_archive_suffix(state, "target", now)
    state["removal_reason"] = "operator_stop"
    assert endpoint.expired_archive_suffix(state, "target", now).startswith("-expired-")
    state["applied"] = True
    with pytest.raises(ValueError):
        endpoint.expired_archive_suffix(state, "target", now)


def test_retained_key_is_decoded_without_key_regeneration(module):
    restore = importlib.import_module("restore_volume")
    value = bytes(range(64))
    assert restore.decode_key(base64.b64encode(value)) == value
    assert restore.decode_key(value.hex().encode()) == value
    with pytest.raises(module.Refused):
        restore.decode_key(b"missing-key")


def test_pid_reuse_is_refused_before_signal(module, config, monkeypatch, tmp_path):
    backend_module = importlib.import_module("environment_backend")
    backend = object.__new__(backend_module.Backend)
    directory = tmp_path / "run"
    module.private_directory(directory / "connections")
    module.atomic_json(directory / "connections/processes.json", {"processes": [
        {"pid": 12345, "started": "old time", "command_sha256": hashlib.sha256(b"old command").hexdigest()}]})
    monkeypatch.setattr(backend_module.subprocess, "run", lambda *_a, **_k: SimpleNamespace(returncode=0, stdout=b"ssh new process"))
    monkeypatch.setattr(backend, "command", lambda *_a: b"new time")
    monkeypatch.setattr(os, "kill", lambda *_: pytest.fail("Reused PID must never be signalled"))
    with pytest.raises(module.Refused, match="PID reused"):
        backend.stop_bridges(directory)


def test_control_count_fallback_requires_one_ready_pod(module, monkeypatch):
    backend_module = importlib.import_module("environment_backend")
    backend = object.__new__(backend_module.Backend)
    pod = {"metadata": {"name": "orders-db-123", "uid": "test-db-pod"}, "status": {
        "containerStatuses": [{"name": "postgres", "ready": True}],
    }}
    pods = [pod, {"metadata": {**pod["metadata"], "deletionTimestamp": "ending"}, "status": pod["status"]}]

    def kube(*args):
        if "exec" in args:
            raise module.Refused("streaming unavailable")
        assert f"sova.run={module.RUN},sova.role=db" in args
        return json.dumps({"items": pods}).encode()

    def guest(*args):
        assert args[3:8] == (module.MACHINE, module.NAMESPACE, "orders-db-123", "test-db-pod", module.RUN)
        assert args[8].startswith("BEGIN READ ONLY;")
        return b"0|0|0\n"

    monkeypatch.setattr(backend, "kube", kube)
    monkeypatch.setattr(backend, "guest", guest)
    assert backend.control_counts() == "0|0|0"
    pods.append(pod)
    with pytest.raises(module.Refused, match="uniquely"):
        backend.control_counts()


def test_plan_cli_runs_without_cloud_dependencies_or_credential_lookup(module, config, tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    # -S removes site packages; plan must still need no provider import.
    result = subprocess.run([sys.executable, "-S", str(INFRA / "environment.py"), "plan", "--config", str(path)], capture_output=True)
    assert result.returncode == 0, result.stderr.decode()
    assert json.loads(result.stdout)["cloud_mutations_performed"] is False
    assert not Path(config["workspace"]).exists()


@pytest.mark.parametrize("scope", ["account", "run_id", "vm", "source_instance"])
def test_config_scope_mismatch_cannot_select_arbitrary_resources(module, config, tmp_path, scope):
    config[scope] = "other"
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    with pytest.raises(module.Refused):
        module.load_config(path)


def test_entry_preparation_generates_real_bounded_tls_without_route_input(module, tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    entry = importlib.import_module("lifecycle_entry")
    root = tmp_path / "inputs"
    (root / "pki").mkdir(parents=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Temporary unit test CA")])
    now = datetime.now(UTC)
    until = now + timedelta(hours=1)
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
          .not_valid_after(until).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(key, hashes.SHA256()))
    (root / "pki/ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (root / "pki/ca-key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (root / "identity.json").write_text(json.dumps({"run_id": module.RUN, "expires_at": until.isoformat()}))
    output = tmp_path / "entry"
    entry.prepare(root, output)
    document = module.read_private(output / "resources.json")
    assert [x["kind"] for x in document["items"]] == ["Secret"]
    assert document["items"][0]["apiVersion"] == "v1"
    assert document["items"][0]["type"] == "Opaque"
    leaf = x509.load_pem_x509_certificate(base64.b64decode(document["items"][0]["data"]["entry.pem"]))
    ca.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm))
    assert leaf.not_valid_after_utc <= until
    assert x509.IPAddress(__import__('ipaddress').ip_address("127.0.0.1")) in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "Service" not in {x["kind"] for x in document["items"]}


def test_inflight_product_work_prevents_normal_stop(module, config):
    backend = Backend("idle")
    driver = module.Lifecycle(config, backend)
    with pytest.raises(RuntimeError):
        driver.down()
    assert backend.calls == ["verify_scope", "idle"]


def test_storage_delete_is_not_a_cli_operation(tmp_path):
    result = subprocess.run([sys.executable, str(INFRA / "environment.py"), "destroy"], capture_output=True)
    assert result.returncode == 2
    assert b"invalid choice" in result.stderr


def test_failed_source_attempt_requires_fresh_readback_before_new_window(module, config):
    backend = Backend("source")
    driver = module.Lifecycle(config, backend)
    with pytest.raises(RuntimeError):
        driver.up(2)
    backend.reconcile_source_failure = lambda _state: {"source_stopped": False, "target_generation_unchanged": True}
    with pytest.raises(module.Refused):
        driver.reconcile_source_failure()
    assert module.read_private(driver.active)["state"] == "NEEDS_RECONCILIATION"
    backend.reconcile_source_failure = lambda _state: {"source_stopped": True, "target_generation_unchanged": True}
    state = driver.reconcile_source_failure()
    assert state["state"] == "DOWN" and state["error_type"] == "RuntimeError"
    preserved = module.read_private(Path(state["directory"]) / "failed-closed.json")
    assert preserved["final_outcome"] == "FAILED_CLOSED" and preserved["steps"][-1]["status"] == "RUNNING"


def test_source_reconciliation_never_covers_a_target_mutation(module, config):
    backend = Backend("target")
    driver = module.Lifecycle(config, backend)
    with pytest.raises(RuntimeError):
        driver.up(2)
    backend.reconcile_source_failure = lambda *_: pytest.fail("No provider action allowed")
    with pytest.raises(module.Refused, match="source-only"):
        driver.reconcile_source_failure()


def test_entry_reconciliation_requires_every_independent_close_observation(module, config):
    backend = Backend("entry")
    driver = module.Lifecycle(config, backend)
    with pytest.raises(RuntimeError):
        driver.up(2)
    flags = {key: True for key in ["source_stopped", "target_generation_confirmed", "entry_unchanged", "network_removed", "bridges_gone"]}
    backend.reconcile_entry_failure = lambda _state: {**flags, "network_removed": False}
    with pytest.raises(module.Refused):
        driver.reconcile_entry_failure()
    assert module.read_private(driver.active)["state"] == "NEEDS_RECONCILIATION"
    backend.reconcile_entry_failure = lambda _state: flags
    closed = driver.reconcile_entry_failure()
    assert closed["state"] == "DOWN" and closed["failed_attempt_closed"]
    assert module.read_private(Path(closed["directory"]) / "failed-closed.json")["final_outcome"] == "FAILED_CLOSED"


def test_next_boot_grace_preserves_deadline_and_is_idempotent(module):
    guard = importlib.import_module("environment_boot_guard")
    text = "[Unit]\nDescription=Old timer\n[Timer]\nOnCalendar=2026-11-20 13:20:00 UTC\nPersistent=true\nUnit=sova-expiry.service\n[Install]\nWantedBy=timers.target\n"
    service = "[Service]\nExecStart=/usr/bin/systemctl poweroff\n"
    new = guard.prepare_unit(text, service, module.RUN)
    assert "OnCalendar=2026-11-20 13:20:00 UTC" in new
    assert "OnBootSec=8min\n" in new and "Persistent=false\n" in new
    assert guard.prepare_unit(new, service, module.RUN) == new
    assert "2026-11-29" not in new  # no silent extension of the absolute window


@pytest.mark.parametrize("changed", ["run", "service", "duplicate", "unknown_timer"])
def test_boot_grace_rejects_unowned_or_unknown_units(module, changed):
    guard = importlib.import_module("environment_boot_guard")
    text = "[Unit]\nDescription=Old\n[Timer]\nOnCalendar=2026-11-20 13:20:00 UTC\nPersistent=true\nUnit=sova-expiry.service\n[Install]\nWantedBy=timers.target\n"
    service = "[Service]\nExecStart=/usr/bin/systemctl poweroff\n"
    run = module.RUN
    if changed == "run":
        run = "other"
    elif changed == "service":
        service = "[Service]\nExecStart=/bin/true\n"
    elif changed == "duplicate":
        text += "[Timer]\nPersistent=false\n"
    else:
        text += "[Timer]\nOnUnitActiveSec=24h\n"
    with pytest.raises(ValueError):
        guard.prepare_unit(text, service, run)


def test_tcp_readiness_repeats_reads_but_never_reapplies_network(module, monkeypatch):
    bridge = importlib.import_module("source_operator_bridge")
    calls = []

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

    def connect(*args, **kwargs):
        calls.append(args[0])
        if len(calls) < 3:
            raise ConnectionRefusedError
        return Connection()

    monkeypatch.setattr(bridge.socket, "create_connection", connect)
    monkeypatch.setattr(bridge.time, "sleep", lambda *_: None)
    monkeypatch.setattr(bridge, "call", lambda *_a, **_kw: pytest.fail("Readiness cannot mutate network"))
    bridge.wait_tcp("10.246.0.20", 8080)
    assert calls == [("10.246.0.20", 8080)] * 3


def test_tcp_readiness_stays_bounded_when_workload_never_listens(module, monkeypatch):
    bridge = importlib.import_module("source_operator_bridge")
    now = iter([0, 0, 31])
    monkeypatch.setattr(bridge.time, "monotonic", lambda: next(now))
    monkeypatch.setattr(bridge.socket, "create_connection", lambda *_a, **_kw: (_ for _ in ()).throw(ConnectionRefusedError()))
    with pytest.raises(RuntimeError, match="deadline"):
        bridge.wait_tcp("10.246.0.20", 8080)


def test_keychain_timeout_refuses_cold_unlock_without_exposing_output(module, monkeypatch, tmp_path):
    restore = importlib.import_module("restore_volume")
    (tmp_path / "target-volume-key-reference.json").write_text(json.dumps({
        "service": "sova.personal.qualification." + module.RUN, "account": "target-volume", "key_bytes": 64}))
    monkeypatch.setattr(sys, "argv", ["restore_volume", "--inputs", str(tmp_path), "--verify-key-only"])
    monkeypatch.setattr(restore, "identity", lambda: None)
    monkeypatch.setattr(restore, "guest", lambda *_: json.dumps({"filesystems": [{"target": "/", "source": "/dev/root"}]}).encode())

    def locked(*args, **kwargs):
        assert args[0][0] == "/usr/bin/security" and kwargs["capture_output"] is True
        raise subprocess.TimeoutExpired("keychain provider", 60, output=b"sensitive sentinel")

    monkeypatch.setattr(restore.subprocess, "run", locked)
    with pytest.raises(module.Refused, match="user approval") as caught:
        restore.main()
    assert "sensitive sentinel" not in str(caught.value)
