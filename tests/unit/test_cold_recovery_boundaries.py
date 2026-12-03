"""Scope, proof binding and interrupted-effect refusal for cold recovery."""

import hashlib
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def modules(monkeypatch):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[2] / "infra/personal-journey")
    )
    return [
        importlib.import_module(n)
        for n in ("personal_source", "cold_restore", "cold_cleanup")
    ]


def test_unconfigured_source_remains_original(modules, tmp_path):
    source, _, _ = modules
    assert source.resolve(tmp_path / "absent") == (
        source.ORIGINAL_INSTANCE,
        source.ORIGINAL_VPC,
    )


def binding(source, tmp_path):
    tmp_path.chmod(0o700)
    state = {
        "archive_id": "a" * 32,
        "mode": "recovery",
        "phase": "READY",
        "isolated_restore_verified": True,
        "instance": "i-" + "1" * 17,
        "steps": {"vpc": {"result": "vpc-" + "2" * 17}},
    }
    journal = tmp_path / "journal.json"
    journal.write_text(json.dumps(state))
    journal.chmod(0o600)
    value = {
        "version": 1,
        "account": "265233844540",
        "run_id": "b0be270e62",
        "source_instance": state["instance"],
        "vpc_id": "vpc-" + "2" * 17,
        "archive_id": "a" * 32,
        "restore_journal": str(journal),
        "restore_journal_sha256": hashlib.sha256(journal.read_bytes()).hexdigest(),
    }
    path = tmp_path / "binding.json"
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return path, value, journal


def test_source_binding_requires_exact_proven_recovery(modules, tmp_path):
    source, _, _ = modules
    path, value, _ = binding(source, tmp_path)
    assert source.resolve(path) == (value["source_instance"], value["vpc_id"])


@pytest.mark.parametrize(
    "field,value",
    [
        ("account", "999999999999"),
        ("run_id", "other"),
        ("source_instance", "i-bad"),
        ("archive_id", "b" * 32),
        ("restore_journal_sha256", "0" * 64),
    ],
)
def test_tampered_source_binding_is_refused(modules, tmp_path, field, value):
    source, _, _ = modules
    path, record, _ = binding(source, tmp_path)
    record[field] = value
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError):
        source.resolve(path)


def test_publicly_readable_binding_or_symlink_refused(modules, tmp_path):
    source, _, _ = modules
    path, _, _ = binding(source, tmp_path)
    path.chmod(0o644)
    with pytest.raises(ValueError):
        source.resolve(path)
    path.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(ValueError):
        source.resolve(link)


def test_changed_restore_receipt_refused(modules, tmp_path):
    source, _, _ = modules
    path, _, journal = binding(source, tmp_path)
    journal.write_text(journal.read_text() + "\n")
    with pytest.raises(ValueError):
        source.resolve(path)


def test_restore_unknown_effect_is_not_replayed(modules):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.state = {"steps": {}}
    runner.save = lambda: None
    calls = []

    def lost_response():
        calls.append("called")
        raise RuntimeError("response lost")

    with pytest.raises(RuntimeError):
        runner.effect("create", lost_response)
    with pytest.raises(restore.Refused):
        runner.effect("create", lost_response)
    assert calls == ["called"]
    assert runner.state["steps"]["create"]["state"] == "IN_FLIGHT"


def test_confirmed_effect_is_not_applied_twice(modules):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.state = {"steps": {}}
    runner.save = lambda: None
    calls = []
    assert runner.effect("create", lambda: calls.append("called") or "id") == "id"
    assert runner.effect("create", lambda: pytest.fail("replayed")) == "id"
    assert calls == ["called"]


@pytest.mark.parametrize(
    "state",
    [{}, {"complete": True}, {"complete": False, "earlier_resources_verified": True}],
)
def test_original_deletion_refuses_missing_backup_before_cloud_calls(modules, state):
    _, _, cleanup = modules
    runner = object.__new__(cleanup.Cleanup)
    runner.archive = SimpleNamespace(state=state)
    with pytest.raises(cleanup.Refused):
        runner.verify_original_gate()
