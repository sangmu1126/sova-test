"""Disposal must stay bound to the exact disposable personal GCE scope."""

import importlib
import json
from pathlib import Path

import pytest


@pytest.fixture
def source_module(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "infra/personal-journey"))
    module = importlib.import_module("gcp_trial_source")
    monkeypatch.setattr(module, "PROJECT", "disposable-test")
    return module


def test_cleanup_refuses_replaced_instance_without_a_delete(source_module, monkeypatch, tmp_path):
    source = source_module.Source(tmp_path, "0123456789ab")
    remote = {"name": source.name, "selfLink": "/projects/" + source_module.PROJECT + "/zones/z/instances/" + source.name,
              "labels": {source_module.LABEL: "fedcba987654"}}
    monkeypatch.setattr(source, "describe", lambda _: remote)
    monkeypatch.setattr(source_module, "cloud", lambda *_a, **_k: pytest.fail("Foreign resource mutation"))
    with pytest.raises(RuntimeError, match="instance.*label"):
        source.cleanup()


def test_cleanup_confirms_disk_auto_deletion_by_independent_read(source_module, monkeypatch, tmp_path):
    source = source_module.Source(tmp_path, "0123456789ab")
    instance, disk = source.resources[:2]
    active = {instance, disk}
    removed = []

    def describe(resource):
        return {"name": source.name, "selfLink": "/projects/" + source_module.PROJECT + "/zones/z/" + source.name,
                "labels": {source_module.LABEL: source.run_id}} if resource in active else None

    def cloud(group, kind, action, name, *_args, **_kwargs):
        assert (group, kind, action, name) == ("compute", "instances", "delete", source.name)
        active.clear()
        removed.append(kind)

    monkeypatch.setattr(source, "describe", describe)
    monkeypatch.setattr(source_module, "cloud", cloud)
    source.cleanup()
    proof = json.loads((tmp_path / "cleanup.json").read_text())
    assert removed == ["instances"]
    assert all(value is False for value in proof["remaining"].values())
    assert proof["scoped_billing_resources_remaining"] == 0
