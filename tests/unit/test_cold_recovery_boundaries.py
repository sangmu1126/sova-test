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


def test_recovery_assets_follow_proven_binding_instead_of_deleted_names(
    modules, tmp_path
):
    source, _, _ = modules
    path, value, journal = binding(source, tmp_path)
    state = json.loads(journal.read_text())
    bucket = "sova-journey-b0be270e62-r-123456abcdef-265233844540"
    secret = "sova/qualification/b0be270e62/recovery-123456abcdef"
    state["resources"] = {"bucket": bucket, "secret_name": secret}
    state["steps"]["bucket"] = {"result": bucket}
    journal.write_text(json.dumps(state))
    value["restore_journal_sha256"] = hashlib.sha256(journal.read_bytes()).hexdigest()
    path.write_text(json.dumps(value))
    assert source.asset_names(path) == (bucket, secret)
    state["resources"]["bucket"] = "another-project-bucket"
    journal.write_text(json.dumps(state))
    value["restore_journal_sha256"] = hashlib.sha256(journal.read_bytes()).hexdigest()
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        source.asset_names(path)


def test_application_renewal_targets_recovery_secret_explicitly(modules):
    import importlib
    from datetime import UTC, datetime, timedelta

    renewal = importlib.import_module("renew_source")
    name = "sova/qualification/b0be270e62/recovery-123456abcdef"
    command = renewal.script(
        "a" * 64, datetime.now(UTC) + timedelta(hours=1), secret_name=name
    )
    assert name in command
    assert "sova/qualification/b0be270e62/source" not in command


def test_recovery_cleanup_requires_exact_names_and_run_tags(modules, monkeypatch):
    _, _, cleanup = modules
    runner = object.__new__(cleanup.Cleanup)
    runner.archive = SimpleNamespace(root=Path("/private/sova"), state={"archive_id": "a" * 32})
    runner.state = {}
    runner.save = lambda: None
    key = "b" * 32
    repository = cleanup.REPO + "-r-" + key[:12]
    bucket = repository + "-" + cleanup.ACCOUNT
    secret = "sova/qualification/" + cleanup.RUN + "/recovery-" + key[:12]
    journal = {"id": key, "archive_id": "a" * 32, "mode": "recovery",
               "resources": {"repository": repository, "bucket": bucket, "secret_name": secret}}
    monkeypatch.setattr(cleanup, "read_private", lambda _: journal)
    assert runner.recovery_scope() == (key, repository, bucket, secret)
    tags = [{"Key": "ColdRestore", "Value": key}, {"Key": "RunId", "Value": cleanup.RUN},
            {"Key": "Project", "Value": "sova-user-journey"}]
    runner.require_recovery_tags(tags, key)
    with pytest.raises(cleanup.Refused, match="ownership"):
        runner.require_recovery_tags(tags[:-1], key)
    journal["resources"]["bucket"] = "foreign"
    with pytest.raises(cleanup.Refused, match="asset names"):
        runner.recovery_scope()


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


def test_legacy_retention_cannot_reclassify_unfinished_primary_deletion(modules):
    _, _, cleanup = modules
    runner = object.__new__(cleanup.Cleanup)
    runner.mode = "original"
    runner.state = {"steps": {"volume": {"state": "IN_FLIGHT"}}}
    with pytest.raises(cleanup.Refused, match="Primary cleanup"):
        runner.retain_legacy_groups()


def test_pending_disk_reconciliation_requires_owned_unsealed_snapshot(modules):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.state = {
        "id": "nonce",
        "steps": {
            "import_snapshot": {"state": "CONFIRMED", "result": "snap-" + "1" * 17},
            "upload_disk": {"state": "IN_FLIGHT", "at": "past"},
        },
    }
    runner.save = lambda: None
    runner.ec2 = SimpleNamespace(
        describe_snapshots=lambda **_: {
            "Snapshots": [
                {
                    "State": "pending",
                    "Encrypted": True,
                    "VolumeSize": 16,
                    "Tags": [{"Key": "ColdRestore", "Value": "nonce"}],
                }
            ]
        }
    )
    runner.reconcile_pending_disk_upload()
    assert "upload_disk" not in runner.state["steps"]
    assert runner.state["reconciliations"][0]["previous"]["state"] == "IN_FLIGHT"


@pytest.mark.parametrize("state,owner", [("completed", "nonce"), ("pending", "other")])
def test_completed_or_foreign_snapshot_cannot_be_rewritten(modules, state, owner):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.state = {
        "id": "nonce",
        "steps": {
            "import_snapshot": {"state": "CONFIRMED", "result": "snap-" + "1" * 17},
            "upload_disk": {"state": "IN_FLIGHT"},
        },
    }
    runner.save = lambda: pytest.fail("untrusted reconciliation saved")
    runner.ec2 = SimpleNamespace(
        describe_snapshots=lambda **_: {
            "Snapshots": [
                {
                    "State": state,
                    "Encrypted": True,
                    "VolumeSize": 16,
                    "Tags": [{"Key": "ColdRestore", "Value": owner}],
                }
            ]
        }
    )
    with pytest.raises(restore.Refused):
        runner.reconcile_pending_disk_upload()
    assert runner.state["steps"]["upload_disk"]["state"] == "IN_FLIGHT"


def test_bounded_block_reader_validates_scope_and_pipe_checksum(modules, monkeypatch):
    import struct

    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    data = b"a" * 524288
    header = json.dumps(
        [{"index": 7, "sha256": hashlib.sha256(data).hexdigest()}]
    ).encode()
    message = struct.pack(">I", len(header)) + header + data
    monkeypatch.setattr(
        restore.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=message),
    )
    assert runner.read_blocks_bounded(
        "snap-" + "1" * 17, [{"BlockIndex": 7, "BlockToken": "private"}]
    ) == [(7, data)]
    with pytest.raises(restore.Refused):
        runner.read_blocks_bounded(
            "snap-" + "1" * 17, [{"BlockIndex": 8, "BlockToken": "private"}]
        )


def test_completed_disk_verification_reconciles_only_reading(modules):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.state = {
        "id": "nonce",
        "steps": {
            "import_snapshot": {"state": "CONFIRMED", "result": "snap-" + "1" * 17},
            "upload_disk": {"state": "CONFIRMED"},
            "verify_disk": {"state": "IN_FLIGHT"},
        },
    }
    runner.save = lambda: None
    runner.ec2 = SimpleNamespace(
        describe_snapshots=lambda **_: {
            "Snapshots": [
                {
                    "State": "completed",
                    "Encrypted": True,
                    "VolumeSize": 16,
                    "Tags": [{"Key": "ColdRestore", "Value": "nonce"}],
                }
            ]
        }
    )
    runner.reconcile_disk_verification()
    assert runner.state["steps"]["upload_disk"]["state"] == "CONFIRMED"
    assert "verify_disk" not in runner.state["steps"]
    assert runner.state["reconciliations"][0]["read_only_repeated"] is True


def test_bounded_object_read_never_accepts_short_data(modules, monkeypatch):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.bucket = "sova-cold-trial-123456abcdef-265233844540"
    calls = []
    monkeypatch.setattr(restore.time, "sleep", lambda _: None)

    def short(*args, **kwargs):
        calls.append(json.loads(kwargs["input"]))
        return SimpleNamespace(returncode=0, stdout=b"ab")

    monkeypatch.setattr(restore.subprocess, "run", short)
    with pytest.raises(restore.Refused):
        runner.object_io(
            {"operation": "read", "version": "v", "key": "k"}, expected_length=3
        )
    assert len(calls) == 3
    assert all(c == calls[0] for c in calls)


def test_s3_reconciliation_refuses_multiple_unknown_writes(modules):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.state = {
        "steps": {"s3/a": {"state": "IN_FLIGHT"}, "s3/b": {"state": "IN_FLIGHT"}}
    }
    runner.save = lambda: pytest.fail("ambiguous writes accepted")
    with pytest.raises(restore.Refused):
        runner.reconcile_uploaded_object()


def test_deprecated_secret_without_stage_is_preserved(modules):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.state = {"mode": "trial", "steps": {}}
    runner.save = lambda: None
    runner.secret_name = "isolated-test"
    runner.tags = []
    runner.definition = {
        "secret_versions": [
            {"VersionId": "current", "VersionStages": ["AWSCURRENT"]},
            {"VersionId": "deprecated"},
        ]
    }
    payloads = {"current": "test-current-data", "deprecated": "test-earlier-data"}
    runner.archive = SimpleNamespace(
        read=lambda name, **_: json.dumps(
            {"SecretString": payloads[name.removeprefix("secret/")]}
        ).encode()
    )
    stored = {}

    def put(**kwargs):
        stored[kwargs["ClientRequestToken"]] = kwargs["SecretString"]
        return {"ARN": "test-arn", "VersionId": kwargs["ClientRequestToken"]}

    runner.sm = SimpleNamespace(
        create_secret=put,
        put_secret_value=put,
        get_secret_value=lambda **kw: {"SecretString": stored[kw["VersionId"]]},
    )
    assert runner.restore_secret() == "test-arn"
    assert stored == payloads


def test_old_deletion_receipt_cannot_mark_recreated_environment_deleted(
    modules, tmp_path, monkeypatch
):
    import sys

    controller = importlib.import_module("cold_controller")
    storage = importlib.import_module("cold_storage")
    directory = tmp_path / ".local-notes/environment"
    directory.mkdir(parents=True)
    config = {"source_instance": "i-" + "9" * 17, "python": sys.executable}
    (directory / "config.json").write_text(json.dumps(config))
    state = directory / "cold-state.json"
    state.write_text(json.dumps({"state": "RESTORED_STOPPED"}))
    monkeypatch.setattr(controller, "ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["sova-cold", "delete"])
    monkeypatch.setattr(
        storage, "Archive", lambda _: SimpleNamespace(initialize=lambda: None)
    )
    with pytest.raises(ValueError, match="fresh archive"):
        controller.main()
    assert json.loads(state.read_text())["state"] == "RESTORED_STOPPED"


def test_recovery_cannot_borrow_the_trial_network(modules):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.state = {"mode": "recovery", "borrow_original_network": True}
    with pytest.raises(restore.Refused, match="own VPC"):
        runner.network_and_role("unused")


def test_partial_recovery_is_not_hidden_by_old_deletion_receipt(
    modules, tmp_path, monkeypatch
):
    import sys

    source, _, _ = modules
    controller = importlib.import_module("cold_controller")
    storage = importlib.import_module("cold_storage")
    directory = tmp_path / ".local-notes/environment"
    directory.mkdir(parents=True)
    (directory / "config.json").write_text(
        json.dumps(
            {"source_instance": source.ORIGINAL_INSTANCE, "python": sys.executable}
        )
    )
    archive = tmp_path / "archive"
    recovery = archive / "recovery"
    recovery.mkdir(parents=True, mode=0o700)
    journal = recovery / "journal.json"
    journal.write_text(
        json.dumps({"steps": {"import_snapshot": {"state": "IN_FLIGHT"}}})
    )
    journal.chmod(0o600)
    monkeypatch.setattr(controller, "ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["sova-cold", "delete", "--archive", str(archive)])
    monkeypatch.setattr(
        storage, "Archive", lambda _: SimpleNamespace(initialize=lambda: None)
    )
    with pytest.raises(ValueError, match="partial recovery"):
        controller.main()


def test_disposed_recovery_releases_slot_only_after_aws_readback(modules, tmp_path, monkeypatch):
    source, restore, _ = modules
    controller = importlib.import_module("cold_controller")
    monkeypatch.setattr(controller, "ROOT", tmp_path)
    private = tmp_path / ".local-notes/environment"
    state_path = private / "state"
    archive = tmp_path / "archive"
    archive.mkdir(mode=0o700)
    state_path.mkdir(parents=True, mode=0o700)
    recovery = archive / "recovery"
    recovery.mkdir(mode=0o700)
    old_binding, value, journal = binding(source, recovery)
    old_binding.rename(private / "source-binding.json")
    active = {"state": "DOWN", "instance": value["source_instance"], "generation": 5}
    restore.atomic_json(private / "config.json", {"workspace": str(state_path), "source_instance": value["source_instance"]})
    restore.atomic_json(state_path / "active.json", active)
    inventory = {"snapshots": ["one remaining item"]}
    restore_id = "d" * 32
    cleanup = SimpleNamespace(
        archive=SimpleNamespace(root=archive, state={"retained_legacy_security_groups": ["permitted"]}),
        state={"completed": True}, recovery_scope=lambda: (restore_id, "name", "bucket", "secret"),
        recovery_inventory=lambda *_: inventory,
    )
    with pytest.raises(ValueError, match="empty recovery inventory"):
        controller.finalize_disposed_recovery(cleanup)
    assert journal.is_file()
    inventory["snapshots"].clear()
    controller.finalize_disposed_recovery(cleanup)
    preserved = archive / "retired-recoveries" / restore_id
    assert (preserved / "journal.json").is_file()
    assert (preserved / "retired-source-binding.json").is_file()
    assert not recovery.exists() and not (private / "source-binding.json").exists()
    assert json.loads((state_path / "active.json").read_text()) == {**active, "instance": source.ORIGINAL_INSTANCE}


def test_existing_trial_vpc_prevents_quota_reinterpretation(modules):
    _, restore, _ = modules
    runner = object.__new__(restore.Restore)
    runner.state = {
        "mode": "trial",
        "id": "nonce",
        "steps": {"vpc": {"state": "IN_FLIGHT"}},
    }
    runner.ec2 = SimpleNamespace(
        describe_vpcs=lambda **_: {"Vpcs": [{"VpcId": "existing"}]}
    )
    runner.save = lambda: pytest.fail("An existing VPC cannot be ignored")
    with pytest.raises(restore.Refused):
        runner.reconcile_vpc_limit_with_original_network()


def test_original_network_deletion_requires_borrowed_trial_cleanup(
    modules, monkeypatch
):
    _, _, cleanup = modules
    runner = object.__new__(cleanup.Cleanup)
    runner.archive = SimpleNamespace(
        root=Path("/unused"),
        state={
            "archive_id": "archive",
            "complete": True,
            "earlier_resources_verified": True,
        },
    )
    monkeypatch.setattr(
        cleanup,
        "read_private",
        lambda path: (
            {"archive_id": "archive", "borrow_original_network": True}
            if path.name == "journal.json"
            else {"archive_id": "archive", "completed": False}
        ),
    )
    with pytest.raises(cleanup.Refused, match="cleaned before"):
        runner.verify_original_gate()
