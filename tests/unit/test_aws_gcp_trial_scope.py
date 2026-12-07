"""Provider boundaries for the disposable direct cloud qualification."""

from importlib import import_module
from pathlib import Path
from types import SimpleNamespace

import pytest

@pytest.fixture
def runner(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "infra/personal-journey"))
    return import_module("qualify_aws_gcp")


def test_cleanup_reaches_gcp_after_aws_session_failure(runner):
    report = {"cleanup": {}}

    def failed_auth():
        raise RuntimeError("AWS identity unavailable")

    gcp = SimpleNamespace(cleanup=lambda: {"instance": False, "disk": False})
    assert runner.reconcile(failed_auth, gcp, report) is False
    assert report["cleanup"] == {
        "aws": {"verified_absent": False, "error_type": "RuntimeError"},
        "gcp": {"verified_absent": True},
    }


def test_initial_preflight_never_mutates_either_provider(runner, tmp_path, monkeypatch):
    calls = []

    class Aws:
        def __init__(self, *_):
            pass

        def preflight(self):
            calls.append("aws")
            raise RuntimeError("AWS test authorization unavailable")

    class Gcp:
        def __init__(self, *_args, **_kwargs):
            pass

        def provision(self, _image):
            pytest.fail("GCP provisioning after failed AWS preflight")

        def cleanup(self):
            pytest.fail("Cleanup without an owned provisioning attempt")

    monkeypatch.setattr(runner, "AWSPeer", Aws)
    monkeypatch.setattr(runner, "Source", Gcp)
    with pytest.raises(RuntimeError, match="AWS test authorization"):
        runner.run(tmp_path / "trial", "aws-to-gcp", "default")
    assert calls == ["aws"]


def test_aws_refuses_the_team_profile_before_using_aws_sdk(runner, tmp_path, monkeypatch):
    def network(*_args, **_kwargs):
        pytest.fail("A non-personal AWS profile was used")

    monkeypatch.setattr("aws_direct_trial.boto3.Session", network)
    with pytest.raises(ValueError, match="personal AWS profile"):
        runner.AWSPeer(tmp_path, "123456789abc", "bravo-personal")


def test_read_only_preflight_reports_missing_eice_without_stopping_gcp_checks(runner, tmp_path, monkeypatch):
    aws = SimpleNamespace(preflight=lambda: {"ImageId": "fixture-ami"}, get_eice_role=lambda: None,
                          inventory=lambda: {}, prepare_temporary_role=lambda: pytest.fail("Role created"))
    checks = []
    gcp = SimpleNamespace(preflight=lambda: checks.append("gcp"), provision=lambda *_: pytest.fail("VM created"))
    monkeypatch.setattr(runner, "AWSPeer", lambda *_: aws)
    monkeypatch.setattr(runner, "Source", lambda *_, **__: gcp)
    monkeypatch.setattr(runner, "cloud", lambda *_, **__: {"name": runner.GCE_IMAGE, "status": "READY",
                                                         "architecture": "X86_64"})
    receipt = runner.run(tmp_path / "read", "aws-to-gcp", "default", preflight_only=True)
    assert checks == ["gcp"] and receipt["preflight_passed"] is True
    assert receipt["provisioning_ready"] is False and receipt["provisioning_started"] is False
    assert receipt["aws_access_mode"] == "eice-role-absent"
    with pytest.raises(RuntimeError, match="Instance Connect role is absent"):
        runner.run(tmp_path / "changes-not-authorized", "aws-to-gcp", "default")
    assert checks == ["gcp"]


def test_cleanup_preserves_a_service_role_created_by_another_session(runner):
    peer = object.__new__(runner.AWSPeer)
    peer.role_description = "Disposable Sova direct cloud trial 123456789abc"
    peer.get_eice_role = lambda: {"RoleId": "different", "Description": "Another session"}
    peer.iam = SimpleNamespace(delete_service_linked_role=lambda **_: pytest.fail("Foreign IAM role deletion"))

    peer.remove_temporary_role(None)
    with pytest.raises(RuntimeError, match="replaced"):
        peer.remove_temporary_role("ours")


def test_cleanup_verifies_its_temporary_service_role_was_deleted(runner):
    peer = object.__new__(runner.AWSPeer)
    peer.role_description = "Disposable Sova direct cloud trial 123456789abc"
    roles = iter(({"RoleId": "ours", "Description": peer.role_description}, None))
    peer.get_eice_role = lambda: next(roles)
    peer.iam = SimpleNamespace(
        delete_service_linked_role=lambda **_: {"DeletionTaskId": "test-delete"},
        get_service_linked_role_deletion_status=lambda **_: {"Status": "SUCCEEDED"},
    )

    peer.remove_temporary_role("ours")



def test_cleanup_accepts_missing_deletion_task_only_with_role_absence(runner):
    class MissingRole(Exception):
        pass

    peer = object.__new__(runner.AWSPeer)
    peer.role_description = "Disposable Sova direct cloud trial 123456789abc"
    roles = iter(({"RoleId": "ours", "Description": peer.role_description}, None, None))
    peer.get_eice_role = lambda: next(roles)

    def missing_task(**_):
        raise MissingRole()

    peer.iam = SimpleNamespace(
        delete_service_linked_role=lambda **_: {"DeletionTaskId": "test-delete"},
        get_service_linked_role_deletion_status=missing_task,
        exceptions=SimpleNamespace(NoSuchEntityException=MissingRole),
    )

    peer.remove_temporary_role("ours")
