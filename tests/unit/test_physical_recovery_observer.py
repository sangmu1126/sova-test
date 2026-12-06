from copy import deepcopy

import pytest

from sova.service.physical_recovery_observer import terminated_pod


UID = "01234567-1234-4234-9234-0123456789ab"
CONTAINER = "containerd://" + "a" * 64


@pytest.fixture
def ended():
    return {"kind": "Pod", "metadata": {"namespace": "sova", "name": "worker", "uid": UID},
            "spec": {"restartPolicy": "Never", "containers": [{"name": "recovery"}]},
            "status": {"phase": "Failed", "containerStatuses": [{"name": "recovery", "restartCount": 0,
                "containerID": CONTAINER, "state": {"terminated": {"exitCode": 137, "reason": "OOMKilled",
                    "finishedAt": "2026-12-06T00:00:00Z", "containerID": CONTAINER}}}]}}


def test_only_same_non_restarting_pod_with_positive_terminal_record_qualifies(ended):
    assert terminated_pod(ended, "sova", "worker", UID, "recovery")
    assert not terminated_pod(ended, "other", "worker", UID, "recovery")
    assert not terminated_pod(ended, "sova", "worker", "different-uid", "recovery")
    assert not terminated_pod(ended, "sova", "worker", UID, "sidecar")
    assert not terminated_pod({}, "sova", "worker", UID, "recovery")
    for phase, reason in (("Running", None), ("Failed", "NodeLost"), ("Failed", "Evicted")):
        unusable = deepcopy(ended)
        unusable["status"].update(phase=phase, reason=reason)
        assert not terminated_pod(unusable, "sova", "worker", UID, "recovery")


def test_pod_restart_and_synthetic_terminal_states_remain_uncertain(ended):
    for field, value in (("restartPolicy", "Always"), ("restartPolicyRules", [{"action": "Restart"}])):
        mutated = deepcopy(ended)
        mutated["spec"]["containers"][0][field] = value
        assert not terminated_pod(mutated, "sova", "worker", UID, "recovery")
    for field, value in (("reason", "ContainerStatusUnknown"), ("exitCode", True), ("finishedAt", "1970"),
                         ("containerID", "containerd://" + "b" * 64)):
        mutated = deepcopy(ended)
        mutated["status"]["containerStatuses"][0]["state"]["terminated"][field] = value
        assert not terminated_pod(mutated, "sova", "worker", UID, "recovery")
