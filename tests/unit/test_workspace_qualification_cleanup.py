import json

import pytest
import qualification_postgres


OWNER = "workspace-journey-" + "1" * 32
NAME = "sova-journey-oidc-" + "2" * 32
CONTAINER = "a" * 64
NETWORK = "b" * 64


@pytest.mark.parametrize("case", ["removed", "different-container", "occupied-network"])
def test_outer_runner_removes_only_exactly_owned_identity_resources(monkeypatch, case):
    present = {CONTAINER, NETWORK}

    def docker(*args):
        assert args[-1] == "label=sova.journey.parent=" + OWNER or args[-1] in {CONTAINER, NETWORK}
        if args[0] in {"ps", "inspect"} or args[:2] == ("rm", "-f"):
            kind, key = "container", CONTAINER
            verb = args[0]
        else:
            assert args[0] == "network"
            kind, key = "network", NETWORK
            verb = args[1]
        if verb in {"ps", "ls"}:
            return key if key in present else ""
        if verb == "rm":
            present.remove(key)
            return key
        assert verb == "inspect"
        labels = {"sova.journey": NAME, "sova.journey.parent": OWNER}
        if kind == "container":
            name = "/name-reused" if case == "different-container" else "/" + NAME
            return json.dumps([{"Id": key, "Name": name, "Config": {"Labels": labels}}])
        attached = {"another-container": {}} if case == "occupied-network" else {}
        return json.dumps([{"Id": key, "Name": NAME, "Labels": labels, "Containers": attached}])

    monkeypatch.setattr(qualification_postgres, "docker", docker)

    if case == "different-container":
        with pytest.raises(RuntimeError, match="unrelated identity container"):
            qualification_postgres.remove_owned_workspace_identity(OWNER)
        assert present == {CONTAINER, NETWORK}
    elif case == "occupied-network":
        with pytest.raises(RuntimeError, match="occupied identity network"):
            qualification_postgres.remove_owned_workspace_identity(OWNER)
        assert present == {NETWORK}
    else:
        assert qualification_postgres.remove_owned_workspace_identity(OWNER) == {"containers": 1, "networks": 1}
        assert qualification_postgres.remove_owned_workspace_identity(OWNER) == {"containers": 0, "networks": 0}
        assert present == set()
