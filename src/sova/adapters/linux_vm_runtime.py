"""Prepare one registered OCI workload on a VM-local Docker Engine.

This operator adapter holds no migration approval and never changes traffic or
databases. The local runtime socket is privileged and belongs to a trusted VM
operator, outside the application and the web control plane.
"""

from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from sova.domain.capability_catalog import EnvironmentProfile
from sova.domain.contracts import ContractError, canonical_json, digest, utc
from sova.domain.environments import LINUX_VM_OCI, Provider

BACKEND = LINUX_VM_OCI
SCOPE_FIELDS = ("tenant_id", "application_id", "environment_id")
_SCOPE = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
_ID = re.compile(r"[0-9a-f]{64}")
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
_DAEMON_ID = re.compile(r"[A-Za-z0-9:_-]{1,128}")
_HEALTH_PATH = re.compile(r"/[A-Za-z0-9/_-]{1,63}")
_MEMORY = 256 * 1024 * 1024
_HEALTH_TIMEOUT_NS = 10**10


def _has_engine_healthcheck(config):
    tokens = (config.get("Healthcheck") or {}).get("Test") or ()
    return bool(tokens and tokens[0] != "NONE")


class LinuxVmOciRuntime:
    def __init__(self, document, profile, *, clock):
        if type(document) is not dict or set(document) != {
            "version", *SCOPE_FIELDS, "profile_digest", "daemon_id", "socket",
            "image_id", "network_id", "config_volume", "host_port", "container_port",
            "health_path", "expires_at",
        } or type(document["version"]) is not int or document["version"] != 1:
            raise ContractError("Exact version 1 VM runtime registration required")
        if any(type(document[k]) is not str or not _SCOPE.fullmatch(document[k])
               for k in SCOPE_FIELDS):
            raise ContractError("Bounded VM tenant, application and environment required")
        digest(document["profile_digest"])
        if (not isinstance(profile, EnvironmentProfile)
                or profile.provider != Provider.ON_PREM
                or profile.compute_backend != BACKEND
                or profile.profile_id != document["environment_id"]
                or profile.fingerprint != document["profile_digest"]
                or profile.architecture not in {"arm64", "amd64"}
                or dict(profile.versions).get("oci-image", document["image_id"]) != document["image_id"]):
            raise ContractError("Exact on-premises Linux VM OCI profile required")
        for key, pattern in (("image_id", _IMAGE), ("network_id", _ID),
                             ("daemon_id", _DAEMON_ID), ("health_path", _HEALTH_PATH)):
            if type(document[key]) is not str or not pattern.fullmatch(document[key]):
                raise ContractError(f"Invalid VM runtime {key}")
        for key in ("host_port", "container_port"):
            if type(document[key]) is not int or not 1024 <= document[key] <= 65535:
                raise ContractError("Registered unprivileged TCP ports required")
        value = document["socket"]
        if (type(value) is not str or not 1 <= len(value) <= 512
                or not re.fullmatch(r"/[A-Za-z0-9/_.-]+", value)
                or str(Path(value)) != value or ".." in Path(value).parts or value == "/"):
            raise ContractError("Canonical local VM socket path required")
        volume = document["config_volume"]
        if volume is not None and (type(volume) is not str or not _SCOPE.fullmatch(volume)):
            raise ContractError("Registered local configuration volume required")
        try:
            expires_at = utc(datetime.fromisoformat(document["expires_at"]))
        except (TypeError, ValueError) as exc:
            raise ContractError("VM runtime registration expiry required") from exc
        self.registration = dict(document)
        self.profile, self.clock, self.expires_at = profile, clock, expires_at
        self.scope = {key: document[key] for key in SCOPE_FIELDS}
        scope_hash = hashlib.sha256(canonical_json(self.scope).encode()).hexdigest()
        self.name = "sova-vm-" + scope_hash[:40]
        self.labels = {"io.sova." + key: value for key, value in self.scope.items()}
        self.labels["io.sova.runtime_registration"] = hashlib.sha256(
            canonical_json({key: value for key, value in document.items() if key != "expires_at"}).encode()
        ).hexdigest()

    def _current(self):
        if utc(self.clock()) >= self.expires_at:
            raise ContractError("VM runtime registration expired")

    def _docker(self, *args):
        self._current()
        socket = Path(self.registration["socket"])
        if socket.resolve(strict=True) != socket or not stat.S_ISSOCK(socket.stat().st_mode):
            raise ContractError("Pinned local Docker socket required")
        env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKER_")}
        try:
            result = subprocess.run(
                ["docker", "--host", f"unix://{socket}", *args], env=env,
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ContractError("Local runtime request failed; inspect before retrying") from exc
        if result.returncode or len(result.stdout) > 512 * 1024:
            raise ContractError("Local runtime request failed; inspect before retrying")
        return result.stdout.strip()

    def _document(self, *args):
        response = self._docker(*args, "--format", "{{json .}}")
        try:
            value = json.loads(response)
        except ValueError as exc:
            raise ContractError("Unexpected VM runtime response") from exc
        if type(value) is not dict:
            raise ContractError("Unexpected VM runtime response")
        return value

    def _owned(self, resource):
        labels = resource.get("Labels") or {}
        return all(labels.get("io.sova." + key) == value for key, value in self.scope.items())

    def _host_and_network(self):
        spec = self.registration
        info = self._document("info")
        architecture = {"aarch64": "arm64", "x86_64": "amd64"}.get(
            info.get("Architecture"), info.get("Architecture")
        )
        if (info.get("ID"), info.get("OSType"), architecture) != (
            spec["daemon_id"], "linux", self.profile.architecture
        ):
            raise ContractError("Local runtime host or Linux architecture differs")
        docker_version = info.get("ServerVersion")
        if dict(self.profile.versions).get("docker") != docker_version:
            raise ContractError("Linux VM Docker version differs from the registered profile")
        version = re.match(r"([0-9]+)\.", str(docker_version))
        if version is None or int(version[1]) < 28:
            raise ContractError("Docker Engine 28 or newer required for loopback publishing")
        network = self._document("network", "inspect", spec["network_id"])
        options = network.get("Options") or {}
        if (network.get("Id") != spec["network_id"] or network.get("Driver") != "bridge"
                or network.get("Internal") is not False or network.get("Scope") != "local"
                or network.get("EnableIPv6") is not False
                or options.get("com.docker.network.bridge.gateway_mode_ipv4", "nat") != "nat"
                or options.get("com.docker.network.bridge.enable_ip_masquerade") != "false"
                or "com.docker.network.bridge.trusted_host_interfaces" in options
                or not self._owned(network)):
            raise ContractError("Exact application-owned bridge without egress masquerade required")
        if spec["config_volume"] is not None:
            volume = self._document("volume", "inspect", spec["config_volume"])
            if (volume.get("Name") != spec["config_volume"] or volume.get("Driver") != "local"
                    or volume.get("Scope") != "local" or volume.get("Options")
                    or not self._owned(volume)):
                raise ContractError("Exact application-owned local configuration volume required")
        return network["Name"]

    def _container(self):
        found = self._docker(
            "container", "ls", "--all", "--no-trunc",
            "--filter", f"name=^/{self.name}$", "--format", "{{.ID}}",
        )
        if not found:
            return None
        if not _ID.fullmatch(found):
            raise ContractError("Ambiguous VM workload container identity")
        return self._document("container", "inspect", found)

    def _validate_container(self, observed, network_name):
        spec = self.registration
        config, host = observed["Config"], observed["HostConfig"]
        network = observed["NetworkSettings"]["Networks"] or {}
        port = f'{spec["container_port"]}/tcp'
        bindings = {port: [{"HostIp": "127.0.0.1", "HostPort": str(spec["host_port"])}]}
        expected_mount = spec["config_volume"]
        mounts = observed.get("Mounts") or []
        if expected_mount is not None:
            mounts_match = (len(mounts) == 1 and
                            (mounts[0].get("Type"), mounts[0].get("Name"),
                             mounts[0].get("Destination"), mounts[0].get("RW"))
                            == ("volume", expected_mount, "/run/sova", False))
        else:
            mounts_match = not mounts
        state = observed["State"]
        if (_has_engine_healthcheck(config)
                and config["Healthcheck"].get("Timeout", 0) < _HEALTH_TIMEOUT_NS):
            raise ContractError("VM workload engine health deadline differs")
        if (observed.get("Name") != "/" + self.name or not _ID.fullmatch(observed["Id"])
                or observed.get("Image") != spec["image_id"]
                or any((config.get("Labels") or {}).get(key) != val for key, val in self.labels.items())):
            raise ContractError("Existing VM workload image or ownership differs")
        if (config.get("User") != "10001:10001" or host.get("ReadonlyRootfs") is not True
                or host.get("Privileged") is not False or host.get("CapDrop") != ["ALL"]
                or host.get("CapAdd") or not set(host.get("SecurityOpt") or ()).intersection(
                    {"no-new-privileges", "no-new-privileges=true"}
                ) or host.get("PidsLimit") != 64 or host.get("Memory") != _MEMORY
                or host.get("NanoCpus") != 10**9 or host.get("PublishAllPorts")
                or host.get("RestartPolicy", {}).get("Name") not in ("no", "")
                or host.get("PortBindings") != bindings or not mounts_match):
            raise ContractError("Existing VM workload settings differ from the registration")
        if host.get("NetworkMode") not in (network_name, spec["network_id"]):
            raise ContractError("Existing VM workload network mode differs")
        if set(network) - {network_name} or (
            state["Running"] and network.get(network_name, {}).get("NetworkID") != spec["network_id"]
        ):
            raise ContractError("Existing VM workload network attachments differ")
        if state["Running"] and observed["NetworkSettings"].get("Ports") != bindings:
            # Extra unpublished EXPOSE entries can appear as null values.
            published = {key: value for key, value in
                         (observed["NetworkSettings"].get("Ports") or {}).items() if value}
            if published != bindings:
                raise ContractError("Running VM port binding differs")

    def prepare(self):
        """Start only the registered candidate. Conflicts are held for review."""
        network_name = self._host_and_network()
        spec = self.registration
        config_volume = spec["config_volume"]
        current = self._container()
        if current is None:
            image = self._document("image", "inspect", spec["image_id"])
            if (image.get("Id") != spec["image_id"] or image.get("Os") != "linux"
                    or image.get("Architecture") != self.profile.architecture
                    or image["Config"].get("Volumes")):
                raise ContractError("Preloaded native image without implicit volumes required")
            args = [
                "container", "create", "--name", self.name, "--pull", "never",
                "--network", spec["network_id"], "--restart", "no",
                "--user", "10001:10001", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges=true", "--pids-limit", "64",
                "--memory", "256m", "--cpus", "1",
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
                "--publish", f'127.0.0.1:{spec["host_port"]}:{spec["container_port"]}/tcp',
            ]
            if _has_engine_healthcheck(image["Config"]):
                # Docker's outer deadline includes spawning the probe. The
                # image's HTTP timeout remains in effect inside that process.
                args.extend(("--health-timeout", "10s", "--health-start-period", "20s"))
            for key, value in self.labels.items():
                args.extend(("--label", f"{key}={value}"))
            if config_volume is not None:
                args.extend(("--mount", f"type=volume,src={config_volume},dst=/run/sova,readonly,volume-nocopy"))
            created_id = self._docker(*args, spec["image_id"])
            if not _ID.fullmatch(created_id):
                raise ContractError("Local runtime create result is uncertain")
            current = self._document("container", "inspect", created_id)
        if self._host_and_network() != network_name:
            raise ContractError("VM network changed during preparation")
        self._validate_container(current, network_name)
        if current["State"]["Status"] == "created":
            self._docker("container", "start", current["Id"])
        elif current["State"]["Status"] != "running":
            raise ContractError("Existing VM workload is held after a lifecycle change")
        return self.inspect()

    def inspect(self):
        """Read back live state and a loopback request without authorizing migration."""
        network_name = self._host_and_network()
        observed = self._container()
        current = "absent"
        if observed is not None:
            self._validate_container(observed, network_name)
            current = observed["State"]["Status"]
        health_status = None
        engine_health = "not_observed"
        if current == "running":
            connection = http.client.HTTPConnection("127.0.0.1", self.registration["host_port"], timeout=2)
            try:
                connection.request("GET", self.registration["health_path"], headers={"Connection": "close"})
                health_status = connection.getresponse().status
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            # A replaced/restarted container invalidates the loopback sample.
            after = self._container()
            if after is None or (after["Id"], after["State"]["Status"], after["State"]["StartedAt"]) != (
                observed["Id"], "running", observed["State"]["StartedAt"]
            ):
                raise ContractError("VM workload changed during observation")
            self._validate_container(after, network_name)
            if _has_engine_healthcheck(after["Config"]):
                engine_health = (after["State"].get("Health") or {}).get("Status", "unknown")
            else:
                engine_health = "not_configured"
        self._current()
        return {
            **self.scope, "compute_backend": BACKEND, "profile_digest": self.profile.fingerprint,
            "image_id": observed["Image"] if observed else None,
            "container_state": current, "health_status": health_status, "engine_health": engine_health,
            "runtime_healthy": (
                current == "running" and engine_health in {"healthy", "not_configured"}
                and health_status is not None and 200 <= health_status < 300
            ),
            "observed_at": utc(self.clock()).isoformat(), "authorizes_execution": False,
        }
