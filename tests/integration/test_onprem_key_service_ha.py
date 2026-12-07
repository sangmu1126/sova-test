"""Isolated OpenBao quorum test with actual TLS and the existing app cipher."""

from contextlib import ExitStack
from datetime import UTC, datetime
from hashlib import file_digest
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import time
from uuid import uuid4

import pytest
from examples.consultation.objects import ObjectUnavailable
from examples.consultation.onprem_objects import TransitCipher
from qualification_postgres import certificates
from test_onprem_object_encryption import gateway_call, until


def free_ports(count):
    with ExitStack() as reservations:
        listeners = [reservations.enter_context(socket.socket()) for _ in range(count)]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]


class RaftNode:
    def __init__(self, *, group, directory, ports, binary, tls):
        directory.mkdir(mode=0o700)
        self.directory, self.binary, self.tls = directory, binary, tls
        self.name = directory.name
        api, peer = ports
        self.address = f"https://localhost:{api}"
        storage = directory / "storage"
        storage.mkdir(mode=0o700)
        self.config = directory / "bao.hcl"
        self.config.write_text(
            f'api_addr = "{self.address}"\ncluster_addr = "https://127.0.0.1:{peer}"\n'
            'disable_standby_reads = true\n'
            f'storage "raft" {{\n path = "{storage}"\n node_id = "{self.name}"\n}}\n'
            f'listener "tcp" {{\n address = "127.0.0.1:{api}"\n cluster_address = "127.0.0.1:{peer}"\n'
            f' tls_cert_file = "{group / "server/server.pem"}"\n tls_key_file = "{group / "server/server-key.pem"}"\n'
            '}\n'
        )
        self.log = None
        self.process = None

    def request(self, path, payload=None, token=None, *, timeout=3):
        return gateway_call(self.address, self.tls, path, payload, token, timeout=timeout)

    def health(self):
        try:
            return self.request("sys/health", timeout=1)[0]
        except (OSError, ValueError):
            return None

    def start(self, expected):
        assert self.process is None or self.process.poll() is not None
        self.log = (self.directory / "bao.log").open("a")
        self.process = subprocess.Popen(
            [str(self.binary), "server", "-config", str(self.config)], stdout=self.log, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, env={"PATH": os.environ["PATH"], "HOME": str(self.directory)},
        )
        until(lambda: self.health() == expected, seconds=20, message="Disposable key service did not become reachable")

    def stop(self, *, abrupt=False):
        if self.process is not None and self.process.poll() is None:
            if abrupt:
                self.process.kill()
            else:
                self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        if self.log is not None:
            self.log.close()


def test_native_key_service_preserves_transit_after_leader_loss_and_withholds_without_quorum(tmp_path):
    location = os.environ.get("SOVA_TEST_OPENBAO_HA_REPORT")
    if location is None:
        pytest.skip("Explicit disposable key service qualification required")
    report_path = Path(location)
    assert report_path.is_absolute() and not report_path.exists() and report_path.parent.is_dir()
    binary = Path(os.environ["SOVA_TEST_OPENBAO_BINARY"])
    assert binary.is_absolute() and os.access(binary, os.X_OK)
    with binary.open("rb") as executable:
        identity = file_digest(executable, "sha256").hexdigest()
    assert identity == os.environ["SOVA_TEST_OPENBAO_BINARY_SHA256"]
    root = tmp_path.resolve()
    root.chmod(0o700)
    certificates(root)
    ca_file = root / "ca.pem"
    tls = ssl.create_default_context(cafile=str(ca_file))
    ports = free_ports(6)
    nodes = [RaftNode(group=root, directory=root / f"raft-{i + 1}", ports=ports[i * 2:i * 2 + 2],
                      binary=binary, tls=tls) for i in range(3)]
    initial, recovered_peer, fixed_client = nodes
    results = {"version": 1, "started_at": datetime.now(UTC).isoformat(), "binary_sha256": identity,
               "isolated_processes": 3, "scope": "shared-host loopback, separate TLS Raft processes and stores",
               "standby_local_reads_disabled": True,
               "independent_availability_zones": False, "operational_qualification_issued": False}

    def active(candidates):
        leaders = [node for node in candidates if node.health() == 200]
        return leaders[0] if len(leaders) == 1 else None

    def check_consensus(node, token):
        status, config = node.request("sys/storage/raft/configuration", token=token)
        return status == 200 and len([server for server in config["data"]["config"]["servers"] if server["voter"]]) == 3

    def readable(cipher, attachment, ciphertext, expected, denied):
        try:
            assert cipher.decrypt(attachment, ciphertext) == expected
            return True
        except ObjectUnavailable as failure:
            reason = failure.args[0] if failure.args else "unknown"
            if reason in {"transit_timeout", "transit_transport", "transit_unavailable", "transit_denied"}:
                denied.append(reason)
                return False
            raise

    try:
        initial.start(501)
        status, bootstrap = initial.request("sys/init", {"secret_shares": 1, "secret_threshold": 1}, timeout=20)
        assert status == 200, "Disposable key service failed to initialize"
        root_token, key = bootstrap["root_token"], bootstrap["keys"][0]
        del bootstrap
        assert initial.request("sys/unseal", {"key": key})[0] == 200
        until(lambda: active([initial]), seconds=20, message="First Raft node did not become active")
        for peer in (recovered_peer, fixed_client):
            peer.start(501)
            join, _ = peer.request("sys/storage/raft/join", {
                "leader_api_addr": initial.address, "leader_ca_cert": ca_file.read_text(),
            }, timeout=15)
            assert join == 200, "Peer join request failed"
            assert peer.request("sys/unseal", {"key": key})[0] == 200
            until(lambda: peer.health() == 429, seconds=20, message="Joined Raft node did not become standby")
        until(lambda: check_consensus(initial, root_token), seconds=20, message="Three voting peers are required")
        assert initial.request("sys/mounts/transit", {"type": "transit"}, root_token)[0] == 204
        assert initial.request("transit/keys/attachments", {"derived": True, "exportable": False,
                               "allow_plaintext_backup": False}, root_token)[0] in (200, 204)
        roles = {"policy": '\n'.join(f'path "transit/{operation}/attachments" {{ capabilities = ["update"] }}'
                                     for operation in ("encrypt", "decrypt"))}
        assert initial.request("sys/policies/acl/attachment-app", roles, root_token)[0] == 204
        status, token = initial.request("auth/token/create", {"policies": ["attachment-app"],
                                        "ttl": "10m", "no_default_policy": True}, root_token)
        assert status == 200
        app_token = token["auth"]["client_token"]
        token_file = root / "app-token"
        token_file.touch(mode=0o600)
        token_file.write_text(app_token)
        cipher = TransitCipher(endpoint=fixed_client.address, ca_file=ca_file, token_file=token_file, mount="transit",
                               key="attachments", scope="tenant-a/consultation")
        attachment, plaintext = str(uuid4()), b"isolated application attachment"
        sealed = cipher.encrypt(attachment, plaintext)
        assert cipher.decrypt(attachment, sealed) == plaintext
        assert fixed_client.health() == 429
        results["standby_forwarded_first_read"] = True
        started = time.monotonic()
        initial.stop(abrupt=True)
        failures = []
        until(lambda: readable(cipher, attachment, sealed, plaintext, failures)
              and active([recovered_peer, fixed_client]),
              seconds=25, message="Pre-existing ciphertext did not survive leader loss")
        results.update(leader_process_exited=initial.process.poll() is not None,
                       same_endpoint_and_content_after_leader_loss=True,
                       leader_loss_to_readable_ms=round((time.monotonic() - started) * 1000),
                       observed_transition_read_failures=failures)
        assert fixed_client.request("transit/keys/attachments", token=app_token)[0] == 403

        recovered_peer.stop(abrupt=True)
        until(lambda: fixed_client.health() in (429, 474), seconds=25,
              message="Lone key-service node did not report standby")
        unavailable = []
        for _ in range(3):
            assert not readable(cipher, attachment, sealed, plaintext, unavailable)
        results["read_failures_without_quorum"] = unavailable

        recovered_peer.start(503)
        assert recovered_peer.request("sys/unseal", {"key": key})[0] == 200
        leader = until(lambda: active([recovered_peer, fixed_client]), seconds=25,
                       message="Fresh quorum did not elect a leader")
        assert check_consensus(leader, root_token)
        assert cipher.decrypt(attachment, sealed) == plaintext
        assert leader.request("transit/keys/attachments/rotate", {}, root_token)[0] in (200, 204)
        rotated = cipher.encrypt(str(uuid4()), b"new content")
        assert sealed.startswith(b"vault:v1:") and rotated.startswith(b"vault:v2:")
        assert cipher.decrypt(attachment, sealed) == plaintext
        assert fixed_client.request("transit/keys/attachments", token=app_token)[0] == 403
        results["old_ciphertext_read_after_quorum_restore_and_rotation"] = True
    finally:
        for node in reversed(nodes):
            node.stop()
        results["run_owned_processes_removed"] = all(node.process is None or node.process.poll() is not None for node in nodes)
        with os.fdopen(os.open(report_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            json.dump(results, file, indent=2)
