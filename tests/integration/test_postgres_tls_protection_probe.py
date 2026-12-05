"""Exercise PostgreSQL SSL negotiation, actual TLS and protection-gate evidence."""

from contextlib import contextmanager, ExitStack
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import json
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import subprocess
from threading import Thread

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from sova.adapters.ed25519_evidence import Ed25519EvidenceSigner, Ed25519EvidenceVerifier
from sova.adapters.tls_protection_probe import PostgresTLSPeer, observe_postgres_tls, REQUIREMENT, VERIFIER
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.evidence import VerificationResult
from sova.domain.governance import ControlFamily
from sova.domain.protection_parity import (Availability, ProtectionEndpoint, ProtectionPolicy,
                                          ProtectionRequirement, assess_protection)
from sova.domain.signed_evidence import VerifierTrust
from sova.interfaces.cli import main


@contextmanager
def tls_listener(path, scope, hostname, *, response=b"S", disconnect_attempts=()):
    path.mkdir(mode=0o700)
    key, cert = path / "key.pem", path / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", f"/CN={hostname}", "-addext", f"subjectAltName=DNS:{hostname}",
                    "-keyout", str(key), "-out", str(cert)], capture_output=True, check=True, timeout=10)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    attempts = []

    class Handler(BaseRequestHandler):
        def handle(self):
            expected_request = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
            self.request.settimeout(2)
            data = self.request.recv(8, socket.MSG_WAITALL)
            attempts.append(data)
            if data != expected_request or len(attempts) in disconnect_attempts:
                return
            self.request.sendall(response)
            if response == b"S":
                try:
                    with context.wrap_socket(self.request, server_side=True):
                        pass
                except ssl.SSLError:
                    pass  # The negative control closes the TLS handshake.

    with ThreadingTCPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        thread.start()
        try:
            yield PostgresTLSPeer(scope, "127.0.0.1", server.server_address[1], hostname, cert.read_text()), attempts
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


def policy_for(source, target, now):
    def endpoint(peer, provider):
        return ProtectionEndpoint(peer.scope, provider, "postgres-tls", Availability.AVAILABLE,
                                  Availability.AVAILABLE, "a" * 64, peer.configuration_digest, "d" * 64, VERIFIER)

    req = ProtectionRequirement(REQUIREMENT, ControlFamily.ENCRYPTION, "verify-peer-identity",
                                endpoint(source, "aws"), endpoint(target, "onprem"))
    return ProtectionPolicy(source.scope.tenant_id, source.scope.application_id, 1, (req,),
                            now - timedelta(seconds=1), now + timedelta(seconds=90))


def test_tls_certificate_controls_produce_exact_independent_evidence(tmp_path, capsys):
    now = datetime.now(UTC)
    source_scope = ResourceScope("tenant", "orders", "aws-env", "aws-db")
    target_scope = ResourceScope("tenant", "orders", "vm-env", "vm-db")
    with ExitStack() as stack:
        source, source_packets = stack.enter_context(tls_listener(tmp_path / "source", source_scope, "aws.db.test"))
        target, target_packets = stack.enter_context(tls_listener(tmp_path / "target", target_scope, "vm.db.test"))
        policy = policy_for(source, target, now)
        with pytest.raises(ContractError, match="does not match"):
            observe_postgres_tls(policy, "source", replace(source, port=target.port), lambda: now)
        assert not source_packets and not target_packets
        records = []
        for side, peer in (("source", source), ("target", target)):
            measurement, evidence = observe_postgres_tls(policy, side, peer, lambda: now)
            assert evidence.result == VerificationResult.PASS
            assert evidence.valid_until == policy.valid_until
            assert measurement["checks"]["wrong_hostname"]["outcome"] == "certificate_refused"
            assert measurement["checks"]["untrusted_issuer"]["outcome"] == "certificate_refused"
            records.append(evidence)
        assert len(source_packets) == len(target_packets) == 4
        policy_path, peer_path, ca_path = (tmp_path / name for name in ("policy.json", "peer.json", "ca.pem"))
        for path, content in ((policy_path, json.dumps(policy.document)), (peer_path, json.dumps({
            "address": target.address, "port": target.port, "hostname": target.hostname,
        })), (ca_path, target.ca_pem)):
            path.write_text(content)
            path.chmod(0o600)
        args = ["observe-postgres-tls", "--side", "target", "--policy", str(policy_path), "--peer", str(peer_path),
                "--ca-file", str(ca_path), "--policy-digest"]
        assert main(args + ["f" * 64]) == 2
        assert len(target_packets) == 4
        capsys.readouterr()
        assert main(args + [policy.fingerprint]) == 0
        proof = json.loads(capsys.readouterr().out)
        assert proof["observation"]["policy_digest"] == policy.fingerprint
        assert proof["unsigned_evidence"]["result"] == "pass"
        assert "signature" not in proof["unsigned_evidence"]

    signer = Ed25519EvidenceSigner(Ed25519PrivateKey.generate(), issuer_id="tls-observer", key_id="separate-key")
    trust = VerifierTrust(signer.issuer_id, signer.key_id, signer.public_key_hex, (source_scope, target_scope),
                          (VERIFIER,), now - timedelta(seconds=1), policy.valid_until)
    verifier = Ed25519EvidenceVerifier(lambda issuer, key: trust if (issuer, key) == (signer.issuer_id, signer.key_id) else None)
    for evidence in records:
        assert verifier.verify(signer.sign(evidence, issued_at=now), expected_record=evidence, now=now) == evidence
    assert not assess_protection(policy, (records[0],), now=now)["accepted"]
    assert assess_protection(policy, tuple(records), now=now)["accepted"]


@pytest.mark.parametrize("reply,disconnect,expected", [
    (b"S", (2,), VerificationResult.UNKNOWN),
    (b"N", (), VerificationResult.FAIL),
])
def test_transport_failure_and_tls_refusal_are_distinct(tmp_path, reply, disconnect, expected):
    source_scope = ResourceScope("tenant", "orders", "aws-env", "aws-db")
    target_scope = ResourceScope("tenant", "orders", "vm-env", "vm-db")
    now = datetime.now(UTC)
    with tls_listener(tmp_path / "source", source_scope, "aws.db.test", response=reply,
                      disconnect_attempts=disconnect) as (source, _):
        policy = policy_for(source, replace(source, scope=target_scope), now)
        _, evidence = observe_postgres_tls(policy, "source", source, lambda: now)
        assert evidence.result == expected
        assert not assess_protection(policy, (evidence,), now=now)["accepted"]
