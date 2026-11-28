"""Renew entry TLS and verify the existing route without changing its selector."""
import argparse
import base64
from datetime import UTC, datetime, timedelta
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from environment_lifecycle import Refused, RUN, SERVICE_UID, atomic_json
from import_target_images import CONFIG, KUBECTL, guest, identity
from sova.adapters.kubernetes.gateway_route import http_side_observer


def prepare(inputs, output):
    item = json.loads((inputs / "identity.json").read_text())
    until, now = datetime.fromisoformat(item["expires_at"]), datetime.now(UTC)
    if item["run_id"] != RUN or not now < until <= now + timedelta(hours=8):
        raise Refused("Fresh bounded entry TLS input required")
    output.mkdir(mode=0o700, exist_ok=False)
    ca = x509.load_pem_x509_certificate((inputs / "pki/ca.pem").read_bytes())
    ca_key = serialization.load_pem_private_key((inputs / "pki/ca-key.pem").read_bytes(), password=None)
    if ca.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != ca_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise Refused("CA key binding differs")
    key = ec.generate_private_key(ec.SECP256R1())
    name = "entry." + RUN + ".sova.invalid"
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(until)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .sign(ca_key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    secret = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": "orders-entry-tls", "namespace": "sj-" + RUN,
              "labels": {"sova.run": RUN}}, "immutable": True,
              "data": {"entry.pem": base64.b64encode(pem).decode(), "ca.pem": base64.b64encode((inputs / "pki/ca.pem").read_bytes()).decode()}}
    atomic_json(output / "entry.json", {"run_id": RUN, "namespace": "sj-" + RUN,
                "expires_at": until.isoformat(), "certificate_sha256": cert.fingerprint(hashes.SHA256()).hex()})
    atomic_json(output / "resources.json", {"items": [secret]})


def verify(inputs, links, output):
    identity()
    service = json.loads(guest(KUBECTL, "--kubeconfig", CONFIG, "--request-timeout=10s", "-n", "sj-" + RUN,
                               "get", "svc", "orders-entry", "-o", "json"))
    selector = {"sova.run": RUN, "sova.role": "edge", "sova.side": "source"}
    if service["metadata"]["uid"] != SERVICE_UID or service["spec"]["selector"] != selector:
        raise Refused("Original source entry changed; never switch a live route during restart")
    output.mkdir(mode=0o700, exist_ok=False)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    known = links.parent / "known_hosts"
    argv = ["ssh", "-F", str(Path.home() / ".lima/sova-rke2-target/ssh.config"),
            "-o", "StrictHostKeyChecking=yes", "-o", "NoHostAuthenticationForLocalhost=no",
            "-o", "UserKnownHostsFile=" + str(known), "-o", "ControlMaster=no", "-o", "ControlPath=none",
            "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2",
            "-N", "-L", f"127.0.0.1:{port}:{service['spec']['clusterIP']}:8443", "lima-sova-rke2-target"]
    with (output / "ssh.log").open("xb") as log:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    record = {"pid": child.pid, "command_sha256": hashlib.sha256(subprocess.check_output(["ps", "-p", str(child.pid), "-o", "command="])).hexdigest(),
              "started": subprocess.check_output(["ps", "-p", str(child.pid), "-o", "lstart="], text=True).strip()}
    atomic_json(output / "process.json", record)
    observe = http_side_observer(f"https://127.0.0.1:{port}/healthz", header="X-Sova-Side",
                                sides={"source_orders": "source", "target_orders": "target"}, ca_file=str(inputs / "pki/ca.pem"))
    try:
        deadline = time.monotonic() + 30
        while True:
            if child.poll() is not None:
                raise Refused("Entry bridge exited")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    raise Refused("Entry bridge did not become ready") from None
                time.sleep(.1)
        answers = [observe() for _ in range(3)]
        if answers != ["source_orders"] * 3:
            raise Refused("Three fresh actual entry replies did not agree")
        after = json.loads(guest(KUBECTL, "--kubeconfig", CONFIG, "--request-timeout=10s", "-n", "sj-" + RUN,
                                 "get", "svc", "orders-entry", "-o", "json"))
        if after["metadata"]["uid"] != SERVICE_UID or after["spec"]["selector"] != selector:
            raise Refused("Entry identity changed during verification")
        atomic_json(output / "result.json", {"verified": True, "answers": answers, "service_uid": SERVICE_UID,
                    "port": port, "migration_complete": False})
    except BaseException:
        child.terminate()
        child.wait(timeout=8)
        raise


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("prepare", "verify"))
    p.add_argument("--inputs", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--connections", type=Path)
    a = p.parse_args()
    if a.mode == "prepare":
        prepare(a.inputs, a.output)
    else:
        if a.connections is None:
            raise Refused("Current verified connections required")
        verify(a.inputs, a.connections, a.output)


if __name__ == "__main__":
    main()
