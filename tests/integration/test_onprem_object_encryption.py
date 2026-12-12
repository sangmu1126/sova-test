"""An isolated OpenBao Transit process and the loopback S3 integration fixture."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
from pathlib import Path
import socket
import ssl
import subprocess
from threading import Event, Thread
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit
from uuid import uuid4

from botocore.exceptions import ClientError, ConnectionClosedError, SSLError as S3SSLError
import pytest
from urllib3.exceptions import SSLError as WrappedSSLError

from examples.consultation.objects import ObjectUnavailable
from examples.consultation.onprem_objects import OnPremS3Objects, TransitCipher, configured_onprem_objects
from examples.consultation.storage import Conflict
from test_consultation_workload import consultation as consultation_fixture

pytestmark = pytest.mark.s3
consultation = consultation_fixture
SCOPE = "tenant-a/consultation"
MOUNT = "trial-transit"
KEY = "attachments"
PREFIX = "attachments"


def gateway_call(
    endpoint, tls, path, payload=None, token=None, *, timeout=3, method=None
):
    target = urlsplit(endpoint)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Vault-Token"] = token
    with_closing = http.client.HTTPSConnection(
        target.hostname, target.port, context=tls, timeout=timeout
    )
    try:
        with_closing.request(
            method or ("GET" if payload is None else "POST"),
            "/v1/" + path,
            json.dumps(payload).encode() if payload is not None else None,
            headers,
        )
        response = with_closing.getresponse()
        body = response.read(65537)
        return response.status, json.loads(body) if body else {}
    finally:
        with_closing.close()


def certificate(path):
    cert, key = path / "ca.pem", path / "key.pem"
    config = path / "openssl.cnf"
    config.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=extensions\nprompt=no\n"
        "[dn]\nCN=localhost\n[extensions]\nsubjectAltName=DNS:localhost\n"
        "basicConstraints=critical,CA:TRUE\n"
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-x509",
            "-days",
            "1",
            "-config",
            str(config),
            "-out",
            str(cert),
            "-keyout",
            str(key),
        ],
        check=True,
        capture_output=True,
        timeout=15,
    )
    key.chmod(0o600)
    return cert, key


@pytest.fixture
def transit(tmp_path, request):
    binary = os.environ.get("SOVA_TEST_OPENBAO_BINARY")
    if not binary:
        pytest.skip("Verified OpenBao binary required for isolated Transit test")
    if not Path(binary).is_absolute() or not os.access(binary, os.X_OK):
        pytest.fail("Absolute executable OpenBao binary required")
    tmp_path.chmod(0o700)
    ca_file, key_file = certificate(tmp_path)
    context = ssl.create_default_context(cafile=str(ca_file))
    client_tls = ""
    if (getattr(request, "param", None) == "require-client"
            or os.environ.get("SOVA_TEST_AGENT_MTLS") == "1"):
        (client_ca, _), admin_pair, *_ = request.getfixturevalue("transit_client_identity")
        context.load_cert_chain(*admin_pair)
        client_tls = f'  tls_client_ca_file = "{client_ca}"\n  tls_require_and_verify_client_cert = true\n'
    with socket.socket() as listener, socket.socket() as peer:
        listener.bind(("127.0.0.1", 0))
        peer.bind(("127.0.0.1", 0))
        port, peer_port = listener.getsockname()[1], peer.getsockname()[1]
    endpoint = f"https://localhost:{port}"
    backend = tmp_path / "storage"
    backend.mkdir(mode=0o700)
    config = tmp_path / "bao.hcl"
    audit = tmp_path / "audit.jsonl"
    config.write_text(
        f'api_addr = "{endpoint}"\ncluster_addr = "https://127.0.0.1:{peer_port}"\n'
        f'storage "raft" {{\n path = "{backend}"\n node_id = "local-trial"\n}}\n'
        f'listener "tcp" {{\n  address = "127.0.0.1:{port}"\n'
        f'  cluster_address = "127.0.0.1:{peer_port}"\n'
        f'  tls_cert_file = "{ca_file}"\n  tls_key_file = "{key_file}"\n{client_tls}}}\n'
        f'audit "file" "trial" {{\n options {{\n file_path = "{audit}"\n }}\n}}\n'
    )
    with (tmp_path / "bao.log").open("w") as log:
        proc = subprocess.Popen(
            [binary, "server", "-config", str(config)],
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env={"PATH": os.environ["PATH"], "HOME": str(tmp_path)},
        )
        try:
            end = time.monotonic() + 12
            while time.monotonic() < end and proc.poll() is None:
                try:
                    status, _ = gateway_call(endpoint, context, "sys/health")
                    if status == 501:
                        break
                except OSError:
                    pass
                time.sleep(0.2)
            else:
                pytest.fail("Isolated OpenBao did not start")
            status, init = gateway_call(
                endpoint,
                context,
                "sys/init",
                {"secret_shares": 1, "secret_threshold": 1},
                timeout=25,
            )
            assert status == 200, "OpenBao initialization failed"
            assert (
                gateway_call(
                    endpoint,
                    context,
                    "sys/unseal",
                    {"key": init["keys"][0]},
                    timeout=25,
                )[0]
                == 200
            )
            root_token = init["root_token"]
            del init

            def admin(path, payload=None, *, method=None):
                return gateway_call(
                    endpoint, context, path, payload, root_token, method=method
                )

            end = time.monotonic() + 25
            while time.monotonic() < end:
                status, health = gateway_call(endpoint, context, "sys/health")
                if status == 200 and health.get("standby") is False:
                    status, leader = gateway_call(endpoint, context, "sys/leader")
                    if status == 200 and leader.get("is_self") is True:
                        break
                time.sleep(0.3)
            else:
                pytest.fail("Isolated OpenBao did not become the active Raft node")
            assert admin(f"sys/mounts/{MOUNT}", {"type": "transit"})[0] == 204
            assert admin(
                f"{MOUNT}/keys/{KEY}",
                {
                    "type": "aes256-gcm96",
                    "derived": True,
                    "exportable": False,
                    "allow_plaintext_backup": False,
                },
            )[0] in {200, 204}
            assert (
                admin(
                    "sys/policies/acl/attachment-app",
                    {
                        "policy": "\n".join(
                            f'path "{MOUNT}/{operation}/{KEY}" {{ capabilities = ["update"] }}'
                            for operation in ("encrypt", "decrypt")
                        )
                    },
                )[0]
                == 204
            )

            def app_token():
                status, result = admin(
                    "auth/token/create",
                    {
                        "policies": ["attachment-app"],
                        "no_default_policy": True,
                        "ttl": "5m",
                    },
                )
                assert status == 200, "Scoped token creation failed"
                return result["auth"]["client_token"]

            token_file = tmp_path / "app-token"
            token_file.touch(mode=0o600)
            token_file.write_text(app_token())
            yield (
                endpoint,
                context,
                ca_file,
                key_file,
                token_file,
                audit,
                admin,
                app_token,
            )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def client_credential(path, *, common_name, ca, ca_key):
    cert, key, req = (path.with_suffix(ext) for ext in (".pem", ".key", ".csr"))
    extensions = path.with_suffix(".ext")
    extensions.write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n")
    subprocess.run(
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + common_name,
         "-keyout", str(key), "-out", str(req)],
        check=True, capture_output=True, timeout=15,
    )
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(req), "-CA", str(ca), "-CAkey", str(ca_key),
         "-set_serial", str(uuid4().int), "-days", "1", "-extfile", str(extensions), "-out", str(cert)],
        check=True, capture_output=True, timeout=15,
    )
    key.chmod(0o600)
    return cert, key


@pytest.fixture
def transit_client_identity(tmp_path):
    trust, other = tmp_path / "trusted-clients", tmp_path / "untrusted-clients"
    trust.mkdir(mode=0o700)
    other.mkdir(mode=0o700)
    ca, key = certificate(trust)
    outside_ca, outside_key = certificate(other)
    admin = client_credential(trust / "admin", common_name="operator", ca=ca, ca_key=key)
    first, replacement = (
        client_credential(trust / name, common_name="consultation", ca=ca, ca_key=key)
        for name in ("initial", "replacement")
    )
    untrusted = client_credential(other / "outside", common_name="consultation", ca=outside_ca, ca_key=outside_key)
    return (ca, key), admin, first, replacement, untrusted


@pytest.mark.parametrize("transit", ["require-client"], indirect=True)
def test_transit_client_certificate_is_required_and_rotates_without_app_restart(
    transit, transit_client_identity, tmp_path, monkeypatch,
):
    endpoint, _, ca_file, _, token_file, audit, admin, issue_token = transit
    _, _, first, replacement, untrusted = transit_client_identity
    mount = dict(endpoint=endpoint, ca_file=ca_file, token_file=token_file, mount=MOUNT, key=KEY, scope=SCOPE)
    no_client_identity = TransitCipher(**mount)
    attachment = str(uuid4())
    content = b"isolated consultation mTLS attachment"
    with pytest.raises(ObjectUnavailable, match="^transit_tls(_client_rejected|_interrupted)?$"):
        no_client_identity.encrypt(attachment, content)

    pem_file = tmp_path / "active-client.pem"

    def rotate(pair):
        replace_token(pem_file, "".join(path.read_text() for path in pair))

    rotate(first)
    client = TransitCipher(**mount, client_pem_file=pem_file)
    ciphertext = client.encrypt(attachment, content)
    assert client.decrypt(attachment, ciphertext) == content

    rotate(untrusted)
    with pytest.raises(ObjectUnavailable, match="^transit_tls(_client_rejected|_interrupted)?$"):
        client.decrypt(attachment, ciphertext)
    rotate(replacement)
    assert client.decrypt(attachment, ciphertext) == content

    from examples.consultation import onprem_objects

    open_original = onprem_objects.private_file

    def decrypt_requests():
        expected = f"{MOUNT}/decrypt/{KEY}"
        return sum(entry.get("type") == "request" and entry.get("request", {}).get("path") == expected
                   for entry in map(json.loads, audit.read_text().splitlines()))

    def force_swaps(count):
        opens = []

        @contextmanager
        def swap(path):
            with open_original(path) as source:
                attempt = len(opens) // 2
                if len(opens) % 2 == 0 and attempt < count:
                    rotate((first, replacement)[attempt])
                opens.append(True)
                yield source

        return swap, opens

    with monkeypatch.context() as fault:
        before = decrypt_requests()
        swap_once, opens = force_swaps(1)
        fault.setattr(onprem_objects, "private_file", swap_once)
        assert client.decrypt(attachment, ciphertext) == content
        assert len(opens) == 4
        assert decrypt_requests() == before + 1
        swap_twice, opens = force_swaps(2)
        fault.setattr(onprem_objects, "private_file", swap_twice)
        with pytest.raises(ObjectUnavailable, match="^transit_client_identity_unavailable$"):
            client.decrypt(attachment, ciphertext)
        assert len(opens) == 4
        assert decrypt_requests() == before + 1
    assert client.decrypt(attachment, ciphertext) == content

    pem_file.chmod(0o644)
    with pytest.raises(ObjectUnavailable, match="^transit_client_identity_unavailable$"):
        client.decrypt(attachment, ciphertext)
    pem_file.chmod(0o600)
    alias = tmp_path / "alias.pem"
    pem_file.rename(alias)
    pem_file.symlink_to(alias)
    with pytest.raises(ObjectUnavailable, match="^transit_client_identity_unavailable$"):
        client.decrypt(attachment, ciphertext)
    pem_file.unlink()
    alias.rename(pem_file)
    assert client.decrypt(attachment, ciphertext) == content

    assert admin("auth/token/revoke", {"token": token_file.read_text()})[0] == 204
    with pytest.raises(ObjectUnavailable, match="^transit_denied$"):
        client.decrypt(attachment, ciphertext)
    replace_token(token_file, issue_token())
    assert client.decrypt(attachment, ciphertext) == content


def until(check, *, seconds, message):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.15)
    pytest.fail(message)


def unavailable_reason(error):
    code = error.args[0] if isinstance(error, ObjectUnavailable) and error.args else None
    if isinstance(code, str) and code in {
        "transit_credential_invalid", "transit_denied", "transit_unavailable", "transit_invalid_reply",
        "transit_timeout", "transit_transport", "transit_tls", "transit_tls_peer_identity", "transit_ca_unavailable",
        "transit_tls_client_rejected", "transit_tls_interrupted", "transit_tls_peer_error",
        "transit_credential_unavailable", "transit_client_identity_unavailable",
        "s3_write_denied", "s3_write_unavailable", "s3_write_transport", "s3_write_unconfirmed", "s3_write_tls",
        "s3_write_tls_peer_identity", "s3_write_tls_interrupted",
        "s3_read_metadata_invalid", "s3_read_integrity_failed", "s3_read_denied", "s3_read_not_found",
        "s3_read_unavailable", "s3_read_transport", "s3_read_tls", "s3_read_connection",
        "s3_read_tls_peer_identity", "s3_read_tls_interrupted",
        "s3_read_timeout", "s3_read_interrupted", "attachment_ciphertext_invalid",
        "s3_credentials_unavailable",
    }:
        return code
    return "other_io"


def observe_sdk_tls_error(error):
    if not isinstance(error, S3SSLError):
        return None
    transport = error.kwargs.get("error")
    layers = []
    for _ in range(4):
        if isinstance(transport, WrappedSSLError) and len(transport.args) == 1:
            layers.append("urllib3_ssl_error")
            transport = transport.args[0]
            continue
        break
    fields = {"layers": layers, "transport_type": type(transport).__name__}
    if isinstance(transport, OSError) and type(transport.errno) is int:
        fields["errno"] = transport.errno
    if isinstance(transport, ssl.SSLError):
        reason = transport.reason
        if type(reason) is str and re.fullmatch(r"[A-Z0-9_]{1,64}", reason):
            fields["openssl_reason"] = reason
    return fields


def verify_agent_during_expiry(
    cipher, token, identity, content, ciphertext, *, check_objects=None, attachment_progress=None
):
    raw_seconds = os.environ.get("SOVA_TEST_AGENT_SOAK_SECONDS")
    if not raw_seconds:
        return
    seconds = int(raw_seconds)
    interval = int(os.environ.get("SOVA_TEST_AGENT_SOAK_INTERVAL", "12"))
    path = Path(os.environ["SOVA_TEST_AGENT_SOAK_REPORT"])
    if not 45 <= seconds <= 28800 or not 1 <= interval <= 12 or not path.is_absolute() or path.exists():
        pytest.fail("Bounded native Agent duration, interval and a fresh absolute report path required")
    began = time.monotonic()
    previous = token.read_bytes()
    rounds = changes = unavailable = 0
    failures, reasons = {}, {}
    unconfirmed_readback_reasons = {}
    failure_samples = []
    last_round = began
    max_probe_gap = 0.0
    state = "running"
    step = "agent_token_read"

    def observe_stage(stage):
        nonlocal step
        step = stage

    def record():
        result = {"state": state, "planned_seconds": seconds, "probe_interval_seconds": interval,
                  "elapsed_seconds": int(time.monotonic() - began),
                  "successful_rounds": rounds, "unavailable_rounds": unavailable, "credential_changes_observed": changes,
                  "s3_attachment_rounds": check_objects is not None, "unavailable_by_step": failures,
                  "unavailable_reasons_by_step": reasons, "failure_samples": failure_samples,
                  "unconfirmed_write_readback_reasons": unconfirmed_readback_reasons,
                  "failure_samples_truncated": unavailable > len(failure_samples),
                  "maximum_probe_gap_seconds": round(max_probe_gap, 3)}
        if attachment_progress is not None:
            result["attachment_progress"] = attachment_progress()
        temporary = path.with_suffix(".tmp")
        with temporary.open("x", encoding="utf-8") as output:
            os.fchmod(output.fileno(), 0o600)
            json.dump(result, output, sort_keys=True)
            output.write("\n")
        temporary.replace(path)

    record()
    try:
        while (observed := time.monotonic()) < began + seconds:
            max_probe_gap = max(max_probe_gap, observed - last_round)
            last_round = observed
            step = "agent_token_read"
            current = None
            try:
                current = token.read_bytes()
                if current != previous:
                    changes += 1
                    previous = current
                step = "existing_ciphertext"
                assert cipher.decrypt(identity, ciphertext) == content
                step = "new_ciphertext"
                assert cipher.decrypt(identity, cipher.encrypt(identity, content)) == content
                if check_objects is not None:
                    observe_stage("attachment_prepare")
                    check_objects(rounds, observe_stage)
                rounds += 1
            except (ObjectUnavailable, OSError) as exc:
                unavailable += 1
                failures[step] = failures.get(step, 0) + 1
                reason = unavailable_reason(exc)
                observed_reasons = reasons.setdefault(step, {})
                observed_reasons[reason] = observed_reasons.get(reason, 0) + 1
                readback_reason = None
                if reason == "s3_write_unconfirmed":
                    readback_reason = unavailable_reason(exc.__cause__)
                    unconfirmed_readback_reasons[readback_reason] = (
                        unconfirmed_readback_reasons.get(readback_reason, 0) + 1
                    )
                if len(failure_samples) < 128:
                    changed = None
                    if current is not None:
                        try:
                            changed = token.read_bytes() != current
                        except OSError:
                            pass
                    sample = {"elapsed_seconds": round(time.monotonic() - began, 3),
                              "stage": step, "reason": reason,
                              "credential_file_changed_since_round_begin": changed}
                    if readback_reason is not None:
                        sample["readback_reason"] = readback_reason
                    if attachment_progress is not None:
                        sample["attachment_progress"] = attachment_progress()
                    failure_samples.append(sample)
            record()
            remaining = began + seconds - time.monotonic()
            if remaining > 0:
                time.sleep(min(interval, remaining))
        max_probe_gap = max(max_probe_gap, time.monotonic() - last_round)
        assert changes >= 1 and unavailable == 0
        assert max_probe_gap <= 30, "Agent soak has an unobserved interval"
    except BaseException:
        state = "failed"
        record()
        raise
    state = "passed"
    record()


@pytest.mark.parametrize("serve_attachments", [False, True], ids=["transit-only", "attachments"])
def test_native_agent_renews_and_reauthenticates_with_the_registered_leaf(transit, tmp_path, request, serve_attachments):
    endpoint, _, ca, ca_key, manual_token, audit, admin, _ = transit
    attached = request.getfixturevalue("protected_store") if serve_attachments else None
    profile = Path(__file__).resolve().parents[2] / "examples/consultation/openbao-agent.hcl"
    strict_transport = os.environ.get("SOVA_TEST_AGENT_MTLS") == "1"
    signer_ca, signer_key = request.getfixturevalue("transit_client_identity")[0] if strict_transport else (ca, ca_key)
    original = client_credential(tmp_path / "first", common_name="consultation", ca=signer_ca, ca_key=signer_key)
    rotated = client_credential(tmp_path / "second", common_name="consultation", ca=signer_ca, ca_key=signer_key)
    cp, kp = (tmp_path / name for name in ("agent-client.pem", "agent-client.key"))
    cp.write_bytes(original[0].read_bytes())
    kp.touch(mode=0o600)
    kp.write_bytes(original[1].read_bytes())
    token = manual_token if attached is not None else tmp_path / "agent-sink.token"
    if attached is not None:
        # Discard the bootstrap token before starting the Agent. The app uses the
        # same configured path for all operations and only the Agent writes it.
        assert admin("auth/token/revoke", {"token": token.read_text()})[0] == 204
        token.unlink()
    config = tmp_path / "agent.hcl"
    rendered = profile.read_text()
    for default, path in {
        "https://openbao.internal:8200": endpoint,
        "/etc/consultation/agent/server-ca.pem": ca,
        "/etc/consultation/agent/workload.pem": cp,
        "/etc/consultation/agent/workload.key": kp,
        "/run/consultation-transit/token": token,
    }.items():
        rendered = rendered.replace(json.dumps(default), json.dumps(str(path)))
    config.write_text(rendered)
    role = "auth/consultation-workload/certs/consultation-transit"
    login = "auth/consultation-workload/login"
    assert admin("sys/auth/consultation-workload", {"type": "cert"})[0] == 204
    assert admin("sys/policies/acl/transit-renewal", {"policy":
        'path "auth/token/renew-self" { capabilities = ["update"] }'})[0] == 204

    def trust(leaf):
        response, _ = admin(role, {
            "certificate": leaf.read_text(), "allowed_common_names": ["consultation"],
            "token_policies": ["attachment-app", "transit-renewal"], "token_no_default_policy": True,
            "token_type": "service", "token_ttl": "7s", "token_max_ttl": "45s",
        })
        assert response == 204

    def for_leaf(pair):
        context = ssl.create_default_context(cafile=str(ca))
        context.load_cert_chain(*map(str, pair))
        return gateway_call(endpoint, context, login, {"name": "consultation-transit"})[0]

    app_client_pem = None
    if strict_transport:
        app_client_pem = tmp_path / "workload-identity.pem"
        if not attached:
            app_pair = request.getfixturevalue("transit_client_identity")[2]
            replace_token(app_client_pem, "".join(path.read_text() for path in app_pair))

    trust(original[0])
    assert for_leaf(rotated) in (400, 403)
    cipher = TransitCipher(endpoint=endpoint, ca_file=ca, token_file=token,
                           mount=MOUNT, key=KEY, scope=SCOPE, client_pem_file=app_client_pem)
    content = b"registered native agent credential rotation"
    identity = str(uuid4())
    key_version = 1
    app_rotations = 0
    s3_tls_diagnostic = None

    def observe_storage_request(caught_exception, attempts, **_):
        nonlocal s3_tls_diagnostic
        if diagnostic := observe_sdk_tls_error(caught_exception):
            s3_tls_diagnostic = diagnostic | {"sdk_attempts": attempts}

    if attached is not None:
        attached[0]._client.meta.events.register("needs-retry.s3", observe_storage_request)

    def check_objects(round_number, observe_stage):
        nonlocal key_version, app_rotations, s3_tls_diagnostic
        s3_tls_diagnostic = None
        objects, root, bucket = attached
        attachment = str(uuid4())
        if round_number // 15 + 1 > key_version:
            observe_stage("attachment_transit_key_rotate")
            assert admin(f"{MOUNT}/keys/{KEY}/rotate", {})[0] in {200, 204}
            key_version += 1
        if strict_transport and round_number // 60 > app_rotations:
            observe_stage("attachment_client_cert_replace")
            app_pair = request.getfixturevalue("transit_client_identity")[2 + (app_rotations + 1) % 2]
            replace_token(app_client_pem, "".join(path.read_text() for path in app_pair))
            app_rotations += 1
        observe_stage("attachment_write")
        objects.put(attachment, content)
        observe_stage("attachment_read_existing")
        assert objects.get(identity) == content
        observe_stage("attachment_read_new")
        assert objects.get(attachment) == content
        if round_number in (0, 15):
            observe_stage("attachment_ciphertext_inspection")
            with root.get_object(Bucket=bucket, Key=f"{PREFIX}/{attachment}")["Body"] as body:
                data = body.read()
            assert data.startswith(f"vault:v{key_version}:".encode()) and content not in data

    def attachment_progress():
        progress = {
            "s3_tls_path": (
                "direct" if attached[1].meta.endpoint_url.startswith("https://") else "relay"
            ),
            "transit_key_version": key_version,
            "transit_client_certificate_replacements": app_rotations,
        }
        if s3_tls_diagnostic is not None:
            progress["sdk_tls_diagnostic"] = s3_tls_diagnostic
        return progress

    def token_value():
        return token.read_text().strip() if token.is_file() else ""

    def renewal_seen():
        relevant = [entry for line in audit.read_text().splitlines()
                    if (entry := json.loads(line)).get("request", {}).get("path") == "auth/token/renew-self"]
        return any(entry.get("type") == "response" and not entry.get("error") for entry in relevant)

    with (tmp_path / "native-agent.log").open("w") as output:
        proc = subprocess.Popen(
            [os.environ["SOVA_TEST_OPENBAO_BINARY"], "agent", "-config", str(config)],
            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
            env={"PATH": os.environ["PATH"]}, cwd=tmp_path,
        )
        try:
            first = until(token_value, seconds=20, message="Scoped credential not issued by native OpenBao Agent")
            assert token.stat().st_mode & 0o777 == 0o600
            ciphertext = cipher.encrypt(identity, content)
            assert cipher.decrypt(identity, ciphertext) == content
            if attached is not None:
                attached[0].put(identity, content)
                assert attached[0].get(identity) == content
            info_status, info = admin("auth/token/lookup", {"token": first})
            assert info_status == 200 and set(info["data"]["policies"]) == {"attachment-app", "transit-renewal"}
            initial_context = ssl.create_default_context(cafile=str(ca))
            if strict_transport:
                initial_context.load_cert_chain(*original)
            assert gateway_call(endpoint, initial_context, f"{MOUNT}/keys/{KEY}", token=first)[0] == 403
            until(renewal_seen, seconds=20, message="Native Agent token renewal was not audited")

            assert admin(role, method="DELETE")[0] == 204
            assert admin("auth/token/revoke", {"token": first})[0] == 204
            with pytest.raises(ObjectUnavailable, match="^transit_denied$"):
                cipher.decrypt(identity, ciphertext)
            if attached is not None:
                with pytest.raises(ObjectUnavailable, match="^transit_denied$"):
                    attached[0].get(identity)
            for destination, source in zip((cp, kp), rotated, strict=True):
                staged = destination.with_suffix(".next")
                staged.touch(mode=0o600)
                staged.write_bytes(source.read_bytes())
                staged.replace(destination)
            trust(rotated[0])
            assert for_leaf(original) in (400, 403)
            replacement = until(lambda: (value := token_value()) and value != first and value, seconds=30,
                                message="Replacement certificate did not produce a new credential")
            assert cipher.decrypt(identity, ciphertext) == content
            replacement_context = ssl.create_default_context(cafile=str(ca))
            if strict_transport:
                replacement_context.load_cert_chain(*rotated)
            assert gateway_call(endpoint, replacement_context, f"{MOUNT}/keys/{KEY}", token=replacement)[0] == 403
            if attached is not None:
                assert attached[0].get(identity) == content
            verify_agent_during_expiry(
                cipher, token, identity, content, ciphertext,
                check_objects=check_objects if attached is not None else None,
                attachment_progress=attachment_progress if attached is not None else None,
            )
            output.flush()
            log = (tmp_path / "native-agent.log").read_text()
            assert first not in log and replacement not in log
            if strict_transport and (report := os.environ.get("SOVA_TEST_AGENT_SOAK_REPORT")):
                Path(report).with_suffix(".app-tls-rotations.json").write_text(json.dumps({
                    "client_certificate_required": True, "rotations": app_rotations,
                    "application_restart": False, "identity_keys_recorded": False,
                }) + "\n")
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(5)


def test_openbao_kv_rotation_revocation_and_audit(transit):
    endpoint, tls, _, _, _, audit, admin, _ = transit
    mount, policy = "trial-kv", "order-app"
    own_path = mount + "/data/orders"
    sibling_path = mount + "/data/sibling"
    previous, replacement, sibling_value = (secrets.token_hex(24) for _ in range(3))
    assert admin(f"sys/mounts/{mount}", {"type": "kv-v2"})[0] == 204
    # The newly mounted engine initializes versioned storage asynchronously.
    deadline = time.monotonic() + 20
    while admin(f"{mount}/config")[0] != 200:
        if time.monotonic() >= deadline:
            pytest.fail("Isolated OpenBao KV did not become ready")
        time.sleep(0.2)
    assert admin(
        f"sys/policies/acl/{policy}",
        {"policy": f'path "{own_path}" {{ capabilities = ["read"] }}'},
    )[0] == 204

    def issue():
        status, result = admin(
            "auth/token/create", {"policies": [policy], "no_default_policy": True, "ttl": "5m"}
        )
        assert status == 200
        assert 0 < result["auth"]["lease_duration"] <= 300
        return result["auth"]["client_token"]

    def update(path, version, value):
        return admin(path, {"options": {"cas": version}, "data": {"value": value}})

    def read(path, token, *, version=None):
        path = path if version is None else f"{path}?version={version}"
        return gateway_call(endpoint, tls, path, token=token)

    status, initial_write = update(own_path, 0, previous)
    assert status == 200, initial_write.get("errors")
    assert update(sibling_path, 0, sibling_value)[0] == 200
    assert admin(sibling_path)[0] == 200
    first = issue()
    status, response = read(own_path, first)
    assert status == 200 and response["data"]["metadata"]["version"] == 1
    assert response["data"]["data"]["value"] == previous
    assert read(sibling_path, first)[0] == 403

    assert update(own_path, 1, replacement)[0] == 200
    assert update(own_path, 1, previous)[0] == 400
    status, response = read(own_path, first)
    assert status == 200 and response["data"]["metadata"]["version"] == 2
    assert response["data"]["data"]["value"] == replacement
    assert read(own_path, first, version=1)[0] == 200
    destroy = f"{mount}/destroy/orders"
    assert gateway_call(endpoint, tls, destroy, {"versions": [1]}, token=first, method="PUT")[0] == 403
    assert admin(destroy, {"versions": [1]}, method="PUT")[0] == 204
    assert read(own_path, first, version=1)[0] == 404
    status, metadata = admin(mount + "/metadata/orders")
    assert status == 200 and metadata["data"]["versions"]["1"]["destroyed"] is True
    second = issue()
    assert admin("auth/token/revoke", {"token": first})[0] == 204
    assert read(own_path, first)[0] == 403
    status, response = read(own_path, second)
    assert status == 200 and response["data"]["data"]["value"] == replacement

    raw_audit = audit.read_text()
    for material in (previous, replacement, sibling_value, first, second):
        assert material not in raw_audit, "Sensitive material appeared in the audit sink"
    audit_records = [json.loads(raw) for raw in raw_audit.splitlines()]
    receipts = [item for item in audit_records if item.get("type") == "response"]
    assert any(item["request"]["path"] == sibling_path and item.get("error") for item in receipts)
    assert any(item["request"]["path"] == destroy and not item.get("error") for item in receipts)
    assert any(item["request"]["path"] == "auth/token/revoke" for item in receipts)


class ThreadedTLSStoreRelay(ThreadingHTTPServer):
    daemon_threads = False

    def __init__(self, handler, tls):
        super().__init__(("127.0.0.1", 0), handler)
        self.socket = tls.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def finish_request(self, request, address):
        # Bound each connection in its own worker so accepting new requests
        # does not wait for TLS negotiation on a previous connection.
        request.settimeout(5)
        try:
            request.do_handshake()
        except OSError:
            return  # The server closes the failed socket before handling any HTTP.
        super().finish_request(request, address)


class Relay(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def forward(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 <= size <= 3_000_000:
            self.send_error(413)
            return
        payload = self.rfile.read(size) if size else None
        connection = http.client.HTTPConnection(*self.server.gateway, timeout=5)
        try:
            connection.request(
                self.command,
                self.path,
                payload,
                {
                    key: value
                    for key, value in self.headers.items()
                    if key.lower() not in {"connection", "expect"}
                },
            )
            response = connection.getresponse()
            body = response.read(3_000_001)
            if len(body) > 3_000_000:
                self.send_error(502)
                return
            self.send_response_only(response.status)
            for key, value in response.getheaders():
                if key.lower() not in {
                    "connection",
                    "transfer-encoding",
                    "content-length",
                }:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self.close_connection = True
        finally:
            connection.close()

    do_GET = do_PUT = do_HEAD = forward


@contextmanager
def transit_test_bucket(root):
    gateway = urlsplit(root.meta.endpoint_url)
    assert gateway.hostname in {"localhost", "127.0.0.1", "::1"} and gateway.port
    bucket = "sova-transit-" + uuid4().hex[:12]
    root.create_bucket(Bucket=bucket)
    try:
        yield bucket
    finally:
        # Snapshot the isolated fixture's keys before deleting any pages.
        pages = root.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        keys = [entry["Key"] for page in pages for entry in page.get("Contents", [])]
        for key in keys:
            root.delete_object(Bucket=bucket, Key=key)
        root.delete_bucket(Bucket=bucket)


@contextmanager
def protected_store_endpoint(endpoint, ca_file, key_file):
    gateway = urlsplit(endpoint)
    if gateway.scheme == "https":
        yield endpoint, os.environ["SOVA_TEST_S3_CA_FILE"]
        return
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(ca_file, key_file)
    with ThreadedTLSStoreRelay(Relay, tls) as relay:
        relay.gateway = gateway.hostname, gateway.port
        worker = Thread(target=relay.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"https://localhost:{relay.server_address[1]}", ca_file
        finally:
            relay.shutdown()
            worker.join(timeout=7)


@pytest.fixture
def protected_store(s3_stores, transit, monkeypatch, tmp_path, request):
    from examples.consultation.service import configured_objects

    _, _, ca_file, key_file, token_file, _, _, _ = transit
    root = s3_stores["root"]("target")
    with transit_test_bucket(root) as bucket, protected_store_endpoint(
        root.meta.endpoint_url, ca_file, key_file
    ) as (endpoint, store_ca):
        root.put_bucket_policy(
            Bucket=bucket,
            Policy=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject", "s3:PutObject"],
                            "Principal": {
                                "AWS": s3_stores["principals"]["target"]["app"]
                            },
                            "Resource": f"arn:aws:s3:::{bucket}/{PREFIX}/*",
                        }
                    ],
                }
            ),
        )
        source, _ = os.environ["SOVA_TEST_S3_WRITERS"].split(",", 1)
        access, secret = source.split(":", 1)
        files = {name: tmp_path / name for name in ("access", "secret")}
        for name, value in (("access", access), ("secret", secret)):
            files[name].touch(mode=0o600)
            files[name].write_text(value)
        values = {
            "CONSULTATION_OBJECT_BACKEND": "onprem-s3",
            "CONSULTATION_ONPREM_S3_ENDPOINT": endpoint,
            "CONSULTATION_ONPREM_S3_CA_FILE": str(store_ca),
            "CONSULTATION_ONPREM_S3_ACCESS_FILE": str(files["access"]),
            "CONSULTATION_ONPREM_S3_SECRET_FILE": str(files["secret"]),
            "CONSULTATION_S3_REGION": "us-east-1",
            "CONSULTATION_S3_BUCKET": bucket,
            "CONSULTATION_S3_PREFIX": PREFIX,
            "CONSULTATION_TRANSIT_ENDPOINT": transit[0],
            "CONSULTATION_TRANSIT_CA_FILE": str(ca_file),
            "CONSULTATION_TRANSIT_TOKEN_FILE": str(token_file),
            "CONSULTATION_TRANSIT_MOUNT": MOUNT,
            "CONSULTATION_TRANSIT_KEY": KEY,
            "CONSULTATION_TRANSIT_SCOPE": SCOPE,
        }
        if os.environ.get("SOVA_TEST_AGENT_MTLS") == "1":
            identity_file = tmp_path / "workload-identity.pem"
            pair = request.getfixturevalue("transit_client_identity")[2]
            replace_token(identity_file, "".join(path.read_text() for path in pair))
            values["CONSULTATION_TRANSIT_CLIENT_PEM_FILE"] = str(identity_file)
        for field, value in values.items():
            monkeypatch.setenv(field, value)
        objects = configured_objects()

        try:
            yield objects, root, bucket
        finally:
            objects.close()


def test_tls_store_relay_serves_an_independent_request_during_negotiation(tmp_path):
    ca, key = certificate(tmp_path)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(ca, key)
    client_tls = ssl.create_default_context(cafile=str(ca))
    first_negotiating, release = Event(), Event()

    def hold_first_negotiation(socket, _server_name, _context):
        if not first_negotiating.is_set():
            first_negotiating.set()
            if not release.wait(8):
                return ssl.ALERT_DESCRIPTION_INTERNAL_ERROR

    server_tls.sni_callback = hold_first_negotiation

    class Health(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    with ThreadedTLSStoreRelay(Health, server_tls) as server, ThreadPoolExecutor(1) as clients:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            endpoint = f"https://localhost:{server.server_address[1]}"
            first = clients.submit(gateway_call, endpoint, client_tls, "health", timeout=5)
            try:
                assert first_negotiating.wait(3)
                assert gateway_call(endpoint, client_tls, "health") == (200, {})
                assert not first.done()
            finally:
                release.set()
            assert first.result(timeout=5) == (200, {})
        finally:
            server.shutdown()
            worker.join(timeout=7)


def test_transit_fixture_removes_objects_beyond_the_first_page(s3_stores):
    root = s3_stores["root"]("target")
    with transit_test_bucket(root) as bucket:
        for index in range(1001):
            root.put_object(Bucket=bucket, Key=f"{PREFIX}/cleanup-{index:04d}", Body=b"x")
        first = root.list_objects_v2(Bucket=bucket)
        assert first["IsTruncated"] and first["KeyCount"] == 1000
    with pytest.raises(ClientError) as missing:
        root.head_bucket(Bucket=bucket)
    assert missing.value.response["ResponseMetadata"]["HTTPStatusCode"] == 404


@pytest.fixture
def relay_protected_store(protected_store):
    if protected_store[1].meta.endpoint_url.startswith("https://"):
        pytest.skip("Controlled S3 response injection requires the test relay")
    return protected_store


def test_real_immutable_attachment_survives_unavailable_write_readback(relay_protected_store, monkeypatch):
    objects, root, bucket = relay_protected_store
    attachment = str(uuid4())
    content = b"owned encrypted read-back fixture"
    location = {"Bucket": bucket, "Key": f"{PREFIX}/{attachment}"}
    objects.put(attachment, content)
    with root.get_object(**location)["Body"] as body:
        original = body.read()

    calls = []
    forward_get = Relay.do_GET

    def unavailable(handler):
        if handler.path.endswith("/" + attachment):
            calls.append(handler.command)
            handler.send_error(503)
            return
        return forward_get(handler)

    with monkeypatch.context() as fault:
        fault.setattr(Relay, "do_GET", unavailable)
        with pytest.raises(ObjectUnavailable, match="^s3_write_unconfirmed$") as result:
            objects.put(attachment, content)
        assert unavailable_reason(result.value.__cause__) == "s3_read_unavailable"
    assert calls == ["GET"]
    with root.get_object(**location)["Body"] as body:
        assert body.read() == original
    assert objects.get(attachment) == content


def test_conditional_conflict_only_reads_the_existing_real_encrypted_attachment(relay_protected_store, monkeypatch):
    objects, root, bucket = relay_protected_store
    attachment, content = str(uuid4()), b"owned immutable attachment"
    objects.put(attachment, content)
    location = {"Bucket": bucket, "Key": f"{PREFIX}/{attachment}"}
    with root.get_object(**location)["Body"] as body:
        ciphertext = body.read()
    calls = []
    read = Relay.do_GET

    def conditional_conflict(handler):
        calls.append(handler.command)
        assert handler.headers["If-None-Match"] == "*"
        handler.rfile.read(int(handler.headers["Content-Length"]))
        body = b"<Error><Code>ConditionalRequestConflict</Code></Error>"
        handler.send_response(409)
        handler.send_header("Content-Type", "application/xml")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.wfile.write(body)

    def record_read(handler):
        calls.append(handler.command)
        return read(handler)

    with monkeypatch.context() as fault:
        fault.setattr(Relay, "do_PUT", conditional_conflict)
        fault.setattr(Relay, "do_GET", record_read)
        objects.put(attachment, content)
        with pytest.raises(Conflict):
            objects.put(attachment, b"different content")
    assert calls == ["PUT", "GET", "PUT", "GET"]
    with root.get_object(**location)["Body"] as body:
        assert body.read() == ciphertext


def test_real_ciphertext_scope_rotation_and_token_revocation(protected_store, transit):
    objects, root, bucket = protected_store
    endpoint, tls, ca_file, _, token_file, audit, admin, app_token = transit
    attachment, next_attachment = str(uuid4()), str(uuid4())
    expected = b"sova-synthetic-encrypted-attachment"
    objects.put(attachment, expected)
    objects.put(attachment, expected)
    with pytest.raises(Conflict):
        objects.put(attachment, b"different file")
    assert objects.get(attachment) == expected

    def ciphertext(identifier):
        with root.get_object(Bucket=bucket, Key=f"{PREFIX}/{identifier}")[
            "Body"
        ] as body:
            value = body.read()
        assert expected not in value
        return value

    current = ciphertext(attachment)
    assert current.startswith(b"vault:v1:")
    cipher_args = dict(
        endpoint=endpoint, ca_file=ca_file, token_file=token_file, mount=MOUNT, key=KEY
    )
    scope = TransitCipher(**cipher_args, scope="tenant-b/consultation")
    with pytest.raises(ObjectUnavailable):
        scope.decrypt(attachment, current)
    with pytest.raises(ObjectUnavailable):
        objects._cipher.decrypt(next_attachment, current)

    token = token_file.read_text()
    for operation in (f"{MOUNT}/keys/{KEY}", f"{MOUNT}/export/encryption-key/{KEY}"):
        assert gateway_call(endpoint, tls, operation, token=token)[0] == 403
    assert admin(f"{MOUNT}/keys/{KEY}/rotate", {})[0] in {200, 204}
    objects.put(next_attachment, expected)
    assert ciphertext(next_attachment).startswith(b"vault:v2:")
    assert objects.get(attachment) == objects.get(next_attachment) == expected

    assert admin("auth/token/revoke", {"token": token})[0] == 204
    with pytest.raises(ObjectUnavailable, match="^transit_denied$"):
        objects.get(attachment)
    replace_token(token_file, app_token())
    assert objects.get(attachment) == expected
    audit_bytes = audit.read_bytes()
    assert expected not in audit_bytes
    assert base64.b64encode(expected) not in audit_bytes
    assert token.encode() not in audit_bytes


def test_transit_server_ca_rotates_for_an_existing_token_authenticated_client(tmp_path):
    from qualification_postgres import certificates

    first, following = tmp_path / "first", tmp_path / "following"
    for directory in (first, following):
        directory.mkdir(mode=0o700)
        certificates(directory)
    bundle, next_bundle = tmp_path / "trusted-ca.pem", tmp_path / "next-ca.pem"
    bundle.write_bytes((first / "ca.pem").read_bytes())
    token = tmp_path / "fixture.token"
    token.touch(mode=0o600)
    token.write_text("not-a-real-transit-token")
    requests = []

    class TransitTransportFixture(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            requests.append(self.path)
            body = b'{"data":{"ciphertext":"vault:v1:YQ=="}}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), TransitTransportFixture) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(first / "server/server.pem", first / "server/server-key.pem")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        serving = Thread(target=server.serve_forever, daemon=True)
        serving.start()
        try:
            cipher = TransitCipher(endpoint=f"https://127.0.0.1:{server.server_port}", ca_file=bundle,
                                  token_file=token, mount=MOUNT, key=KEY, scope=SCOPE)
            attachment = str(uuid4())
            assert cipher.encrypt(attachment, b"synthetic") == b"vault:v1:YQ=="
            tls.load_cert_chain(following / "server/server.pem", following / "server/server-key.pem")
            with pytest.raises(ObjectUnavailable, match="^transit_tls_peer_identity$"):
                cipher.encrypt(attachment, b"synthetic")
            assert len(requests) == 1
            next_bundle.write_bytes((following / "ca.pem").read_bytes())
            next_bundle.replace(bundle)
            assert cipher.encrypt(attachment, b"synthetic") == b"vault:v1:YQ=="
            bundle.unlink()
            with pytest.raises(ObjectUnavailable, match="^transit_ca_unavailable$"):
                cipher.encrypt(attachment, b"synthetic")
            assert requests == [f"/v1/{MOUNT}/encrypt/{KEY}"] * 2
        finally:
            server.shutdown()
            serving.join(timeout=3)
            assert not serving.is_alive()


def test_unauthorized_storage_principal_and_wrong_cert_hostname(
    protected_store, s3_stores, transit, monkeypatch
):
    objects, root, bucket = protected_store
    attachment = str(uuid4())
    objects.put(attachment, b"sova-synthetic")
    other = s3_stores["as"]("target", "other")
    with pytest.raises(ClientError) as denied:
        other.get_object(Bucket=bucket, Key=f"{PREFIX}/{attachment}")
    assert denied.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
    other_objects = OnPremS3Objects(other, bucket=bucket, prefix=PREFIX, cipher=objects._cipher)
    with pytest.raises(ObjectUnavailable, match="^s3_read_denied$"):
        other_objects.get(attachment)
    root_objects = OnPremS3Objects(root, bucket=bucket, prefix=PREFIX, cipher=objects._cipher)
    with pytest.raises(ObjectUnavailable, match="^s3_read_not_found$"):
        root_objects.get(str(uuid4()))
    with monkeypatch.context() as config:
        if urlsplit(root.meta.endpoint_url).scheme == "https":
            config.setenv("CONSULTATION_ONPREM_S3_CA_FILE", str(transit[2]))
        else:
            endpoint = os.environ["CONSULTATION_ONPREM_S3_ENDPOINT"]
            config.setenv("CONSULTATION_ONPREM_S3_ENDPOINT", endpoint.replace("localhost", "127.0.0.1"))
        with closing(configured_onprem_objects()) as mismatched:
            diagnostics = []

            def observe(caught_exception, attempts, **_):
                if diagnostic := observe_sdk_tls_error(caught_exception):
                    diagnostics.append(diagnostic | {"sdk_attempts": attempts})

            mismatched._client.meta.events.register("needs-retry.s3", observe)
            with pytest.raises(ObjectUnavailable, match="^s3_read_tls_peer_identity$"):
                mismatched.get(attachment)
            assert len(diagnostics) == 1 and diagnostics[0]["sdk_attempts"] == 1
            assert diagnostics[0]["transport_type"] in {"CertificateError", "SSLCertVerificationError"}
    endpoint, _, ca_file, _, token_file, _, _, _ = transit
    direct_ip = endpoint.replace("localhost", "127.0.0.1")
    cipher = TransitCipher(
        endpoint=direct_ip,
        ca_file=ca_file,
        token_file=token_file,
        mount=MOUNT,
        key=KEY,
        scope=SCOPE,
    )
    with pytest.raises(ObjectUnavailable, match="^transit_tls_peer_identity$"):
        cipher.encrypt(attachment, b"sova-synthetic")
    original = token_file.read_bytes()
    token_file.unlink()
    try:
        with pytest.raises(ObjectUnavailable, match="^transit_credential_unavailable$"):
            objects.get(attachment)
        token_file.write_bytes(original)
        token_file.chmod(0o644)
        with pytest.raises(ObjectUnavailable, match="^transit_credential_invalid$"):
            objects.get(attachment)
    finally:
        if token_file.exists():
            token_file.unlink()
        token_file.touch(mode=0o600)
        token_file.write_bytes(original)
    assert objects.get(attachment) == b"sova-synthetic"


@pytest.fixture
def rotating_store(protected_store, s3_stores, tmp_path):
    _, root, bucket = protected_store
    registered = s3_stores["principals"]["target"]
    credential_file = tmp_path / "rotating-storage.json"
    first, second = (
        {"version": 1, "access_key": access, "secret_key": secret}
        for access, secret in (value.split(":", 1) for value in os.environ["SOVA_TEST_S3_WRITERS"].split(","))
    )
    env = os.environ.copy()
    env.pop("CONSULTATION_ONPREM_S3_ACCESS_FILE")
    env.pop("CONSULTATION_ONPREM_S3_SECRET_FILE")
    env["CONSULTATION_ONPREM_S3_CREDENTIAL_FILE"] = str(credential_file)

    def allow_only(*users):
        root.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                "Principal": {"AWS": registered[user]},
                "Resource": f"arn:aws:s3:::{bucket}/{PREFIX}/*",
            } for user in users],
        }))

    replace_token(credential_file, json.dumps(first))
    with closing(configured_onprem_objects(env)) as objects:
        yield objects, bucket, allow_only, credential_file, second


def test_storage_credentials_rotate_without_restarting_the_attachment_adapter(rotating_store, s3_stores):
    objects, bucket, allow_only, credential_file, second = rotating_store
    previous, following = str(uuid4()), str(uuid4())
    payload = b"synthetic encrypted attachment"
    objects.put(previous, payload)
    assert objects.get(previous) == payload
    allow_only("app", "other")
    replace_token(credential_file, json.dumps(second))
    assert objects.get(previous) == payload
    objects.put(following, payload)
    allow_only("other")
    with closing(s3_stores["as"]("target", "app")) as retired:
        with pytest.raises(ClientError) as denied:
            retired.get_object(Bucket=bucket, Key=f"{PREFIX}/{previous}")
        assert denied.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
    assert objects.get(previous) == objects.get(following) == payload
    replace_token(credential_file, '{"version": 0}')
    with pytest.raises(ObjectUnavailable, match="^s3_credentials_unavailable$"):
        objects.get(previous)
    replace_token(credential_file, json.dumps(second))
    assert objects.get(previous) == payload


@pytest.fixture
def consultation_objects(request, protected_store):
    if getattr(request, "param", None) == "rotating":
        return request.getfixturevalue("rotating_store")[0]
    return protected_store[0]


@pytest.mark.postgres
@pytest.mark.parametrize("consultation_objects", ["rotating"], indirect=True)
def test_consultation_attachment_api_remains_usable_during_storage_rotation(
    consultation, rotating_store, s3_stores,
):
    _, bucket, allow_only, credential_file, second = rotating_store
    app, neighbor, _ = consultation["clients"]
    room = consultation["users"][0]["room_id"]
    previous, next_attachment = str(uuid4()), str(uuid4())
    existing = f"/api/rooms/{room}/attachments/{previous}"
    next_uri = f"/api/rooms/{room}/attachments/{next_attachment}"
    payload = b"synthetic consultation statement"
    headers = {"Content-Type": "application/octet-stream", "X-Filename": "statement.txt"}
    assert app.put(existing, content=payload, headers=headers).status_code == 200
    allow_only("app", "other")
    replace_token(credential_file, json.dumps(second))
    assert app.get(existing).content == payload
    assert app.put(next_uri, content=payload, headers=headers).status_code == 200
    assert neighbor.get(next_uri).status_code == 403
    allow_only("other")
    with closing(s3_stores["as"]("target", "app")) as old:
        with pytest.raises(ClientError) as denied:
            old.get_object(Bucket=bucket, Key=f"{PREFIX}/{previous}")
        assert denied.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
    assert app.get(existing).content == app.get(next_uri).content == payload
    replace_token(credential_file, '{"version": 0}')
    failed = app.get(next_uri)
    assert failed.status_code == 503 and failed.json() == {"error": "object_store_unavailable"}
    replace_token(credential_file, json.dumps(second))
    assert app.get(next_uri).content == payload


@pytest.mark.postgres
def test_consultation_http_uses_encrypted_destination_and_recovers_after_revocation(
    consultation, protected_store, transit, monkeypatch
):
    app, neighbor, _ = consultation["clients"]
    room = consultation["users"][0]["room_id"]
    attachment = str(uuid4())
    uri = f"/api/rooms/{room}/attachments/{attachment}"
    content = b"synthetic consultation statement"
    headers = {
        "Content-Type": "application/octet-stream",
        "X-Filename": "statement.txt",
    }
    objects, gateway, bucket = protected_store
    _, _, _, _, token_file, _, admin, app_token = transit

    upload = app.put(uri, content=content, headers=headers)
    assert upload.status_code == 200, upload.json()
    assert app.get(uri).content == content
    assert neighbor.get(uri).status_code == 403
    with gateway.get_object(Bucket=bucket, Key=f"{PREFIX}/{attachment}")[
        "Body"
    ] as body:
        value = body.read()
        assert value.startswith(b"vault:v1:") and content not in value

    assert admin("auth/token/revoke", {"token": token_file.read_text()})[0] == 204
    failure = app.get(uri)
    assert failure.status_code == 503
    assert failure.json() == {"error": "object_store_unavailable"}
    replay = app.put(uri, content=content, headers=headers)
    assert replay.status_code == 200 and replay.json() == upload.json()
    assert app.put(uri, content=b"different statement", headers=headers).status_code == 409
    assert app.put(uri, content=content, headers=headers | {"X-Filename": "other.txt"}).status_code == 409
    assert neighbor.put(uri, content=content, headers=headers).status_code == 403
    with gateway.get_object(Bucket=bucket, Key=f"{PREFIX}/{attachment}")["Body"] as stored:
        assert stored.read() == value

    new_id = str(uuid4())
    new_uri = f"/api/rooms/{room}/attachments/{new_id}"
    assert app.put(new_uri, content=content, headers=headers).status_code == 503
    with pytest.raises(ClientError) as absent:
        gateway.get_object(Bucket=bucket, Key=f"{PREFIX}/{new_id}")
    assert absent.value.response["ResponseMetadata"]["HTTPStatusCode"] == 404

    replace_token(token_file, app_token())
    assert app.get(uri).content == content
    assert app.put(new_uri, content=content, headers=headers).status_code == 200
    assert app.get(new_uri).content == content

    ambiguous = str(uuid4())
    ambiguous_uri = f"/api/rooms/{room}/attachments/{ambiguous}"
    send = objects._client.put_object
    writes = 0

    def lose_acknowledgement(**kwargs):
        nonlocal writes
        writes += 1
        send(**kwargs)
        raise ConnectionClosedError(endpoint_url=objects._client.meta.endpoint_url)

    with monkeypatch.context() as fault:
        fault.setattr(objects._client, "put_object", lose_acknowledgement)
        assert (
            app.put(ambiguous_uri, content=content, headers=headers).status_code == 200
        )
    assert writes == 1
    assert app.get(ambiguous_uri).content == content
    with gateway.get_object(Bucket=bucket, Key=f"{PREFIX}/{ambiguous}")[
        "Body"
    ] as stored:
        ciphertext = stored.read()
    assert app.put(ambiguous_uri, content=content, headers=headers).status_code == 200
    assert app.get(ambiguous_uri).content == content
    with gateway.get_object(Bucket=bucket, Key=f"{PREFIX}/{ambiguous}")[
        "Body"
    ] as retried:
        assert retried.read() == ciphertext

    missing = str(uuid4())
    missing_uri = f"/api/rooms/{room}/attachments/{missing}"

    def closed_before_write(**_):
        raise ConnectionClosedError(endpoint_url=objects._client.meta.endpoint_url)

    with monkeypatch.context() as fault:
        fault.setattr(objects._client, "put_object", closed_before_write)
        rejected = app.put(missing_uri, content=content, headers=headers)
        assert rejected.status_code == 503
        assert rejected.json() == {"error": "object_store_unavailable"}
        assert app.get(missing_uri).status_code == 403
    with pytest.raises(ClientError) as absent:
        gateway.get_object(Bucket=bucket, Key=f"{PREFIX}/{missing}")
    assert absent.value.response["ResponseMetadata"]["HTTPStatusCode"] == 404

    spans = consultation["telemetry"].buffer.snapshot()["spans"]
    statuses = {
        span["attributes"]["http.response.status_code"]
        for span in spans
        if span["attributes"].get("http.route")
        == "/api/rooms/{room_id}/attachments/{attachment_id}"
    }
    assert {200, 403, 503} <= statuses
    assert content.decode() not in repr(spans) and uri not in repr(spans)


def replace_token(token_file, token):
    replacement = token_file.with_name("replacement")
    with replacement.open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(token)
    os.replace(replacement, token_file)


def test_encrypted_path_soak(request):
    raw_seconds = os.environ.get("SOVA_TEST_ONPREM_SOAK_SECONDS")
    if not raw_seconds:
        pytest.skip("Set the isolated soak duration to run this test")
    seconds = int(raw_seconds)
    interval = int(os.environ.get("SOVA_TEST_ONPREM_SOAK_INTERVAL", "300"))
    report = Path(os.environ["SOVA_TEST_ONPREM_SOAK_REPORT"])
    if (
        not 1 <= seconds <= 28_800
        or not 1 <= interval <= 600
        or not report.is_absolute()
        or report.exists()
    ):
        pytest.fail("Bounded soak duration and a new absolute report path required")
    objects, _, _ = request.getfixturevalue("protected_store")
    endpoint, tls, _, _, token_file, _, admin, app_token = request.getfixturevalue(
        "transit"
    )
    first = str(uuid4())
    payload = b"a" * 16_384
    start = time.monotonic()
    next_round = start
    rounds, rotations, not_ready = 0, 0, 0
    unavailable_by_step = {}
    unavailable_by_reason = {}

    def snapshot(state):
        body = {
            "state": state,
            "observed_at": datetime.now(UTC).isoformat(),
            "elapsed_seconds": int(time.monotonic() - start),
            "planned_seconds": seconds,
            "successful_rounds": rounds,
            "key_rotations": rotations,
            "unavailable_rounds": not_ready,
            "unavailable_by_step": unavailable_by_step,
            "unavailable_by_reason": unavailable_by_reason,
        }
        temporary = report.with_suffix(".tmp")
        with temporary.open("x", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(body, stream, sort_keys=True)
            stream.write("\n")
        temporary.replace(report)

    snapshot("running")
    try:
        objects.put(first, payload)
        while time.monotonic() < start + seconds:
            now = time.monotonic()
            if now < next_round:
                time.sleep(min(30, next_round - now, start + seconds - now))
                continue
            step = "refresh_app_credential"
            try:
                replace_token(token_file, app_token())
                if rotations < rounds // 12:
                    step = "rotate_transit_key"
                    assert admin(f"{MOUNT}/keys/{KEY}/rotate", {})[0] in {200, 204}
                    rotations += 1
                current = str(uuid4())
                step = "write_attachment"
                objects.put(current, payload)
                step = "read_attachments"
                assert objects.get(first) == objects.get(current) == payload
                step = "check_metadata_denial"
                assert (
                    gateway_call(
                        endpoint,
                        tls,
                        f"{MOUNT}/keys/{KEY}",
                        token=token_file.read_text(),
                    )[0]
                    == 403
                )
                rounds += 1
            except (ObjectUnavailable, TimeoutError, ConnectionError) as exc:
                not_ready += 1
                unavailable_by_step[step] = unavailable_by_step.get(step, 0) + 1
                reason = unavailable_reason(exc)
                unavailable_by_reason[reason] = unavailable_by_reason.get(reason, 0) + 1
            snapshot("running")
            next_round = now + interval
        assert rounds >= 1 and not_ready == 0
    except BaseException:
        snapshot("failed")
        raise
    snapshot("passed")
