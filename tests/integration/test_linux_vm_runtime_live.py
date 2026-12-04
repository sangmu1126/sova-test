"""Opt-in, isolated native Linux Engine qualification for the order canary."""

from datetime import UTC, datetime, timedelta
import http.client
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from uuid import uuid4

import pytest

from sova.adapters.linux_vm_runtime import BACKEND, LinuxVmOciRuntime
from sova.adapters.registration.registry_codec import encode
from sova.domain.capability_catalog import EnvironmentProfile
from sova.qualification.order_schema import SCHEMA

SOCKET = os.environ.get("SOVA_TEST_LINUX_OCI_SOCKET")
IMAGE = os.environ.get("SOVA_TEST_LINUX_OCI_IMAGE")
pytestmark = pytest.mark.skipif(not SOCKET or not IMAGE, reason="Opt-in local Linux runtime and order image required")


def test_native_vm_prepares_real_order_app_and_keeps_authority_outside_runtime(tmp_path):
    run_id = "vm-test-" + uuid4().hex[:10]
    env_id, tenant, app_id = run_id, "tenant", "orders"
    db, app_volume, db_volume = (run_id + suffix for suffix in ("-db", "-appcfg", "-dbcfg"))
    db_password, client_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    labels = {"io.sova.tenant_id": tenant, "io.sova.application_id": app_id,
              "io.sova.environment_id": env_id}
    label_args = [word for key, value in labels.items() for word in ("--label", f"{key}={value}")]
    expires = datetime.now(UTC) + timedelta(minutes=10)
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]

    def docker(*args, data=None, cleanup=False):
        result = subprocess.run(
            ["docker", "--host", f"unix://{SOCKET}", *args], input=data,
            capture_output=True, text=True, timeout=35,
            env={key: val for key, val in os.environ.items() if not key.startswith("DOCKER_")},
        )
        if cleanup:
            return result
        assert result.returncode == 0, f"Isolated docker {args[:2]} failed"
        return result.stdout.strip()

    def wait_for(check):
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(0.3)
        pytest.fail("Isolated Linux runtime did not become ready")

    def fill(volume, files, uid):
        writer = """import json,os,pathlib,sys
for name,value in json.load(sys.stdin).items():
 path=pathlib.Path('/fixture')/name
 path.write_text(value)
 path.chmod(0o400)
 os.chown(path,int(sys.argv[1]),int(sys.argv[1]))
"""
        docker("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--user", "0:0",
               "--cap-drop", "ALL", "--cap-add", "CHOWN",
               "--security-opt", "no-new-privileges", "--mount", f"type=volume,src={volume},dst=/fixture",
               "--entrypoint", "python", "-i", IMAGE, "-c", writer, str(uid), data=json.dumps(files))

    def request(method, path, *, authorized=True, payload=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        headers = {"x-qualification-tenant": tenant, "x-qualification-run": run_id,
                   "idempotency-key": "order-key"}
        if authorized:
            headers["authorization"] = "Bearer " + client_token
        if payload:
            headers["content-type"] = "application/json"
        try:
            conn.request(method, path, payload, headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read(4096)), response.getheader("x-sova-side")
        finally:
            conn.close()

    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                    "-subj", "/CN=orders-db", "-addext", "subjectAltName=DNS:orders-db",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True, timeout=10)
    profile_file, registration_file = tmp_path / "profile.json", tmp_path / "runtime.json"
    owned = []
    try:
        network = docker("network", "create", "--driver", "bridge", "--opt",
                         "com.docker.network.bridge.enable_ip_masquerade=false", *label_args, run_id)
        owned.append(("network", run_id))
        info = json.loads(docker("info", "--format", "{{json .}}"))
        architecture = {"aarch64": "arm64", "x86_64": "amd64"}[info["Architecture"]]
        profile = EnvironmentProfile(
            env_id, 1, "on_prem", BACKEND, "postgresql", "customer-owned", "app-private-bridge",
            architecture, (("docker", info["ServerVersion"]),),
        )
        document = {
            "version": 1, **dict(zip(("tenant_id", "application_id", "environment_id"), (tenant, app_id, env_id))),
            "profile_digest": profile.fingerprint, "daemon_id": info["ID"], "socket": SOCKET,
            "image_id": IMAGE, "network_id": network, "config_volume": app_volume,
            "host_port": port, "container_port": 8080, "health_path": "/healthz",
            "expires_at": expires.isoformat(),
        }
        for volume in (app_volume, db_volume):
            docker("volume", "create", *label_args, volume)
            owned.append(("volume", volume))
        fill(db_volume, {"cert.pem": cert.read_text(), "key.pem": key.read_text(),
                         "admin-password": secrets.token_urlsafe(32)}, 999)
        fill(app_volume, {
            "config.json": json.dumps({"version": 1, "tenant_id": tenant, "application_id": app_id,
                "run_id": run_id, "side": "target", "deployment_digest": IMAGE, "expires_at": expires.isoformat()}),
            "database-ca.pem": cert.read_text(),
            "database.dsn": f"host=orders-db dbname=postgres user=orders_user password={db_password} "
                            "sslmode=verify-full sslrootcert=/run/sova/database-ca.pem connect_timeout=3",
            "client.token": client_token,
        }, 10001)
        docker("run", "-d", "--pull", "never", "--name", db, "--network", network,
               "--network-alias", "orders-db", "-e", "POSTGRES_HOST_AUTH_METHOD=scram-sha-256",
               "-e", "POSTGRES_PASSWORD_FILE=/fixture/admin-password",
               "--mount", f"type=volume,src={db_volume},dst=/fixture,readonly",
               "postgres:17", "-c", "ssl=on", "-c", "ssl_cert_file=/fixture/cert.pem",
               "-c", "ssl_key_file=/fixture/key.pem",
               "-c", "listen_addresses=*")
        owned.append(("container", db))
        try:
            wait_for(lambda: docker("exec", "-u", "postgres", db, "pg_isready", "-h", "127.0.0.1",
                                   cleanup=True).returncode == 0)
        except pytest.fail.Exception:
            status = docker("inspect", db, "--format", "{{.State.Status}} {{.State.ExitCode}}")
            log = docker("logs", "--tail", "18", db, cleanup=True)
            pytest.fail(f"PostgreSQL startup {status}: {log.stderr[-2000:]}")

        docker("exec", "-i", "-u", "postgres", db, "psql", "-q", "-v", "ON_ERROR_STOP=1", data=(
            f"CREATE ROLE orders_user LOGIN PASSWORD '{db_password}';\n" + SCHEMA +
            "GRANT SELECT,INSERT ON orders,work_items,idempotency_results TO orders_user;\n"
            "GRANT USAGE ON SEQUENCE order_number_seq TO orders_user;\n"
        ))
        profile_file.write_text(json.dumps(encode(profile)))
        registration_file.touch(mode=0o600)
        registration_file.write_text(json.dumps(document))
        runtime = LinuxVmOciRuntime(document, profile, clock=lambda: datetime.now(UTC))
        owned.append(("container", runtime.name))

        def cli(command, expected_exit):
            completed = subprocess.run(
                [sys.executable, "-m", "sova", command, "--registration",
                 str(registration_file), "--profile", str(profile_file)],
                capture_output=True, text=True, timeout=45,
            )
            assert completed.returncode in expected_exit, completed.stderr
            return json.loads(completed.stdout)

        assert cli("onprem-vm-inspect", {1})["container_state"] == "absent"
        started = cli("onprem-vm-prepare", {0, 1})
        assert started["container_state"] == "running"
        wait_for(lambda: runtime.inspect()["runtime_healthy"])
        healthy = cli("onprem-vm-prepare", {0})
        assert healthy["image_id"] == IMAGE and healthy["authorizes_execution"] is False
        assert request("POST", "/orders", authorized=False, payload='{"customer":"demo","amount":"1"}')[0] == 401
        order = request("POST", "/orders", payload='{"customer":"demo","amount":"1"}')
        assert order[0] == 200 and order[2] == "target"
        assert request("POST", "/orders", payload='{"customer":"demo","amount":"1"}') == order
        assert request("GET", "/orders?customer=demo&idempotency_key=order-key") == order
        assert docker("exec", "-u", "postgres", db, "psql", "-At", "-c", "SELECT count(*) FROM orders") == "1"

        docker("container", "stop", runtime.name)
        assert cli("onprem-vm-inspect", {1})["container_state"] == "exited"
    finally:
        for kind, name in reversed(owned):
            options = ("-f", "-v") if kind == "container" else ()
            docker(kind, "rm", *options, name, cleanup=True)
        remaining = {
            kind: docker(kind, "ls", *(("--all",) if kind == "container" else ()),
                         "--filter", f"label=io.sova.environment_id={env_id}", "--format", "{{.ID}}")
            for kind in ("container", "network")
        }
        assert not any(remaining.values())
        assert not docker("volume", "ls", "--filter", f"label=io.sova.environment_id={env_id}",
                          "--format", "{{.Name}}")
