"""Opt-in, isolated native Linux Engine qualification for the order canary."""

from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import http.client
import json
from pathlib import Path
import os
import secrets
import socket
import ssl
import subprocess
import sys
import time
from uuid import uuid4

from contract_world import build_world
import pytest
import sova_security

from sova.adapters.linux_vm_runtime import BACKEND, LinuxVmOciRuntime
from sova.adapters.registration.registry_codec import encode
from sova.application.service_contracts import example_service_contract
from sova.domain.capability_catalog import EnvironmentProfile
from sova.domain.environments import VM_READINESS
from sova.domain.plan_compiler import compile_revision
from sova.domain.plan_lowering import lower_plan
from sova.domain.service_contracts import ServiceContract
from sova.qualification.order_schema import SCHEMA
from sova.service.directional_catalog import catalog_v2, source_identity
from sova.service.worker import AdapterCatalog, Execution

SOCKET = os.environ.get("SOVA_TEST_LINUX_OCI_SOCKET")
IMAGE = os.environ.get("SOVA_TEST_LINUX_OCI_IMAGE")
EDGE = os.environ.get("SOVA_TEST_LINUX_EDGE_IMAGE")
AWS_ARTIFACTS = os.environ.get("SOVA_TEST_AWS_NATIVE_ARTIFACTS")
CAPABILITY_REPORT = os.environ.get("SOVA_TEST_DESTINATION_COMPARISON_DIR")
CONTINUITY_REPORT = os.environ.get("SOVA_TEST_NATIVE_CONTINUITY_DIR")
GATEWAY = os.environ.get("SOVA_TEST_NATIVE_ORDER_GATEWAY") == "1"
CUTOVER = os.environ.get("SOVA_TEST_LINUX_CUTOVER") == "1" or bool(AWS_ARTIFACTS or CAPABILITY_REPORT or CONTINUITY_REPORT)
pytestmark = pytest.mark.skipif(
    not CUTOVER and (not SOCKET or not IMAGE),
    reason="Opt-in local Linux runtime and order image required",
)


def test_native_vm_prepares_real_order_app_and_keeps_authority_outside_runtime(tmp_path):
    if GATEWAY and not CONTINUITY_REPORT:
        pytest.fail("Gateway qualification requires the independent client journal")
    if CAPABILITY_REPORT and AWS_ARTIFACTS:
        pytest.fail("Native comparison evidence must be collected in its own local trial")
    if CUTOVER and not (SOCKET and IMAGE and EDGE):
        pytest.fail("Cutover requires the local OCI socket plus the order and Edge image IDs")
    run_id = "vm-test-" + uuid4().hex[:10]
    env_id, tenant, app_id = run_id, "personal" if AWS_ARTIFACTS else "tenant", "orders"
    db, app_volume, db_volume = (run_id + suffix for suffix in ("-db", "-appcfg", "-dbcfg"))
    db_password, client_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    labels = {"io.sova.tenant_id": tenant, "io.sova.application_id": app_id,
              "io.sova.environment_id": env_id}
    label_args = [word for key, value in labels.items() for word in ("--label", f"{key}={value}")]
    expires = datetime.now(UTC) + timedelta(minutes=35 if AWS_ARTIFACTS else 20 if CONTINUITY_REPORT else 10)
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]

    def docker(*args, data=None, cleanup=False, timeout=35):
        result = subprocess.run(
            ["docker", "--host", f"unix://{SOCKET}", *args], input=data,
            capture_output=True, text=True, timeout=timeout,
            env={key: val for key, val in os.environ.items() if not key.startswith("DOCKER_")},
        )
        if cleanup:
            return result
        assert result.returncode == 0, f"Isolated docker {args[:2]} failed"
        return result.stdout.strip()

    def wait_for(check, *, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(0.3)
        pytest.fail("Isolated Linux runtime did not become ready")

    def fill(volume, files, uid, *, writable=False):
        writer = """import json,os,pathlib,sys
for name,value in json.load(sys.stdin).items():
 path=pathlib.Path('/fixture')/name
 path.write_text(value)
 path.chmod(0o400)
 os.chown(path,int(sys.argv[1]),int(sys.argv[1]))
if sys.argv[2] == "True":
 os.chmod("/fixture",0o700)
 os.chown("/fixture",int(sys.argv[1]),int(sys.argv[1]))
"""
        docker("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--user", "0:0",
               "--cap-drop", "ALL", "--cap-add", "CHOWN",
               "--security-opt", "no-new-privileges", "--mount", f"type=volume,src={volume},dst=/fixture",
               "--entrypoint", "python", "-i", IMAGE, "-c", writer, str(uid), str(writable), data=json.dumps(files))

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
    owned, capability_facts = [], {}
    try:
        network = docker("network", "create", "--driver", "bridge", "--opt",
                         "com.docker.network.bridge.enable_ip_masquerade=false", *label_args, run_id)
        owned.append(("network", run_id))
        info = json.loads(docker("info", "--format", "{{json .}}"))
        architecture = {"aarch64": "arm64", "x86_64": "amd64"}[info["Architecture"]]
        profile = EnvironmentProfile(
            env_id, 1, "on_prem", BACKEND, "postgresql", "customer-owned", "app-private-bridge",
            architecture, (("docker", info["ServerVersion"]), ("oci-image", IMAGE)),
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
        admin_password = secrets.token_urlsafe(32)
        fill(db_volume, {"cert.pem": cert.read_text(), "key.pem": key.read_text(),
                         "admin-password": admin_password}, 999)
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
               "--mount", f"type=volume,src={db_volume},dst=/fixture,readonly", *label_args,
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
        last_observation = {}

        def runtime_ready():
            last_observation.update(runtime.inspect())
            return last_observation["runtime_healthy"]

        try:
            wait_for(runtime_ready, timeout=120 if CAPABILITY_REPORT or CONTINUITY_REPORT else 60)
        except pytest.fail.Exception:
            pytest.fail(
                f"Order trial state: {last_observation.get('container_state')} / "
                f"engine {last_observation.get('engine_health')} / "
                f"HTTP {last_observation.get('runtime_healthy')}"
            )
        healthy = cli("onprem-vm-prepare", {0})
        assert healthy["image_id"] == IMAGE and healthy["authorizes_execution"] is False
        assert healthy["engine_health"] == "healthy"
        assert request("POST", "/orders", authorized=False, payload='{"customer":"demo","amount":"1"}')[0] == 401
        order = request("POST", "/orders", payload='{"customer":"demo","amount":"1"}')
        assert order[0] == 200 and order[2] == "target"
        assert request("POST", "/orders", payload='{"customer":"demo","amount":"1"}') == order
        assert request("GET", "/orders?customer=demo&idempotency_key=order-key") == order
        assert docker("exec", "-u", "postgres", db, "psql", "-At", "-c", "SELECT count(*) FROM orders") == "1"

        if EDGE:
            edge_volume, edge_container = run_id + "-edgecfg", run_id + "-edge"
            docker("volume", "create", *label_args, edge_volume)
            owned.append(("volume", edge_volume))
            edge_certs = prove_private_edge(tmp_path, docker=docker, fill=fill, profile=profile, runtime=runtime,
                               network=network, edge_volume=edge_volume, edge_container=edge_container,
                               owned=owned, label_args=label_args,
                               read_report=lambda: cli("onprem-vm-inspect", {0}))
            if CUTOVER:
                prove_cutover(
                    tmp_path, docker=docker, fill=fill, wait_for=wait_for, network=network,
                    runtime=runtime, db_ca=cert.read_text(), edge_certs=edge_certs,
                    client_token=client_token, admin_password=admin_password, expires=expires,
                    owned=owned, label_args=label_args,
                )
        if CAPABILITY_REPORT:
            capability_facts["tls-peer-verification"] = {
                "current_ca_success": True, "client_certificate_required": True,
                "wrong_server_hostname_denied": True,
            }
            capability_facts["backup-restore-and-integrity"] = prove_native_backup(
                docker, wait_for, db, run_id, owned, label_args,
            )
        docker("container", "stop", runtime.name)
        assert cli("onprem-vm-inspect", {1})["container_state"] == "exited"
        if CAPABILITY_REPORT:
            docker("container", "start", runtime.name)
            wait_for(lambda: runtime.inspect()["runtime_healthy"])
            assert request("GET", "/orders?customer=demo&idempotency_key=after-return")[0] == 503
            # Final copy restored the source authority; a restarted VM may
            # answer liveness but its own former writer stays fenced.
            capability_facts["availability-recovery"] = {
                "runtime_restarted": True, "application_liveness_recovered": True,
                "old_writer_still_denied": True,
            }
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


    if CAPABILITY_REPORT:
        from native_destination_evidence import write_report

        write_report(CAPABILITY_REPORT, tenant=tenant, app=app_id, target=profile,
                     observations=capability_facts)


def prove_native_backup(docker, wait_for, source, run_id, owned, label_args):
    name = run_id + "-restore"
    docker("run", "-d", "--pull", "never", "--name", name, "--network", "none",
           *label_args, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:17")
    owned.append(("container", name))
    wait_for(lambda: docker("exec", "-u", "postgres", name, "pg_isready",
                            cleanup=True).returncode == 0)
    dump = docker("exec", "-u", "postgres", source, "pg_dump", "--no-owner",
                  "--no-acl", "--dbname", "postgres")
    docker("exec", "-i", "-u", "postgres", name, "psql", "-q", "-v", "ON_ERROR_STOP=1",
           data=dump + "\n")
    compare_sql = (
        "SELECT coalesce(jsonb_agg(to_jsonb(row) ORDER BY to_jsonb(row)), '[]') "
        "FROM {table} AS row"
    )
    tables = ("orders", "work_items", "idempotency_results")
    for table in tables:
        command = ("psql", "-At", "-c", compare_sql.format(table=table))
        before = docker("exec", "-u", "postgres", source, *command)
        after = docker("exec", "-u", "postgres", name, *command)
        assert before == after and json.loads(after)
    sequence = ("psql", "-At", "-c", "SELECT last_value,is_called FROM order_number_seq")
    assert (docker("exec", "-u", "postgres", source, *sequence)
            == docker("exec", "-u", "postgres", name, *sequence))
    assert docker("exec", "-u", "postgres", name, "psql", "-At", "-c",
                  "SELECT count(*) FROM pg_roles WHERE rolname='orders_user'") == "0"
    assert docker("inspect", name, "--format", "{{.HostConfig.NetworkMode}}") == "none"
    return {"tables_matched": list(tables), "sequence_matched": True,
            "restored_network": "none", "application_role_restored": False,
            "restore_type": "logical_snapshot"}

def prove_private_edge(path, *, docker, fill, profile, runtime, network, edge_volume, edge_container,
                       owned, label_args, read_report):
    """Real HAProxy mTLS plus worker catalog and compiled obligation; no production credentials."""
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=10)

    ca, ca_key = path / "edge-ca.pem", path / "edge-ca.key"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=ephemeral-edge-ca", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", str(ca_key), "-out", str(ca))

    def leaf(name, extensions):
        cert, key, csr, ext = (path / (name + suffix) for suffix in (".pem", ".key", ".csr", ".ext"))
        ext.write_text(extensions)
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + name,
                "-keyout", str(key), "-out", str(csr))
        openssl("x509", "-req", "-days", "1", "-in", str(csr), "-CA", str(ca),
                "-CAkey", str(ca_key), "-set_serial", "1" if name == "localhost" else "2",
                "-extfile", str(ext), "-out", str(cert))
        key.chmod(0o600)
        return cert, key

    server, server_key = leaf("localhost", "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
    client, client_key = leaf("sova-worker", "extendedKeyUsage=clientAuth\n")
    config = (Path(__file__).parents[2] / "infra/linux-vm/haproxy.cfg").read_text()
    # Inside the test container the proxy listens on the bridge, and Docker
    # publishes the test listener only on the host loopback.
    config = config.replace("127.0.0.1:8443", "0.0.0.0:8443").replace(
        "127.0.0.1:8080", runtime.name + ":8080"
    )
    fill(edge_volume, {"haproxy.cfg": config, "server.pem": server.read_text() + server_key.read_text(),
                       "client-ca.pem": ca.read_text()}, 10001)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        edge_port = listener.getsockname()[1]
    docker("run", "-d", "--pull", "never", "--name", edge_container, "--network", network,
           "--user", "10001:10001", "--read-only", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", *label_args,
           "--mount", f"type=volume,src={edge_volume},dst=/run/sova-edge,readonly",
           "--publish", f"127.0.0.1:{edge_port}:8443", EDGE,
           "haproxy", "-db", "-f", "/run/sova-edge/haproxy.cfg")
    owned.append(("container", edge_container))

    report = path / "vm-observation.json"
    report.touch(mode=0o600)
    readiness = {"observation_file": str(report), "url": f"https://localhost:{edge_port}/healthz",
                 "ca_file": str(ca), "client_cert_file": str(client), "client_key_file": str(client_key)}
    tenant, app = runtime.scope["tenant_id"], runtime.scope["application_id"]
    contract = example_service_contract().document
    contract["metadata"].update(tenant_id=tenant, id=app)
    contract = ServiceContract.from_document(contract)
    now = datetime.now(UTC)
    world = build_world(now, contract=contract)
    code = source_identity()["digest"]
    manifest = replace(world["manifest"], adapter_digest=code)
    qualification = replace(world["qualification"], manifest_digest=manifest.fingerprint,
                            target_profile_digest=profile.fingerprint)
    for item in (contract, world["snapshot"], qualification):
        world["sign"](item)
    revision, compilation = compile_revision(
        contract, world["snapshot"], requested_nodes=("api-a", "api-b", "database"),
        expected_tenant=tenant, source=world["source"], target=profile, manifest=manifest,
        qualification=qualification, rows=1, authenticate=world["auth"], clock=lambda: now,
    )
    assert compilation["status"] == "COMPILED", compilation["blockers"]
    lowered = lower_plan(revision, created_by="local-planner", verifiers={
        o["kind"]: "local-worker" for o in compilation["plan"]["obligations"]
    })
    assert lowered.origin_plan_digest == revision.digest
    obligations = [o for o in compilation["plan"]["obligations"] if o["kind"] == VM_READINESS]
    assert len(obligations) == 2
    configured = {"version": 2, "implementation_digest": code, "applications": [{
        "tenant_id": tenant, "application_id": app, "adapter_id": manifest.adapter_id,
        "environment_pair": compilation["plan"]["environments"], "target_runtime": readiness,
    }]}
    base = AdapterCatalog({manifest.adapter_id: lambda *a: Execution(object(), lambda *_: (False, {}))})
    catalog, close = catalog_v2(configured, catalog_builder=lambda _: (base, lambda: None))
    try:
        execution = catalog.build(tenant, app, manifest.adapter_id, revision)
        report.write_text(json.dumps(read_report()))
        assert all(execution.measure(o, {})[0] for o in obligations)

        no_token = http.client.HTTPSConnection("localhost", edge_port, timeout=3,
                                              context=ssl.create_default_context(cafile=ca))
        try:
            with pytest.raises((ssl.SSLError, http.client.RemoteDisconnected, ConnectionResetError)):
                no_token.request("GET", "/healthz")
                no_token.getresponse()
        finally:
            no_token.close()

        if CAPABILITY_REPORT:
            wrong_hostname_tls = ssl.create_default_context(cafile=ca)
            wrong_hostname_tls.load_cert_chain(client, client_key)
            rejected = http.client.HTTPSConnection(
                "127.0.0.1", edge_port, timeout=3, context=wrong_hostname_tls,
            )
            try:
                with pytest.raises(ssl.SSLCertVerificationError):
                    rejected.request("GET", "/healthz")
                    rejected.getresponse()
            finally:
                rejected.close()
        report.write_text(json.dumps(read_report() | {"profile_digest": "f" * 64}))
        assert execution.measure(obligations[1], {}) == (False, {
            "probe": VM_READINESS, "environment_id": profile.profile_id,
            "reason": "vm_observation_missing_invalid_or_stale",
        })
        report.write_text(json.dumps(read_report()))
        docker("container", "stop", edge_container)
        passed, evidence = execution.measure(obligations[1], {})
        assert not passed and evidence["reason"] == "private_edge_unavailable_or_mismatched"
    finally:
        close()
    return ca.read_text(), server.read_text() + server_key.read_text()


def prove_cutover(path, *, docker, fill, wait_for, network, runtime, db_ca, edge_certs,
                  client_token, admin_password, expires, owned, label_args):
    tenant, run = runtime.scope["tenant_id"], runtime.scope["environment_id"]
    settings = dict(fixture_path=path, docker=docker, fill=fill, network=network, runtime=runtime, db_ca=db_ca,
                    edge_certs=edge_certs, client_token=client_token, admin_password=admin_password,
                    owned=owned, label_args=label_args)
    if AWS_ARTIFACTS:
        from aws_native_trial import aws_order_source

        with aws_order_source(
            AWS_ARTIFACTS, run=run, tenant=tenant, token=client_token,
            allow_temporary_role=os.environ.get("SOVA_TEST_AWS_NATIVE_ALLOW_TEMPORARY_EICE_ROLE") == "1",
        ) as (aws, record):
            remote = {
                "app_name": aws.certs["source", "app"][0], "db_name": aws.certs["source", "db"][0],
                "app_port": aws.ports["source", "app"], "db_port": aws.ports["source", "db"],
                "admin_password": aws.admin["source"], "source_digest": aws.source_digest,
            }
            record["handoff"] = exercise_cutover(
                source="host.docker.internal", app_ca=aws.ca_pem.decode(), source_ca=aws.ca_pem.decode(),
                source_admin=aws.admin["source"], remote=remote, **settings,
            )
        return
    source, app_ca, source_ca, source_admin = prepare_local_source(
        path, tenant=tenant, run=run, token=client_token, expires=expires, wait_for=wait_for,
        docker=docker, fill=fill, network=network, owned=owned, label_args=label_args,
    )
    exercise_cutover(source=source, app_ca=app_ca, source_ca=source_ca, source_admin=source_admin,
                     remote=None, **settings)


def prepare_local_source(path, *, tenant, run, token, expires, docker, fill, wait_for, network,
                         owned, label_args):
    source, volume, source_db, db_volume = (
        run + suffix for suffix in ("-source", "-srccfg", "-srcdb", "-srcdbcfg")
    )
    source_password, source_admin = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    ca_file, key_file = path / "source-db-ca.pem", path / "source-db.key"
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                    "-subj", "/CN=source-orders-db", "-addext", "subjectAltName=DNS:source-orders-db",
                    "-keyout", str(key_file), "-out", str(ca_file)], check=True,
                   capture_output=True, timeout=10)
    source_ca = ca_file.read_text()
    source_app_cert, source_app_key = path / "source-app.pem", path / "source-app.key"
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                    "-subj", f"/CN={source}", "-addext", f"subjectAltName=DNS:{source}",
                    "-keyout", str(source_app_key), "-out", str(source_app_cert)], check=True,
                   capture_output=True, timeout=10)
    app_ca = source_app_cert.read_text()
    for name in (volume, db_volume):
        docker("volume", "create", *label_args, name)
        owned.append(("volume", name))
    fill(db_volume, {"cert.pem": source_ca, "key.pem": key_file.read_text(),
                     "admin-password": source_admin}, 999)
    docker("run", "-d", "--pull", "never", "--name", source_db, "--network", network,
           "--network-alias", "source-orders-db", "-e", "POSTGRES_HOST_AUTH_METHOD=scram-sha-256",
           "-e", "POSTGRES_PASSWORD_FILE=/fixture/admin-password", "-e", "POSTGRES_DB=source_orders",
           "--mount", f"type=volume,src={db_volume},dst=/fixture,readonly", *label_args,
           "postgres:17", "-c", "ssl=on", "-c", "ssl_cert_file=/fixture/cert.pem",
           "-c", "ssl_key_file=/fixture/key.pem")
    owned.append(("container", source_db))
    wait_for(lambda: docker("exec", "-u", "postgres", source_db, "pg_isready", "-h", "127.0.0.1",
                           cleanup=True).returncode == 0)
    docker("exec", "-i", "-u", "postgres", source_db, "psql", "-q",
           "-v", "ON_ERROR_STOP=1", "-d", "source_orders",
           data=f"CREATE ROLE orders_user LOGIN PASSWORD '{source_password}';\n" + SCHEMA + """
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO orders_user;
GRANT USAGE, SELECT ON SEQUENCE order_number_seq TO orders_user;
""")
    fill(volume, {
        "config.json": json.dumps({"version": 1, "tenant_id": tenant, "application_id": "orders",
            "run_id": run, "side": "source", "deployment_digest": IMAGE, "expires_at": expires.isoformat()}),
        "database-ca.pem": source_ca, "server.pem": app_ca, "server-key.pem": source_app_key.read_text(),
        "database.dsn": f"host=source-orders-db dbname=source_orders user=orders_user password={source_password} "
                        "sslmode=verify-full sslrootcert=/run/sova/database-ca.pem connect_timeout=3",
        "client.token": token,
    }, 10001)
    docker("run", "-d", "--pull", "never", "--name", source, "--network", network,
           "--user", "10001:10001", "--read-only", "--cap-drop", "ALL", *label_args,
           "--mount", f"type=volume,src={volume},dst=/run/sova,readonly", IMAGE,
           "python", "-m", "uvicorn", "sova.qualification.order_runtime:create_app", "--factory",
           "--host", "0.0.0.0", "--port", "8080", "--no-access-log", "--no-proxy-headers",
           "--ssl-certfile", "/run/sova/server.pem", "--ssl-keyfile", "/run/sova/server-key.pem")
    owned.append(("container", source))
    return source, app_ca, source_ca, source_admin


def exercise_cutover(*, fixture_path, source, app_ca, source_ca, source_admin, remote, docker, fill,
                     network, runtime, db_ca, edge_certs, client_token, admin_password, owned, label_args):
    tenant, run = runtime.scope["tenant_id"], runtime.scope["environment_id"]
    edge, route_volume = run + "-stable", run + "-route"
    docker("volume", "create", *label_args, route_volume)
    owned.append(("volume", route_volume))
    config = (Path(__file__).parents[2] / "infra/linux-vm/haproxy-cutover.cfg").read_text()
    continuity_dir, port, publish = None, None, ()
    if CONTINUITY_REPORT:
        continuity_dir = Path(CONTINUITY_REPORT).absolute()
        continuity_dir.mkdir(mode=0o700)
        config = config.replace("bind 127.0.0.1:9443", "bind 0.0.0.0:9443")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        publish = ("--publish", f"127.0.0.1:{port}:9443")
    source_address = f'{source}:{remote["app_port"] if remote is not None else 8080}'
    source_name = remote["app_name"] if remote is not None else source
    config = config.replace("127.0.0.1:8081", source_address).replace(
        "127.0.0.1:8082", runtime.name + ":8080"
    ).replace("/run/sova-edge/", "/run/sova-route/").replace("source-app.sova.invalid", source_name)
    fill(route_volume, {"edge-ca.pem": edge_certs[0], "server.pem": edge_certs[1],
                        "db-ca.pem": db_ca, "source-db-ca.pem": source_ca, "source-ca.pem": app_ca,
                        "stable.cfg": config,
                        "active.map": "active source_app\n"}, 10001, writable=True)
    docker("run", "-d", "--pull", "never", "--name", edge, "--network", network, *publish,
           "--user", "10001:10001", "--read-only", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", *label_args,
           "--mount", f"type=volume,src={route_volume},dst=/run/sova-route",
           EDGE, "haproxy", "-db", "-f", "/run/sova-route/stable.cfg")
    owned.append(("container", edge))
    security_src = Path(sova_security.__file__).resolve().parent
    source_src = Path(__file__).parents[2] / "src/sova"
    driver = Path(__file__).with_name("linux_vm_cutover_driver.py")
    inputs = {"tenant": tenant, "run": run, "client_token": client_token,
              "admin_password": admin_password, "source_admin_password": source_admin,
              "source_app": source, "target_app": runtime.name, "aws_source": remote,
              "target_digest": IMAGE}

    def run_driver(action, **extra):
        driver_container = f"{run}-{action}"
        owned.append(("container", driver_container))
        result = docker(
            "run", "--rm", "--pull", "never", "--name", driver_container, *label_args,
            "-i", "--network", "container:" + edge,
            "--user", "10001:10001", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--env", "PYTHONPATH=/work",
            "--mount", f"type=volume,src={route_volume},dst=/run/sova-route",
            "--mount", f"type=bind,src={source_src},dst=/work/sova,readonly",
            "--mount", f"type=bind,src={security_src},dst=/work/sova_security,readonly",
            "--mount", f"type=bind,src={driver},dst=/work/driver.py,readonly",
            "--entrypoint", "python", IMAGE, "-B", "/work/driver.py",
            data=json.dumps(inputs | {"action": action} | extra), timeout=90, cleanup=True,
        )
        # Driver messages contain only fixed test diagnostics and numeric observations.
        assert result.returncode == 0, result.stderr[-3500:]
        return json.loads(result.stdout)

    summaries, snapshots = {}, {}
    origin = f"https://localhost:{port}"
    entry = nullcontext(origin)
    if continuity_dir:
        from native_order_continuity import CutoverTraffic, private_json, serve_order_gateway

        if GATEWAY:
            entry = serve_order_gateway(fixture_path, upstream=origin, tenant=tenant,
                                        run=run, token=client_token)

    def measured_phase(action, before, after, client_origin):
        if not continuity_dir:
            return run_driver(action)
        assert docker("port", edge, "9443/tcp") == f"127.0.0.1:{port}", (
            "The published origin must stay fixed through HAProxy restart"
        )
        with CutoverTraffic(
            continuity_dir, origin=client_origin, ca=edge_certs[0],
            run=run, tenant=tenant, token=client_token, before=before, after=after, gateway=GATEWAY,
            clients=int(os.environ.get("SOVA_TEST_NATIVE_CONTINUITY_CLIENTS", "2")),
        ) as traffic:
            outcome = run_driver(action)
            assert traffic.switched.wait(15), "No client confirmation on the new route"
        summaries[before] = traffic.summary()
        snapshots[before] = traffic.snapshot
        return outcome

    with entry as client_origin:
        forward = measured_phase("forward", "source", "target", client_origin)
        assert forward["active_side"] == "target"
        docker("container", "restart", edge, timeout=45)
        returned = measured_phase("return", "target", "source", client_origin)
    assert returned["target_route_survived_restart"] and returned["inserted_on_target_preserved"]
    docker("container", "restart", edge, timeout=45)
    restarted = run_driver("after-restart")
    assert restarted["source_route_survived_restart"]
    evidence = forward | returned | restarted
    if continuity_dir:
        verified = run_driver("reconcile-continuity", continuity_snapshots=snapshots)
        evidence["continuity"] = summaries
        evidence["final_database"] = verified
        evidence["qualification_issued"] = False
        private_json(continuity_dir / "result.json", evidence)
        for side in summaries:
            assert summaries[side]["client_budget_met"], summaries[side]
            if GATEWAY:
                assert summaries[side]["initial_failures"] == 0, summaries[side]
            assert verified[side]["one_result_per_request"], verified[side]
    print(json.dumps(evidence), flush=True)
    return evidence
