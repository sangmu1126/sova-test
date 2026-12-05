"""Start a GCE order canary and an isolated RKE2 order canary for one trial."""

import base64
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import shlex
import socket
import subprocess
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from psycopg.conninfo import make_conninfo

from build_canary import FILES
from gcp_trial_source import CLIENT_USER, PROJECT, Source, ZONE, save


ROOT = Path(__file__).resolve().parents[2]
VM = "sova-rke2-target"
KUBECTL = "/var/lib/rancher/rke2/bin/kubectl"
CONFIG = "/etc/rancher/rke2/rke2.yaml"
CLUSTER = "9de35591-57a3-4759-bd73-6340e2de0b61"
MACHINE = "a789f623bca040989f282881d9a21654"
BASE_NAMESPACE = "sj-b0be270e62"
BASE_UID = "565b91c4-4f6e-4d06-94c6-9f8803afa6c9"
NODE_UID = "7c67078c-57bb-41ca-81f6-f661efd807a7"
APP_PORT = 8080
DB_PORT = 5432
TENANT = "personal"
MARK = "sova.qualification/run"
HBA = b"local all postgres peer\nhostssl all all 127.0.0.1/32 scram-sha-256\n"
TARGET_HBA = HBA + b"hostssl all all 0.0.0.0/0 scram-sha-256\n"
SOURCE_APP_PROBE = r"""
from sova.qualification.order_runtime import load_configuration
import psycopg
try:
    cfg = load_configuration()
    with psycopg.connect(cfg.dsn, application_name='probe', options='-c statement_timeout=2000 -c lock_timeout=500') as conn:
        print(conn.execute("SELECT current_user, current_database(), (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone())
        print(conn.execute("SELECT rolsuper,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls, EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid) FROM pg_roles WHERE rolname=current_user").fetchone())
        print(conn.execute("SELECT has_table_privilege(current_user, 'orders', 'INSERT'), has_sequence_privilege(current_user, 'order_number_seq', 'USAGE')").fetchone())
except Exception as exc:
    print(type(exc).__name__, getattr(exc, 'sqlstate', None), str(exc))
"""


def execute(argv, *, data=None, timeout=35):
    result = subprocess.run(argv, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace").strip() or f"Command failed ({result.returncode})")
    return result.stdout


def guest(*args, data=None, timeout=45):
    return execute(["limactl", "shell", "--workdir=/", VM, "--", "sudo", "-n", *args], data=data, timeout=timeout)


def kube(*args, data=None, timeout=45):
    return guest(KUBECTL, "--kubeconfig", CONFIG, "--request-timeout=20s", *args, data=data, timeout=timeout)


def api_read(path, *, absent=False):
    for attempt in range(4):
        try:
            return json.loads(kube("get", "--raw", path))
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            message = str(error)
            if absent and "(NotFound)" in message:
                return None
            if attempt == 3 or not (isinstance(error, subprocess.TimeoutExpired) or any(fragment in message for fragment in (
                "Timeout exceeded", "context deadline exceeded", "TLS handshake timeout", "connection refused",
            ))):
                raise
            time.sleep(2)


def api_create(path, document, run_id):
    content = json.dumps(document).encode()
    query = "?fieldValidation=Strict"
    try:
        return json.loads(kube("create", "--raw", path + query, "-f", "-", data=content))
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        if not (isinstance(error, subprocess.TimeoutExpired) or "Timeout exceeded" in str(error)
                or "context deadline exceeded" in str(error)):
            raise
        # A lost response establishes no permission to replay CREATE. Adopt
        # only the exact run-owned object from the authoritative API readback.
        current = api_read(path + "/" + document["metadata"]["name"], absent=True)
        if current is None or current["metadata"]["labels"].get(MARK) != run_id:
            raise
        return current


def bind_cluster():
    if guest("cat", "/etc/machine-id").decode().strip() != MACHINE:
        raise RuntimeError("Destination VM identity differs")
    if api_read("/api/v1/namespaces/kube-system")["metadata"]["uid"] != CLUSTER:
        raise RuntimeError("Destination cluster identity differs")
    if api_read("/api/v1/namespaces/" + BASE_NAMESPACE)["metadata"]["uid"] != BASE_UID:
        raise RuntimeError("Destination baseline namespace differs")


def lease_fresh(path, within):
    document = api_read(path, absent=True)
    if document is None or not document.get("spec", {}).get("renewTime"):
        return False
    age = datetime.now(UTC) - datetime.fromisoformat(document["spec"]["renewTime"].replace("Z", "+00:00"))
    return timedelta(seconds=-5) <= age < timedelta(seconds=within)


def bind_if_scheduler_unavailable(pod, run_id):
    metadata = pod["metadata"]
    namespace = f"sova-rke2-{run_id}"
    if (metadata["name"] != "canary" or metadata["namespace"] != namespace
            or metadata["labels"].get(MARK) != run_id or metadata.get("deletionTimestamp")):
        raise RuntimeError("Unexpected pending Pod identity")
    if pod["spec"].get("nodeName"):
        return False
    if lease_fresh("/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/kube-scheduler", 45):
        return False
    node = api_read("/api/v1/nodes/" + VM)
    conditions = {condition["type"]: condition["status"] for condition in node["status"]["conditions"]}
    if (node["metadata"]["uid"] != NODE_UID or node["spec"].get("unschedulable") or node["spec"].get("taints")
            or conditions.get("Ready") != "True" or any(conditions.get(condition) != "False" for condition in (
                "NetworkUnavailable", "MemoryPressure", "DiskPressure", "PIDPressure",
            )) or not lease_fresh("/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/" + VM, 80)):
        raise RuntimeError("Cannot place the trial on an unverified or unavailable RKE2 node")
    binding = {"apiVersion": "v1", "kind": "Binding", "metadata": {"name": "canary", "namespace": namespace,
               "uid": metadata["uid"]}, "target": {"kind": "Node", "name": VM}}
    url = f"/api/v1/namespaces/{namespace}/pods/canary"
    try:
        kube("create", "--raw", url + "/binding?fieldValidation=Strict", "-f", "-", data=json.dumps(binding).encode())
    except (RuntimeError, subprocess.TimeoutExpired):
        readback = api_read(url)
        if readback["metadata"]["uid"] != metadata["uid"] or readback["spec"].get("nodeName") != VM:
            raise
    return True


def reserve(count):
    sockets = []
    try:
        for _ in range(count):
            sock = socket.socket()
            sockets.append(sock)
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def stop_process(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


@contextmanager
def daemon(argv, log, ports):
    with log.open("wb") as out:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 45
            for port in ports:
                while True:
                    if proc.poll() is not None:
                        raise RuntimeError(f"Owned tunnel stopped: {log.name}")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                            break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise RuntimeError(f"Owned tunnel did not become ready: {log.name}") from None
                        time.sleep(0.2)
            yield
        finally:
            stop_process(proc)


def certificates(directory, scope):
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Sova personal {scope} trial")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
          .not_valid_after(now + timedelta(hours=2)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .sign(ca_key, hashes.SHA256()))
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    ca_path = directory / "ca.pem"
    ca_path.write_bytes(ca_pem)
    result = {}
    for side in ("source", "target"):
        for service in ("app", "db"):
            host = f"{service}.{side}.{scope}.sova.invalid"
            key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name).public_key(key.public_key())
                    .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                    .not_valid_after(now + timedelta(hours=2)).add_extension(
                        x509.SubjectAlternativeName([x509.DNSName(host)]), False).add_extension(
                        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False).sign(ca_key, hashes.SHA256()))
            result[side, service] = (host, cert.public_bytes(serialization.Encoding.PEM), key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ca_path, ca_pem, result


class TrialConfig:
    def __init__(self, directory, run_id, *, scope="gcp-rke2"):
        self.run_id, self.directory = run_id, directory
        self.replication_trial = False
        self.name = f"sova-rke2-{run_id}" if scope == "gcp-rke2" else f"sova-{scope}-{run_id}"
        self.application = f"gcp-orders-{run_id}" if scope == "gcp-rke2" else f"{scope}-orders-{run_id}"
        self.token = secrets.token_urlsafe(40)
        self.admin = {side: secrets.token_urlsafe(40) for side in ("source", "target")}
        self.roles = {f"orders_app_{run_id}": secrets.token_urlsafe(32), f"orders_batch_{run_id}": secrets.token_urlsafe(32)}
        self.app, self.batch = self.roles
        self.names = {k: f"gq_{k}_{run_id}" for k in ("src", "tgt")}
        self.ca_path, self.ca_pem, self.certs = certificates(directory, scope)
        ports = reserve(5)
        self.iap_port = ports[0]
        self.ports = dict(zip((('source', 'db'), ('source', 'app'), ('target', 'db'), ('target', 'app')), ports[1:]))
        self.sources = {source.removeprefix("src/"): (ROOT / source).read_bytes() for source in FILES}
        order_app = "sova/qualification/order_app.py"
        handler = b"        except psycopg.Error:\n"
        if self.sources[order_app].count(handler) != 2:
            raise RuntimeError("Expected bounded database handlers in the canary source")
        self.sources[order_app] = self.sources[order_app].replace(handler, b"""        except psycopg.Error as error:
            import logging
            logging.getLogger(__name__).warning('SOVA_CANARY_DB_ERROR %s %s %s', type(error).__name__, error.sqlstate,
                                              error.diag.message_primary or str(error).partition('\\n')[0])
""")
        hashes_by_path = {k: sha256(v).hexdigest() for k, v in self.sources.items()}
        self.source_digest = "sha256:" + sha256(json.dumps(hashes_by_path, sort_keys=True).encode()).hexdigest()

    def cli_dsn(self, side, database, role="postgres"):
        return make_conninfo(host=self.certs[side, "db"][0], hostaddr="127.0.0.1", port=self.ports[side, "db"],
                             dbname=database, user=role, password=self.admin[side] if role == "postgres" else self.roles[role],
                             sslmode="verify-full", sslrootcert=str(self.ca_path), connect_timeout=5,
                             options="-c statement_timeout=8000 -c lock_timeout=2000")

    def app_files(self, side, digest):
        dsn = make_conninfo(host=self.certs[side, "db"][0], hostaddr="127.0.0.1", port=DB_PORT,
                            dbname=self.names["src" if side == "source" else "tgt"], user=self.app,
                            password=self.roles[self.app], sslmode="verify-full", connect_timeout=4,
                            sslrootcert="/run/sova/database-ca.pem")
        _, certificate, key = self.certs[side, "app"]
        return {"server.pem": certificate, "server-key.pem": key, "database-ca.pem": self.ca_pem,
                "client.token": self.token.encode(), "database.dsn": dsn.encode(), "config.json": json.dumps({
                    "version": 1, "tenant_id": TENANT, "application_id": self.application, "run_id": self.name,
                    "side": side, "deployment_digest": digest,
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                }).encode()}


def upload_script(config, side="source"):
    _, cert, private_key = config.certs[side, "db"]
    service = b"""[Unit]
Description=Scoped Sova qualification app
After=postgresql.service
[Service]
User=sova-app
Group=sova-app
WorkingDirectory=/opt/sova
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=HOME=/run/sova-home
ExecStart=/usr/bin/python3 -m uvicorn sova.qualification.order_runtime:create_app --factory --host 127.0.0.1 --port 8080 --no-access-log --no-proxy-headers --ssl-certfile /run/sova/server.pem --ssl-keyfile /run/sova/server-key.pem
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
[Install]
WantedBy=multi-user.target
"""
    script = ["set -euo pipefail", "umask 027", "test \"$(cat /var/lib/sova-gcp-qualification/identity)\" = " + config.run_id,
              "id -u sova-app >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin sova-app",
              # libpq consults HOME for optional client credentials. Keep the
              # protected real home sealed and give the service an empty one.
              "install -d -m 0750 -o root -g sova-app /run/sova /run/sova-home",
              "install -d -m 0750 -o root -g postgres /etc/sova-pg"]

    def put(path, value, group="root", mode="0644"):
        data = base64.b64encode(value).decode()
        script.extend((f"install -d -m 0755 {shlex.quote(str(Path(path).parent))}" if path.startswith("/opt/sova/") else ":",
                       f"printf %s {shlex.quote(data)} | base64 -d | install -m {mode} -o root -g {group} /dev/stdin {shlex.quote(path)}"))

    for name, contents in config.sources.items():
        put("/opt/sova/" + name, contents)
    for name, contents in config.app_files(side, config.source_digest).items():
        put("/run/sova/" + name, contents, "sova-app", "0640")
    put("/etc/sova-pg/server.pem", cert, "postgres", "0640")
    put("/etc/sova-pg/server-key.pem", private_key, "postgres", "0640")
    hba = HBA
    if config.replication_trial:
        hba += b"hostssl replication sova_trial_replica 127.0.0.1/32 scram-sha-256\n"
    put("/etc/postgresql/17/main/pg_hba.conf", hba, "postgres", "0640")
    postgres_config = b"""listen_addresses = '127.0.0.1'
ssl = on
ssl_cert_file = '/etc/sova-pg/server.pem'
ssl_key_file = '/etc/sova-pg/server-key.pem'
password_encryption = 'scram-sha-256'
max_prepared_transactions = 0
log_min_error_statement = panic
"""
    if config.replication_trial:
        postgres_config += b"wal_keep_size = '64MB'\n"
    put("/etc/postgresql/17/main/conf.d/sova.conf", postgres_config)
    put("/etc/systemd/system/sova-trial-app.service", service)
    script.extend(("systemctl restart postgresql@17-main", "runuser -u postgres -- psql -Xq -v ON_ERROR_STOP=1 <<'SOVA_SQL'",
                   f"ALTER ROLE postgres PASSWORD '{config.admin[side]}';", "SOVA_SQL",
                   "systemctl daemon-reload", "systemctl start sova-trial-app"))
    return ("\n".join(script) + "\n").encode()


def source_host_key(source, status):
    deadline = time.monotonic() + 360
    while time.monotonic() < deadline:
        instance = source.describe(source.resources[0])
        source.owned(source.resources[0], instance)
        if str(instance["id"]) != str(status["instance_id"]):
            raise RuntimeError("GCE instance was replaced")
        output = execute(["gcloud", "compute", "instances", "get-serial-port-output", source.name,
                          f"--project={PROJECT}", f"--zone={ZONE}", "--port=1", "--quiet"], timeout=25).decode()
        if f"SOVA_GCP_PACKAGE_FAILED {source.run_id}" in output:
            raise RuntimeError("GCE Debian package installation failed")
        key = re.search(rf"SOVA_GCP_HOSTKEY {source.run_id} (ssh-ed25519 [A-Za-z0-9+/=]+)\s", output)
        if key and f"SOVA_GCP_PACKAGE_READY {source.run_id}" in output:
            return key[1]
        time.sleep(3)
    raise RuntimeError("GCE did not attest the SSH host key and finish its bootstrap")


def vm_ssh(config, provider, port, user, private_key, host_key):
    known = config.directory / f"{provider}-known-hosts"
    known.write_text(f"[127.0.0.1]:{port} {host_key}\n")
    return ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentitiesOnly=yes", "-o", "ExitOnForwardFailure=yes",
            "-o", f"UserKnownHostsFile={known}", "-i", str(private_key), "-p", str(port)], f"{user}@127.0.0.1"


@contextmanager
def vm_workload(config, side, provider, base, target):
    execute([*base, target, "sudo -n bash -s"], data=upload_script(config, side), timeout=120)
    paths = ["/opt/sova/" + name for name in config.sources]
    sums = execute([*base, target, shlex.join(("sha256sum", *paths))]).decode().splitlines()
    observed = [line.split(maxsplit=1) for line in sums]
    expected = [[sha256(config.sources[name]).hexdigest(), path] for name, path in zip(config.sources, paths)]
    if observed != expected:
        raise RuntimeError("Deployed VM canary code differs from the run bundle")
    ports = [config.ports[side, kind] for kind in ("db", "app")]
    forward = [f"127.0.0.1:{port}:127.0.0.1:{remote}" for port, remote in zip(ports, (DB_PORT, APP_PORT))]
    with daemon([*base, "-N", "-L", forward[0], "-L", forward[1], target], config.directory / f"{provider}-ssh.log", ports):
        yield


@contextmanager
def gce(config, status, *, side="source", source=None):
    source = source or Source(config.directory.parent, config.run_id)
    port = config.iap_port
    base, target = vm_ssh(config, "gce", port, CLIENT_USER, source.directory / "source-ssh",
                          source_host_key(source, status))
    iap = ["gcloud", "compute", "start-iap-tunnel", source.name, "22", f"--project={PROJECT}",
           f"--zone={ZONE}", f"--local-host-port=127.0.0.1:{port}", "--quiet"]
    with daemon(iap, config.directory / "iap.log", (port,)):
        try:
            with vm_workload(config, side, "gce", base, target):
                yield
        except Exception:
            for kind, command, data in (
                ("gce-app", "cd /opt/sova && exec sudo -n -u sova-app /usr/bin/python3 -", SOURCE_APP_PROBE.encode()),
                ("gce-db", "sudo -n tail -40 /var/log/postgresql/postgresql-17-main.log", None),
                ("gce-journal", "sudo -n journalctl -u sova-trial-app.service -n 40 --no-pager", None),
            ):
                try:
                    output = execute([*base, target, command], data=data, timeout=20)
                    (config.directory / (kind + "-private.log")).write_bytes(output)
                except (RuntimeError, subprocess.TimeoutExpired):
                    pass
            raise


def deployment_resources(config, app_image, db_image):
    namespace = config.name
    labels = {MARK: config.run_id}
    pod_security = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
    db_files = {"server.pem": config.certs["target", "db"][1], "server-key.pem": config.certs["target", "db"][2],
                "pg_hba.conf": TARGET_HBA, "admin-password": config.admin["target"].encode()}

    def obj(kind, name, **fields):
        return {"apiVersion": "v1", "kind": kind, "metadata": {"name": name, "namespace": namespace, "labels": labels}, **fields}

    def secret(name, payload):
        return obj("Secret", name, immutable=True, data={k: base64.b64encode(v).decode() for k, v in payload.items()})

    def mount(name, path):
        return {"name": name, "mountPath": path}

    def container(name, image, uid, **fields):
        return {"name": name, "image": image, "imagePullPolicy": "Never",
                "securityContext": {**pod_security, "runAsUser": uid, "runAsGroup": uid},
                "resources": {"requests": {"cpu": "75m", "memory": "96Mi"}, "limits": {"cpu": "750m", "memory": "384Mi"}}, **fields}

    db = container("postgres", db_image, 70, args=["postgres", "-c", "ssl=on", "-c", "ssl_cert_file=/run/sova-db/server.pem",
                   "-c", "ssl_key_file=/run/sova-db/server-key.pem", "-c", "hba_file=/run/sova-db/pg_hba.conf",
                   "-c", "max_prepared_transactions=0", "-c", "log_min_error_statement=panic"],
                   env=[{"name": k, "value": v} for k, v in {"POSTGRES_PASSWORD_FILE": "/run/sova-db/admin-password",
                        "POSTGRES_INITDB_ARGS": "--auth-host=scram-sha-256 --auth-local=peer --data-checksums",
                        "PGDATA": "/var/lib/postgresql/data/pgdata"}.items()],
                   volumeMounts=[mount("db-secret", "/run/sova-db"), mount("data", "/var/lib/postgresql/data"),
                                 mount("socket", "/var/run/postgresql"), mount("db-tmp", "/tmp")])
    app = container("orders", app_image, 10001, args=["python", "-m", "uvicorn", "sova.qualification.order_runtime:create_app",
                    "--factory", "--host", "0.0.0.0", "--port", str(APP_PORT), "--no-access-log", "--no-proxy-headers",
                    "--ssl-certfile", "/run/sova/server.pem", "--ssl-keyfile", "/run/sova/server-key.pem"],
                    volumeMounts=[mount("app-secret", "/run/sova")])
    specs = [{"name": key + "-secret", "secret": {"secretName": key, "defaultMode": 0o440}} for key in ("app", "db")]
    specs.extend({"name": name, "emptyDir": {"sizeLimit": size}} for name, size in (("data", "512Mi"), ("socket", "2Mi"), ("db-tmp", "8Mi")))
    pod = obj("Pod", "canary", spec={"serviceAccountName": "canary", "automountServiceAccountToken": False,
              "securityContext": {"runAsNonRoot": True, "fsGroup": 70, "seccompProfile": {"type": "RuntimeDefault"}},
              "containers": [db, app], "volumes": specs})
    service = obj("Service", "canary", spec={"selector": labels, "ports": [
        {"name": "db", "port": DB_PORT, "targetPort": DB_PORT}, {"name": "app", "port": APP_PORT, "targetPort": APP_PORT}]})
    policy = obj("NetworkPolicy", "deny-other-pods", apiVersion="networking.k8s.io/v1",
                 spec={"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": []})
    account = obj("ServiceAccount", "canary", automountServiceAccountToken=False)
    return {"apiVersion": "v1", "kind": "List", "items": [account, secret("db", db_files),
            secret("app", config.app_files("target", app_image.split("@", 1)[1])), pod, service, policy]}


@contextmanager
def rke2(config):
    bind_cluster()
    images = {}
    for name in ("app", "db"):
        dep = api_read(f"/apis/apps/v1/namespaces/{BASE_NAMESPACE}/deployments/orders-{name}")
        image = dep["spec"]["template"]["spec"]["containers"][0]["image"]
        if not re.fullmatch(r"local\.sova\.invalid/b0be270e62/(app|db)@sha256:[0-9a-f]{64}", image):
            raise RuntimeError("Expected the personal image cache digest")
        images[name] = image
    namespace = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": config.name,
                 "labels": {MARK: config.run_id, "pod-security.kubernetes.io/enforce": "restricted"}}}
    namespace_path = "/api/v1/namespaces/" + config.name
    created = api_create("/api/v1/namespaces", namespace, config.run_id)["metadata"]
    save(config.directory / "rke-scope.json", {"namespace": config.name, "namespace_uid": created["uid"], "run_id": config.run_id})
    scope = {"namespace_uid": created["uid"], "images": images}
    try:
        objects = deployment_resources(config, images["app"], images["db"])["items"]
        objects.sort(key=lambda item: item["kind"] == "Pod")
        for obj in objects:
            route = {"Secret": "secrets", "Pod": "pods", "Service": "services", "ServiceAccount": "serviceaccounts",
                     "NetworkPolicy": "networkpolicies"}[obj["kind"]]
            base = namespace_path if obj["apiVersion"] == "v1" else f"/apis/{obj['apiVersion']}/namespaces/{config.name}"
            api_create(base + "/" + route, obj, config.run_id)
        scope["placement"] = "scheduler"
        deadline = time.monotonic() + 220
        while True:
            pod = api_read(namespace_path + "/pods/canary")
            containers = pod.get("status", {}).get("containerStatuses", [])
            if len(containers) == 2 and all(row["ready"] is True for row in containers):
                break
            if scope["placement"] == "scheduler" and not pod["spec"].get("nodeName"):
                if bind_if_scheduler_unavailable(pod, config.run_id):
                    scope["placement"] = "explicit_binding_to_registered_node"
            if time.monotonic() >= deadline:
                save(config.directory / "rke-pod-status.json", pod.get("status", {}))
                raise RuntimeError("Both RKE2 canary containers must be Ready")
            time.sleep(2)
        service = api_read(namespace_path + "/services/canary")
        if pod["spec"].get("nodeName") != VM or pod["metadata"]["labels"].get(MARK) != config.run_id:
            raise RuntimeError("Qualified pod did not run in the registered personal VM")
        ip = pod["status"]["podIP"]
        if re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", ip) is None:
            raise RuntimeError("Unexpected IP for the scoped RKE2 pod")
        ssh_config = Path.home() / ".lima" / VM / "ssh.config"
        port = int(re.search(r"^  Port ([0-9]+)$", ssh_config.read_text(), re.M)[1])
        key = guest("cat", "/etc/ssh/ssh_host_ed25519_key.pub").decode().split()
        known = config.directory / "rke-known-hosts"
        known.write_text(f"[127.0.0.1]:{port} {key[0]} {key[1]}\n")
        ports = [config.ports["target", kind] for kind in ("db", "app")]
        forward = [f"127.0.0.1:{local}:{ip}:{remote}" for local, remote in zip(ports, (DB_PORT, APP_PORT))]
        argv = ["ssh", "-F", str(ssh_config), "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
                "-o", "ExitOnForwardFailure=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none",
                "-N", "-L", forward[0], "-L", forward[1], "lima-" + VM]
        with daemon(argv, config.directory / "rke-ssh.log", ports):
            scope["service_uid"] = service["metadata"]["uid"]
            scope["reported_image_ids"] = {state["name"]: state["imageID"] for state in containers}
            yield scope
    finally:
        scope["namespace_deleted"] = delete_namespace(config.name, config.run_id, created["uid"])
        scope["workloads_removed"] = True
        save(config.directory / "rke-cleanup.json", scope)


def delete_namespace(name, run_id, uid):
    if not re.fullmatch(r"[0-9a-f]{12}", run_id) or name != "sova-rke2-" + run_id:
        raise RuntimeError("Invalid qualification namespace")
    path = "/api/v1/namespaces/" + name
    current = api_read(path, absent=True)
    if current is None:
        return True
    metadata = current["metadata"]
    if metadata["uid"] != uid or metadata["labels"].get(MARK) != run_id:
        raise RuntimeError("Scoped RKE2 namespace changed before cleanup")
    resource_paths = [path + ending for ending in ("/pods/canary", "/services/canary", "/secrets/app", "/secrets/db",
                      "/serviceaccounts/canary")]
    resource_paths.append(f"/apis/networking.k8s.io/v1/namespaces/{name}/networkpolicies/deny-other-pods")

    def delete(url, object_uid):
        options = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": object_uid}}
        try:
            kube("delete", "--raw", url, "-f", "-", data=json.dumps(options).encode())
        except RuntimeError as error:
            if "(NotFound)" not in str(error):
                raise

    for url in resource_paths:
        item = api_read(url, absent=True)
        if item is not None:
            if item["metadata"]["labels"].get(MARK) != run_id:
                raise RuntimeError("Trial object label differs before deletion")
            if not item["metadata"].get("deletionTimestamp"):
                delete(url, item["metadata"]["uid"])
    if not metadata.get("deletionTimestamp"):
        delete(path, uid)
    deadline = time.monotonic() + 80
    while time.monotonic() < deadline:
        if api_read(path, absent=True) is None:
            return True
        if all(api_read(url, absent=True) is None for url in resource_paths):
            return False
        time.sleep(2)
    raise RuntimeError("Owned RKE2 workload or secret deletion is not confirmed")
