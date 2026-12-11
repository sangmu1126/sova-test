"""A single private kind Deployment for verifying a Harbor-built image's handoff."""

import base64
from copy import copy
from datetime import datetime, timedelta
from http.client import IncompleteRead
import hashlib
import io
import json
import re
import ssl
import subprocess
import tarfile
import time
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from sova.adapters.kubernetes.image_patch import (
    ADAPTER_ID, MARKER, KubernetesImagePatchAdapter, KubernetesImagePatchHTTPS, KubernetesImagePatchRegistration,
    deployment_configuration,
)
from sova.adapters.kubernetes.image_patch_runtime import KubernetesRuntimeChanged, KubernetesRuntimeCollector
from sova.adapters.sandbox.harbor import review_exported_harbor_candidate
from sova.adapters.sandbox.oci_image import image_identity
from sova.adapters.sandbox.trivy_image import verify_scratch_go_scan
from sova.domain.contracts import ContractError, ResourceScope
from sova.domain.discovery import KubernetesReadRegistration


REPOSITORY = "sova-qualification.local/verified-status"


def _run(*args, data=None, timeout=90):
    result = subprocess.run(args, input=data, capture_output=True, check=False, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{args[0]} for the owned kind fixture failed: {result.stderr[-1500:]}")
    return result.stdout


class LiveHarborDeployment:
    adapter_id = ADAPTER_ID
    source_files = ("Dockerfile", "status-label.txt")

    def __init__(self, *, assets, state_dir, harbor_assets, tenant, application, clock):
        self.assets, self.clock = assets, clock
        self.context = "kind-" + (state_dir / "cluster.txt").read_text().strip()
        if not re.fullmatch(r"kind-sova-harbor-runtime-[a-f0-9]{10}", self.context):
            raise ContractError("Only a run-owned kind cluster may be used")
        self.kubeconfig = str(state_dir / "config")
        api = json.loads(self.kube("config", "view", "--raw", "--minify", "-o", "json"))
        if api["current-context"] != self.context or len(api["clusters"]) != 1:
            raise ContractError("Exact kind context required")
        cluster = api["clusters"][0]["cluster"]
        self.endpoint = cluster["server"]
        if urlsplit(self.endpoint).hostname != "127.0.0.1":
            raise ContractError("The qualified API must be on loopback")
        self.ca = base64.b64decode(cluster["certificate-authority-data"], validate=True)
        self.ssl = ssl.create_default_context(cadata=self.ca.decode("ascii"))
        self.namespace = "harbor-candidate-" + uuid4().hex[:8]
        self.old_digest, self.new_digest = self._import_images()
        self.scans = self._require_clean_images()
        self._create_workload(application)
        uid = self.kube("get", "namespace", self.namespace, "-o", "jsonpath={.metadata.uid}").strip()
        self.reader = KubernetesReadRegistration(tenant, application, "local-kind", "local", self.endpoint,
            ("127.0.0.1",), hashlib.sha256(self.ca).hexdigest(), self.namespace, uid, 1,
            clock() - timedelta(seconds=2), clock() + timedelta(minutes=10))
        self.base = json.loads(self.kube("-n", self.namespace, "get", "deployment", "api", "-o", "json"))
        self.scope = ResourceScope(tenant, application, self.reader.environment_id,
            f"k8s://{self.namespace}/Deployment/api#{self.base['metadata']['uid']}")
        self.config_digest = deployment_configuration(self.base)
        self.resource_version = self.base["metadata"]["resourceVersion"]
        self.predecessor = None
        self.source_digest, self.candidate_source_digest = (self.source_identity(side) for side in ("current", "candidate"))
        self.base_body = self.health()
        if (self.base_body, self.base["spec"]["template"]["spec"]["containers"][0]["image"]) != (
                (assets / "current/status-label.txt").read_text(), REPOSITORY + "@sha256:" + self.old_digest):
            raise ContractError("Current deployed workload differs from registered fixture")
        self.patch_bytes = self.expected_body = (assets / "candidate/status-label.txt").read_bytes()
        self.load_rehearsal(harbor_assets)

    def source_identity(self, side):
        inputs = {"server.go": hashlib.sha256((self.assets / "server.go").read_bytes()).hexdigest(),
                  **{name: hashlib.sha256((self.assets / side / name).read_bytes()).hexdigest()
                     for name in self.source_files}}
        return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()

    def load_rehearsal(self, harbor_assets):
        assets = self.assets
        self.changed_path = "status-label.txt"
        self.before_patch_bytes = self.base_body.encode()
        self.tests_digest = hashlib.sha256((harbor_assets / "verifier-image/test.sh").read_bytes()).hexdigest()
        self.egress_digest = hashlib.sha256((harbor_assets / "helper-binding.json").read_bytes()).hexdigest()
        self.runner_digest = (harbor_assets / "agent-image-bash.iid").read_text().strip().removeprefix("sha256:")
        self.verifier_digest = (harbor_assets / "verifier-image-bash.iid").read_text().strip().removeprefix("sha256:")
        original_review = json.loads((harbor_assets / "candidate-gate.json").read_text())
        original_trial, = tuple((harbor_assets / "jobs/sova-local-status-model-final").glob("task__*/result.json"))
        original_bytes = original_trial.read_bytes()
        if hashlib.sha256(original_bytes).hexdigest() != original_review["harbor_trial_sha256"]:
            raise ContractError("Original Harbor task receipt differs from the anchored receipt")
        self.task_checksum = json.loads(original_bytes)["task_checksum"]
        self.registered_at = datetime.fromisoformat((assets / "harbor-registered-at.txt").read_text().strip())
        trial, = tuple((assets / "harbor-fresh/written-byte-requalification").glob("task__*/result.json"))
        self.trial_bytes = trial.read_bytes()
        self.trial_digest = hashlib.sha256(self.trial_bytes).hexdigest()
        if (trial.parent / "artifacts/workspace/status-label.txt").read_bytes() != self.patch_bytes:
            raise ContractError("Fresh Harbor output differs from the candidate packaged bytes")

    def kube(self, *arguments, data=None, timeout=65):
        return _run("kubectl", "--kubeconfig", self.kubeconfig, "--context", self.context,
                    *arguments, data=data, timeout=timeout)

    def _import_images(self):
        digests = []
        node = self.context.removeprefix("kind-") + "-control-plane"
        label = _run("docker", "inspect", "--format", '{{index .Config.Labels "io.x-k8s.kind.cluster"}}', node).strip()
        if label != self.context.removeprefix("kind-"):
            raise ContractError("kind node ownership differs")
        for stage in ("current", "candidate"):
            layout = self.assets / (stage + "-layout")
            identity = image_identity(layout, architecture="arm64")
            digest = identity["manifest_digest"]
            declared = REPOSITORY + ":" + stage
            index = json.loads((layout / "index.json").read_bytes())
            manifest, = index["manifests"]
            if manifest["digest"] != digest:
                raise ContractError("OCI import index differs from its verified manifest")
            # A local exporter may omit the name. Bind the import name to the
            # verified descriptor without changing any content-addressed blob.
            manifest.setdefault("annotations", {}).update({
                "org.opencontainers.image.ref.name": stage,
                "io.containerd.image.name": declared,
            })
            index_bytes = json.dumps(index).encode()
            index_member = tarfile.TarInfo("index.json")
            index_member.size = len(index_bytes)
            path = self.assets / (stage + ".tar")
            with tarfile.open(path, "w") as archive:
                archive.addfile(index_member, io.BytesIO(index_bytes))
                for relative in ("oci-layout", "blobs"):
                    archive.add(layout / relative, arcname=relative)
            with path.open("rb") as packed:
                loaded = subprocess.run(["docker", "exec", "-i", node, "ctr", "-n", "k8s.io", "images",
                                         "import", "--digests", "-"], stdin=packed, capture_output=True,
                                        check=False, text=True, timeout=90)
            if loaded.returncode:
                raise RuntimeError("OCI import into the owned kind node failed: " + loaded.stderr[-600:])
            already = _run("docker", "exec", node, "ctr", "-n", "k8s.io", "images", "list", "-q").splitlines()
            pinned = REPOSITORY + "@" + digest
            if pinned not in already:
                _run("docker", "exec", node, "ctr", "-n", "k8s.io", "images", "tag", declared, pinned)
            digests.append(digest.removeprefix("sha256:"))
        return tuple(digests)

    def _require_clean_images(self):
        scan_root = self.assets / "trivy-current"
        pins = json.loads((scan_root / "pins.json").read_text())
        reviews = {}
        for side, manifest in (("current", self.old_digest), ("candidate", self.new_digest)):
            reviews[side] = verify_scratch_go_scan(self.assets / (side + "-layout"), architecture="arm64",
                manifest_digest="sha256:" + manifest, report=(scan_root / (side + ".json")).read_bytes(),
                report_digest=pins[side], database_metadata=(scan_root / "db-metadata.json").read_bytes(),
                database_digest=pins["database"], binary="server", go_version="v1.27.4", now=self.clock())
            if reviews[side]["result"] != "pass":
                raise ContractError("Actual image dependency scan must pass before promotion")
        return reviews

    def _create_workload(self, application):
        self.kube("create", "namespace", self.namespace)
        labels = {"app.kubernetes.io/name": "api", "app.kubernetes.io/part-of": application}
        pod = {"metadata": {"labels": labels}, "spec": {"automountServiceAccountToken": False, "containers": [{
            "name": "http", "image": REPOSITORY + "@sha256:" + self.old_digest, "imagePullPolicy": "Never",
            "ports": [{"name": "http", "containerPort": 8080}], "readinessProbe": {"httpGet": {"path": "/health", "port": 8080}},
            "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
            "resources": {"requests": {"cpu": "5m", "memory": "8Mi"}, "limits": {"cpu": "100m", "memory": "64Mi"}},
        }]}}
        workload = [
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "api", "labels": labels},
             "spec": {"replicas": 1, "selector": {"matchLabels": labels}, "template": pod}},
            {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "health"},
             "spec": {"selector": labels, "ports": [{"name": "http", "port": 8080, "targetPort": 8080}]}},
        ]
        for name in ("reviewer", "writer"):
            workload.append({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name}})
        self.kube("-n", self.namespace, "apply", "-f", "-", data=json.dumps({"kind": "List", "apiVersion": "v1", "items": workload}))
        ns = {"apiGroups": [""], "resources": ["namespaces"], "resourceNames": [self.namespace], "verbs": ["get"]}
        for name, verbs in (("writer", ["get", "patch"]), ("reviewer", ["get"])):
            deployment = {"apiGroups": ["apps"], "resources": ["deployments"], "resourceNames": ["api"], "verbs": verbs}
            rules = [deployment]
            if name == "reviewer":
                rules.extend((
                    {"apiGroups": ["apps"], "resources": ["replicasets"], "verbs": ["list"]},
                    {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]},
                    {"apiGroups": [""], "resources": ["services/proxy"], "resourceNames": ["http:health:8080"], "verbs": ["get"]},
                ))
            for kind, scope_rules in (("Role", rules), ("ClusterRole", [ns])):
                cluster_scope = kind == "ClusterRole"
                label = self.namespace + "-" + name
                metadata = {"name": label} if cluster_scope else {"name": label, "namespace": self.namespace}
                objects = [
                    {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": metadata, "rules": scope_rules},
                    {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind + "Binding", "metadata": metadata,
                     "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": label},
                     "subjects": [{"kind": "ServiceAccount", "name": name, "namespace": self.namespace}]},
                ]
                self.kube("apply", "-f", "-", data=json.dumps({"kind": "List", "apiVersion": "v1", "items": objects}))
        self.writer = self.kube("-n", self.namespace, "create", "token", "writer", "--duration=600s").strip()
        self.observer = self.kube("-n", self.namespace, "create", "token", "reviewer", "--duration=600s").strip()
        assert self.writer != self.observer
        self.kube("-n", self.namespace, "rollout", "status", "deployment/api", "--timeout=45s")

    def health(self):
        with httpx.Client(verify=self.ssl, trust_env=False, follow_redirects=False, timeout=3) as client:
            response = client.get(self.endpoint + f"/api/v1/namespaces/{self.namespace}/services/http:health:8080/proxy/health",
                                  headers={"authorization": "Bearer " + self.observer})
            if response.status_code != 200 or len(response.content) > 100:
                raise ContractError(f"Independent health check returned HTTP {response.status_code}")
            return response.text

    def register(self, artifact, request, receipt):
        registration = KubernetesImagePatchRegistration(self.reader, self.scope, "api", self.base["metadata"]["uid"],
            "http", REPOSITORY, self.old_digest, self.config_digest, self.resource_version, 1, artifact,
            request.fingerprint, receipt.fingerprint, request.proposal.fingerprint, self.clock(),
            min(self.reader.valid_until, receipt.valid_until), base_command_digest=self.predecessor)
        self.registration = registration
        self.readback_transport_retries = 0
        args = {"current_registration": lambda: self.registration, "authenticate_registration": lambda seen: seen == registration,
                "authorize": lambda command, _: command.scope == self.scope, "clock": self.clock}
        self.writes = KubernetesImagePatchAdapter(registration, transport=KubernetesImagePatchHTTPS(
            registration, ca_pem=self.ca, token_provider=lambda: self.writer), **args)
        self.reads = KubernetesRuntimeCollector(registration, transport=KubernetesImagePatchHTTPS(
            registration, ca_pem=self.ca, token_provider=lambda: self.observer), **args)
        return self.writes

    def candidate(self, sandbox, proposal, *, now):
        if now - self.registered_at > timedelta(minutes=10):
            raise ContractError("Harbor run is too old for this ephemeral qualification")
        return review_exported_harbor_candidate(sandbox, image_layout=self.assets / "candidate-layout", architecture="arm64",
            task_checksum=self.task_checksum, result_bytes=self.trial_bytes,
            expected_result_digest=self.trial_digest, patch_bytes=self.patch_bytes,
            verified_patch_digest=proposal.patch_artifact_digest, candidate_image_digest=self.new_digest,
            registered_at=self.registered_at, now=now)

    def restore_previous(self, command):
        deployment = self.reads.reader._deployment(command)
        metadata = deployment["metadata"]
        if (metadata["uid"] != self.base["metadata"]["uid"]
                or metadata["annotations"].get(MARKER) != command.fingerprint
                or deployment["spec"]["template"]["spec"]["containers"][0]["image"] != self.registration.image
                or deployment_configuration(deployment) != self.config_digest):
            raise ContractError("The previously approved effect is no longer active")
        if self.review_previous_image()["result"] != "pass":
            raise ContractError("The preceding image must still pass the dependency scan")
        restore = copy(self)
        restore.base = deployment
        restore.predecessor = command.fingerprint
        restore.resource_version = metadata["resourceVersion"]
        restore.old_digest, restore.new_digest = self.new_digest, self.old_digest
        restore.source_digest, restore.candidate_source_digest = self.candidate_source_digest, self.source_digest
        restore.base_body, restore.patch_bytes = self.patch_bytes.decode(), self.base_body.encode()
        restore.before_patch_bytes = self.patch_bytes
        restore.expected_body = restore.patch_bytes
        return restore

    def review_previous_image(self):
        return self._require_clean_images()["current"]

    def observe(self, command):
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            try:
                snapshot = self.reads.collect(command)
                if snapshot.rollout_ready:
                    if self.health().encode() != self.expected_body:
                        raise ContractError("Independently read HTTP body differs from the verified response")
                    return snapshot
            except KubernetesRuntimeChanged:
                pass
            except (httpx.ReadError, httpx.ReadTimeout, httpx.RemoteProtocolError):
                self.readback_transport_retries += 1
            except ContractError as error:
                if not isinstance(error.__cause__, (ConnectionError, TimeoutError, IncompleteRead)):
                    raise
                self.readback_transport_retries += 1
            time.sleep(.3)
        raise ContractError("Installed manifest was not independently ready before the deadline")
