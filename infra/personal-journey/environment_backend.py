"""Fixed personal AWS/VM operations for environment_lifecycle; no wipe API."""
from datetime import UTC, datetime, timedelta
import hashlib
import base64
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tarfile
import time

from environment_lifecycle import (ACCOUNT, CLUSTER, INFRA, INSTANCE, MACHINE, NAMESPACE,
                                   NS_UID, RUN, SERVICE_UID, VM, Refused, atomic_json,
                                   digest, private_directory, read_private)

from personal_source import VPC

PREVIOUS_PROXY_DIGEST = "sha256:36cbd2f5e9db6d6a6a012baabf58dcf77a2aba30d31792e140951e693674b30e"
PROXY_DIGEST = "sha256:d742c48564bc8ae651fd6851475d53349d01ebe944b196c0e0963d1ae5b1be80"
IDLE_SQL = ("BEGIN READ ONLY; SELECT (SELECT count(*) FROM sova_control.plans),"
            "(SELECT count(*) FROM sova_control.operations),(SELECT count(*) FROM sova_control.effects); ROLLBACK;")
READ_CONTROL_COUNTS = r"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

machine, namespace, name, uid, run, query = sys.argv[1:]
if Path('/etc/machine-id').read_text().strip() != machine:
    raise SystemExit('Destination machine identity changed')
if namespace != 'sj-' + run or not re.fullmatch(r'orders-db-[a-z0-9-]+', name):
    raise SystemExit('Invalid control database pod identity')
cri = ['/var/lib/rancher/rke2/bin/crictl', '--runtime-endpoint', 'unix:///run/k3s/containerd/containerd.sock']
items = json.loads(subprocess.check_output(cri + ['ps', '-o', 'json'], timeout=10))['containers']
expected = {'io.kubernetes.pod.name': name, 'io.kubernetes.pod.uid': uid,
            'io.kubernetes.pod.namespace': namespace, 'io.kubernetes.container.name': 'postgres'}
rows = [row for row in items if row.get('state') == 'CONTAINER_RUNNING'
        and all(row.get('labels', {}).get(key) == value for key, value in expected.items())]
if len(rows) != 1 or not re.fullmatch(r'[a-f0-9]{64}', rows[0]['id']):
    raise SystemExit('One matching control database container required')
os.execv(cri[0], cri + ['exec', rows[0]['id'], 'psql', '-qXAt', '-v', 'ON_ERROR_STOP=1',
                       '-U', 'postgres', '-d', 'sj_control_' + run, '-c', query])
"""


def verify_scan(image_dir, now):
    from prepare_canary import artifact
    from scan_built_image import bind_config

    image = artifact(image_dir)
    summary = json.loads((image_dir / "scan-summary.json").read_text())
    report_path = image_dir / "scan.json"
    report = json.loads(report_path.read_text())
    db = summary["vulnerability_db"]
    at = datetime.fromisoformat(summary["observed_at"])
    if (not at <= now <= at + timedelta(hours=24)
            or not datetime.fromisoformat(db["UpdatedAt"].replace("Z", "+00:00")) <= now
            < datetime.fromisoformat(db["NextUpdate"].replace("Z", "+00:00"))
            or summary.get("suppression_used") is not False
            or summary["scanner_report_sha256"] != digest(report_path)
            or any(x.get("Vulnerabilities") for x in report.get("Results", []))
            or not report.get("Results")):
        raise Refused("Fresh unsuppressed exact-image scan required")
    bind_config(image, report, image_dir / "canary.oci.tar")
    with tarfile.open(image_dir / "canary.oci.tar") as archive:
        member = archive.extractfile("blobs/sha256/" + image["manifest_digest"].removeprefix("sha256:"))
        if member is None:
            raise Refused("Actual OCI manifest required")
        manifest_bytes = member.read(1_048_577)
        if len(manifest_bytes) > 1_048_576 or "sha256:" + hashlib.sha256(manifest_bytes).hexdigest() != image["manifest_digest"]:
            raise Refused("OCI manifest bytes differ")
        if json.loads(manifest_bytes)["config"]["digest"] != image["config_digest"]:
            raise Refused("Manifest config binding differs")
    if image["manifest_digest"] != PROXY_DIGEST:
        raise Refused("Different proxy requires explicit deployment qualification")
    return image


class Backend:
    def __init__(self, config):
        import boto3
        from botocore.config import Config

        self.config = config
        self.session = boto3.Session(profile_name="default", region_name="ap-northeast-2")
        self.api_config = Config(connect_timeout=5, read_timeout=20, retries={"max_attempts": 1})
        self.ec2 = self.session.client("ec2", config=self.api_config)
        self.ssm = self.session.client("ssm", config=self.api_config)
        self.codes = {p.name: digest(p) for p in INFRA.glob("*.py")}

    def check_code(self):
        if {p.name: digest(p) for p in INFRA.glob("*.py")} != self.codes:
            raise Refused("Maintenance code changed during execution")

    def verify_source(self):
        if self.session.client("sts", config=self.api_config).get_caller_identity()["Account"] != ACCOUNT:
            raise Refused("Wrong personal AWS account")
        item = self.ec2.describe_instances(InstanceIds=[INSTANCE])["Reservations"][0]["Instances"][0]
        if ({t["Key"]: t["Value"] for t in item.get("Tags", [])}.get("RunId") != RUN
                or item["VpcId"] != VPC):
            raise Refused("Owned source identity changed")
        return item

    def command(self, argv, *, timeout=60, data=None):
        environment = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1",
                       "PYTHONPATH": str(INFRA.parents[1] / "src") + os.pathsep + self.config["security_source"]}
        result = subprocess.run([str(x) for x in argv], input=data, capture_output=True, timeout=timeout, env=environment)
        if result.returncode:
            # No CalledProcessError, argv or remote stdout is exposed.
            raise Refused("Maintenance subcommand refused; exit=" + str(result.returncode))
        return result.stdout

    def guest(self, *args):
        return self.command(["limactl", "shell", "--workdir=/", VM, "--", "sudo", "-n", *args], timeout=90)

    def kube(self, *args):
        return self.guest("/var/lib/rancher/rke2/bin/kubectl", "--kubeconfig", "/etc/rancher/rke2/rke2.yaml",
                          "--request-timeout=15s", *args)

    def inspect(self):
        item = self.verify_source()
        rows = [json.loads(x) for x in self.command(["limactl", "list", "--json"]).splitlines() if x]
        vm = next((x for x in rows if x["name"] == VM), None)
        return {"account": ACCOUNT, "run_id": RUN, "source_state": item["State"]["Name"],
                "vm_state": vm["status"] if vm else "MISSING", "storage_deleted": False}

    def control_counts(self):
        try:
            return self.kube("-n", NAMESPACE, "exec", "deployment/orders-db", "-c", "postgres", "--",
                             "psql", "-qXAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d",
                             "sj_control_" + RUN, "-c", IDLE_SQL).decode().strip()
        except (Refused, subprocess.TimeoutExpired):
            # Kubernetes exec streaming can be transiently unavailable even if
            # the apiserver can still identify the Ready local database pod.
            response = json.loads(self.kube("-n", NAMESPACE, "get", "pods", "-l",
                                           f"sova.run={RUN},sova.role=db", "-o", "json"))
            candidates = [pod for pod in response["items"]
                          if not pod["metadata"].get("deletionTimestamp")
                          and any(container["name"] == "postgres" and container["ready"] is True
                                  for container in pod["status"].get("containerStatuses", []))]
            if len(candidates) != 1:
                raise Refused("Owned database pod cannot be uniquely identified")
            pod = candidates[0]["metadata"]
            return self.guest("python3", "-c", READ_CONTROL_COUNTS, MACHINE, NAMESPACE, pod["name"],
                              pod["uid"], RUN, IDLE_SQL).decode().strip()

    def assert_idle(self):
        if self.verify_source()["State"]["Name"] == "stopped":
            return
        if self.guest("cat", "/etc/machine-id").decode().strip() != MACHINE:
            raise Refused("Cannot establish destination identity before maintenance stop")
        namespace = json.loads(self.kube("get", "ns", NAMESPACE, "-o", "json"))
        if namespace["metadata"]["uid"] != NS_UID:
            raise Refused("Destination namespace replaced")
        counts = self.control_counts()
        if counts != "0|0|0":
            raise Refused("Existing product work prevents uncoordinated maintenance stop")

    def script(self, name, *args, timeout=480):
        self.check_code()
        if name not in self.codes:
            raise Refused("Only fixed maintenance scripts may execute")
        return self.command([self.config["python"], INFRA / name, *args], timeout=timeout)

    def preflight(self, inputs, config):
        private_directory(config["workspace"])
        scope = self.inspect()
        if scope["source_state"] != "stopped" or scope["vm_state"] not in ("Running", "Stopped"):
            raise Refused("Stopped owned source and existing VM required")
        # Scanning must be completed before AWS is started. No stale scan is
        # accepted just because an older maintenance run once passed.
        verify_scan(Path(config["proxy_image"]), datetime.now(UTC))
        if Path(config["proxy_scan"]) != Path(config["proxy_image"]) / "scan.json":
            raise Refused("The proxy scan must belong to this exact local artifact")
        item = json.loads((inputs / "identity.json").read_text())
        if item["run_id"] != RUN or item["namespace"] != NAMESPACE:
            raise Refused("Existing input identity changed")
        if scope["vm_state"] == "Stopped":
            atomic_json(Path(config["workspace"]) / "vm-start.json", {"vm": VM, "requested": True,
                        "cloud_compute_started": False, "at": datetime.now(UTC).isoformat()})
            self.command(["limactl", "start", VM], timeout=180)
        if self.guest("cat", "/etc/machine-id").decode().strip() != MACHINE:
            raise Refused("Destination machine replaced")
        uids = json.loads(self.kube("get", "ns", "kube-system", NAMESPACE, "-o", "json"))
        if {x["metadata"]["name"]: x["metadata"]["uid"] for x in uids["items"]} != {
            "kube-system": CLUSTER, NAMESPACE: NS_UID
        }:
            raise Refused("Destination cluster or namespace replaced")
        # Reopening a retained encrypted file is necessary before a stopped VM
        # can answer DB checks. No formatting or namespace recreation is used.
        self.unlock_volume(inputs)
        self.kube("-n", NAMESPACE, "rollout", "status", "deployment/orders-db", "--timeout=60s")
        counts = self.control_counts()
        if counts != "0|0|0":
            raise Refused("Existing product work requires coordinated credential handoff")
        generations = []
        for kind in ("app", "db"):
            deploy = json.loads(self.kube("-n", NAMESPACE, "get", "deployment", "orders-" + kind, "-o", "json"))
            if deploy["metadata"]["labels"].get("sova.run") != RUN:
                raise Refused("Deployment ownership changed")
            secret = next(v["secret"]["secretName"] for v in deploy["spec"]["template"]["spec"]["volumes"] if v["name"] == "input")
            match = re.fullmatch("orders-" + kind + r"-input-v([0-9]+)", secret)
            if not match:
                raise Refused("Unknown credential generation")
            generations.append(int(match[1]))
        if len(set(generations)) != 1:
            raise Refused("Partial credential rollout requires readback, never replay")
        entry_generations = []
        for side in ("source", "target"):
            deployment = json.loads(self.kube("-n", NAMESPACE, "get", "deployment", "orders-entry-" + side, "-o", "json"))
            reference = next(v["secret"]["secretName"] for v in deployment["spec"]["template"]["spec"]["volumes"] if v["name"] == "tls")
            match = re.fullmatch(r"orders-entry-tls-v([0-9]+)", reference)
            if not match or deployment["metadata"]["labels"].get("sova.run") != RUN:
                raise Refused("Unknown entry credential generation")
            entry_generations.append(int(match[1]))
        if len(set(entry_generations)) != 1:
            raise Refused("Partial entry rollout requires independent readback")
        entry = json.loads(self.kube("-n", NAMESPACE, "get", "svc", "orders-entry", "-o", "json"))
        if entry["metadata"]["uid"] != SERVICE_UID or entry["spec"]["selector"] != {
            "sova.run": RUN, "sova.role": "edge", "sova.side": "source"
        }:
            raise Refused("A changed route cannot be reset as a restart")
        return {"source_state": scope["source_state"], "input_generation": generations[0], "entry_generation": entry_generations[0]}

    def renew_inputs(self, old, new, until):
        self.script("reissue_canary_certificates.py", "--inputs", old, "--output", new, "--renew-until", until)

    def unlock_volume(self, inputs):
        self.script("restore_volume.py", "--inputs", inputs, timeout=160)

    def renew_source(self, inputs, output):
        self.script("renew_source.py", "--inputs", inputs, "--artifacts", output)

    def renew_target(self, inputs, output, generation):
        self.script("renew_target.py", "--inputs", inputs, "--artifacts", output,
                    "--previous-generation", generation, "--generation", generation + 1)

    def network(self, mode, inputs, output, config):
        self.script("personal_wireguard.py", mode, "--inputs", inputs, "--artifacts", output,
                    "--proxy-image", config["proxy_image"], "--proxy-scan", config["proxy_scan"])

    def connect(self, inputs, network, output):
        self.script("connect_wireguard.py", "--inputs", inputs, "--wireguard", network, "--artifacts", output)
        path = output / "connections.json"
        data = read_private(path)
        if data.get("ready") is not True or data.get("listener_only") is not False or len(data.get("checks", {})) != 4:
            raise Refused("Real four-path TLS verification is incomplete")
        self.pin_processes(data["children"], output)
        return path

    def renew_entry(self, inputs, output, generation):
        self.script("lifecycle_entry.py", "prepare", "--inputs", inputs, "--output", output)
        self.script("renew_entry.py", "--prepared", output, "--artifacts", output.parent / "entry-renewal",
                    "--tls-only", "--previous-generation", generation, "--generation", generation + 1,
                    "--proxy-directory", self.config["proxy_image"])
        return output

    def verify_entry(self, inputs, links, entry, output):
        self.script("lifecycle_entry.py", "verify", "--inputs", inputs, "--connections", links, "--output", output)
        return read_private(output / "result.json")

    def pin_processes(self, children, directory):
        records = []
        for child in children:
            pid = child["pid"]
            command = self.command(["ps", "-p", pid, "-o", "command="])
            if not command.strip().startswith(b"ssh ") or str(directory).encode() not in command:
                raise Refused("Only this run's pinned SSH processes can be recorded")
            records.append({"pid": pid, "command_sha256": hashlib.sha256(command).hexdigest(),
                            "started": self.command(["ps", "-p", pid, "-o", "lstart="]).decode().strip()})
        atomic_json(directory / "processes.json", {"processes": records})

    def stop_source(self):
        item = self.verify_source()
        state = item["State"]["Name"]
        if state == "stopped":
            return
        if state not in ("running", "pending", "stopping"):
            raise Refused("Unexpected source state; no force stop")
        guard_error = None
        if state == "running":
            try:
                self.persist_boot_guard()
            except Exception as exc:
                guard_error = type(exc).__name__
        if state != "stopping":
            self.ec2.stop_instances(InstanceIds=[INSTANCE])
        self.ec2.get_waiter("instance_stopped").wait(InstanceIds=[INSTANCE], WaiterConfig={"Delay": 5, "MaxAttempts": 40})
        if self.verify_source()["State"]["Name"] != "stopped":
            raise Refused("Source stop readback failed")
        if guard_error:
            raise Refused("Source stopped, but next-boot guard requires independent readback")

    def persist_boot_guard(self):
        self.check_code()
        code = (INFRA / "environment_boot_guard.py").read_bytes()
        command = "python3 -c \"import base64;exec(base64.b64decode('" + base64.b64encode(code).decode() + "'))\""
        identifier = self.ssm.send_command(InstanceIds=[INSTANCE], DocumentName="AWS-RunShellScript",
            Comment="Preserve current deadline; bounded grace on next personal boot",
            Parameters={"commands": [command], "executionTimeout": ["30"]})["Command"]["CommandId"]
        receipt = Path(self.config["workspace"]) / ("boot-stop-" + identifier + ".json")
        metadata = {"command_id": identifier, "instance": INSTANCE,
                    "code_sha256": hashlib.sha256(code).hexdigest(), "status": "PENDING"}
        atomic_json(receipt, metadata)
        end = time.monotonic() + 50
        while time.monotonic() < end:
            try:
                response = self.ssm.get_command_invocation(CommandId=identifier, InstanceId=INSTANCE)
            except self.ssm.exceptions.InvocationDoesNotExist:
                time.sleep(.5)
                continue
            if response["Status"] not in ("Pending", "InProgress", "Delayed"):
                if response["Status"] != "Success":
                    atomic_json(receipt, {**metadata, "status": response["Status"]})
                    raise Refused("Next-boot guard was not confirmed")
                value = json.loads(response["StandardOutputContent"])
                if value.get("next_boot_grace_seconds") != 480 or value.get("active_deadline_extended") is not False:
                    raise Refused("Next-boot guard response differs")
                atomic_json(receipt, {**metadata, "status": "Success", "result": value})
                return
            time.sleep(.5)
        raise Refused("Next-boot guard command did not settle")

    def reconcile_source_failure(self, state):
        if self.verify_source()["State"]["Name"] != "stopped":
            raise Refused("Only an independently stopped source may be reconciled")
        request = read_private(Path(state["directory"]) / "source/command.json")
        if request["instance"] != INSTANCE:
            raise Refused("Recorded source command belongs to another instance")
        response = self.ssm.get_command_invocation(CommandId=request["command_id"], InstanceId=INSTANCE)
        if response["Status"] not in ("Success", "Failed", "Cancelled", "TimedOut"):
            raise Refused("Pending remote work must not resume after a new boot")
        if self.guest("cat", "/etc/machine-id").decode().strip() != MACHINE:
            raise Refused("Destination identity changed")
        namespace = json.loads(self.kube("get", "ns", NAMESPACE, "-o", "json"))
        if namespace["metadata"]["uid"] != NS_UID:
            raise Refused("Destination namespace replaced")
        for kind in ("app", "db"):
            deployment = json.loads(self.kube("-n", NAMESPACE, "get", "deploy", "orders-" + kind, "-o", "json"))
            references = [v["secret"]["secretName"] for v in deployment["spec"]["template"]["spec"]["volumes"] if v["name"] == "input"]
            if references != ["orders-" + kind + "-input-v" + str(state["generation"])]:
                raise Refused("Target changed after the source failure")
        counts = self.kube("-n", NAMESPACE, "exec", "deployment/orders-db", "--", "psql", "-XAt", "-U", "postgres",
                           "-d", "sj_control_b0be270e62", "-c", "SELECT (SELECT count(*) FROM sova_control.plans),(SELECT count(*) FROM sova_control.operations),(SELECT count(*) FROM sova_control.effects)").decode().strip()
        if counts != "0|0|0":
            raise Refused("Product work prevents maintenance reconciliation")
        return {"source_stopped": True, "target_generation_unchanged": True, "product_work_counts": counts,
                "source_command_id": request["command_id"], "source_command_status": response["Status"],
                "business_migration_qualified": False, "observed_at": datetime.now(UTC).isoformat()}

    def reconcile_entry_failure(self, state):
        if self.verify_source()["State"]["Name"] != "stopped":
            raise Refused("Source must be stopped")
        directory = Path(state["directory"])
        if self.guest("cat", "/etc/machine-id").decode().strip() != MACHINE:
            raise Refused("Destination machine differs")
        namespace = json.loads(self.kube("get", "ns", NAMESPACE, "-o", "json"))
        if namespace["metadata"]["uid"] != NS_UID:
            raise Refused("Destination namespace differs")
        report = read_private(directory / "entry-renewal/result.json")
        if report.get("patches") != [] or report.get("tls_only") is not True:
            raise Refused("An actual or uncertain entry patch requires manual review")
        old_reference, next_reference = report["previous_secret"], report["new_secret"]
        if (not re.fullmatch(r"orders-entry-tls-v[0-9]+", old_reference)
                or not re.fullmatch(r"orders-entry-tls-v[0-9]+", next_reference)):
            raise Refused("Unknown entry references")
        if self.kube("-n", NAMESPACE, "get", "secret", next_reference, "--ignore-not-found", "-o", "name").strip():
            raise Refused("A new entry Secret exists; do not replay creation")
        for name, volume, expected in [("orders-app", "input", "orders-app-input-v" + str(state["generation"])),
                ("orders-db", "input", "orders-db-input-v" + str(state["generation"])),
                ("orders-entry-source", "tls", old_reference), ("orders-entry-target", "tls", old_reference)]:
            deployment = json.loads(self.kube("-n", NAMESPACE, "get", "deploy", name, "-o", "json"))
            references = [v["secret"]["secretName"] for v in deployment["spec"]["template"]["spec"]["volumes"] if v["name"] == volume]
            if references != [expected] or deployment["metadata"]["labels"].get("sova.run") != RUN:
                raise Refused("Observed workload generation differs")
        counts = self.kube("-n", NAMESPACE, "exec", "deployment/orders-db", "--", "psql", "-XAt", "-U", "postgres",
                           "-d", "sj_control_b0be270e62", "-c", "SELECT (SELECT count(*) FROM sova_control.plans),(SELECT count(*) FROM sova_control.operations),(SELECT count(*) FROM sova_control.effects)").decode().strip()
        if counts != "0|0|0":
            raise Refused("Existing product work prevents reconciliation")
        reviewed = read_private(directory / "network/reviewed-plan.json")
        applied = read_private(directory / "network/apply-result.json")
        rules = self.ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [reviewed["source_group_id"]]}])["SecurityGroupRules"]
        if set(applied["ingress_rule_ids"]) & {r["SecurityGroupRuleId"] for r in rules}:
            raise Refused("Trial ingress still exists")
        endpoint = json.loads(self.guest("cat", "/run/sova-wireguard-" + RUN + "/state.json"))
        if (endpoint.get("applied") is not False or endpoint["public_key"] != reviewed["target"]["public_key"]
                or endpoint["expires_at"] != reviewed["expires_at"]):
            raise Refused("Target link closure not confirmed")
        if any(x["ifname"] == "sova-b0be" for x in json.loads(self.guest("ip", "-j", "link", "show"))):
            raise Refused("WireGuard link still present")
        for path in directory.glob("*/processes.json"):
            for record in read_private(path)["processes"]:
                found = subprocess.run(["ps", "-p", str(record["pid"]), "-o", "command="], capture_output=True)
                if found.returncode == 0 and hashlib.sha256(found.stdout).hexdigest() == record["command_sha256"]:
                    raise Refused("Recorded bridge is still active")
        service = json.loads(self.kube("-n", NAMESPACE, "get", "svc", "orders-entry", "-o", "json"))
        if service["metadata"]["uid"] != SERVICE_UID or service["spec"]["selector"] != {"sova.run": RUN, "sova.role": "edge", "sova.side": "source"}:
            raise Refused("Original route differs")
        return {"source_stopped": True, "target_generation_confirmed": True, "entry_unchanged": True,
                "network_removed": True, "bridges_gone": True, "product_work_counts": counts,
                "observed_at": datetime.now(UTC).isoformat(), "business_migration_qualified": False}

    def remove_ingress(self, directory):
        receipt = directory / "apply-result.json"
        if not receipt.exists():
            return
        record = read_private(receipt)
        reviewed = read_private(directory / "reviewed-plan.json")
        if reviewed["run_id"] != RUN or reviewed["source_instance"] != INSTANCE:
            raise Refused("Network cleanup belongs to another scope")
        group = reviewed["source_group_id"]
        source = self.verify_source()
        if {x["GroupId"] for x in source["SecurityGroups"]} != {group}:
            raise Refused("The recorded security group is no longer the source group")
        attached = self.ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [group]}])["NetworkInterfaces"]
        if not attached or any(x.get("Attachment", {}).get("InstanceId") != INSTANCE for x in attached):
            raise Refused("Recorded group is not exclusive to the owned source")
        found = self.ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [group]}])["SecurityGroupRules"]
        rules = {x["SecurityGroupRuleId"]: x for x in found}
        revoke = []
        for identifier in record.get("ingress_rule_ids", []):
            if identifier not in rules:
                continue
            rule = rules[identifier]
            tags = {t["Key"]: t["Value"] for t in rule.get("Tags", [])}
            if (rule["IsEgress"] or rule["IpProtocol"] != "udp" or rule.get("FromPort") != 51820
                    or rule.get("ToPort") != 51820 or rule.get("CidrIpv4") != reviewed["client_ip"] + "/32"
                    or tags.get("RunId") != RUN or tags.get("Purpose") != "wireguard-personal-data-plane"):
                raise Refused("Network rule identity changed; do not revoke")
            revoke.append(identifier)
        if revoke:
            self.ec2.revoke_security_group_ingress(GroupId=group, SecurityGroupRuleIds=revoke)
        remaining = self.ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [group]}])["SecurityGroupRules"]
        if set(record.get("ingress_rule_ids", [])) & {r["SecurityGroupRuleId"] for r in remaining}:
            raise Refused("Recorded ingress rule still exists")
        # Interface cleanup is performed only for a complete matching endpoint.
        self.remove_target_endpoint(reviewed)

    def remove_target_endpoint(self, reviewed):
        self.check_code()
        from wireguard_endpoint import expired_archive_suffix
        raw = self.guest("cat", "/run/sova-wireguard-" + RUN + "/state.json")
        state = json.loads(raw)
        if state["public_key"] != reviewed["target"]["public_key"] or state["expires_at"] != reviewed["expires_at"]:
            raise Refused("Current target endpoint belongs to another run window")
        if not state.get("applied"):
            expired_archive_suffix(state, "target", datetime.now(UTC))
            return
        payload = {"side": "target", "action": "remove", "expires_at": reviewed["expires_at"], "removal_reason": "operator_stop"}
        program = "import io,sys;sys.stdin=io.StringIO(" + repr(json.dumps(payload)) + ");exec(" + repr((INFRA / "wireguard_endpoint.py").read_text()) + ")"
        self.guest("python3", "-c", program)

    def stop_bridges(self, directory):
        records = []
        for file in directory.glob("*/processes.json"):
            records.extend(read_private(file)["processes"])
        for file in directory.glob("*/process.json"):
            records.append(read_private(file))
        for record in records:
            pid = record["pid"]
            if type(pid) is not int or pid <= 1:
                raise Refused("Invalid recorded process identity")
            result = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True)
            if result.returncode:
                continue
            started = self.command(["ps", "-p", pid, "-o", "lstart="]).decode().strip()
            if (hashlib.sha256(result.stdout).hexdigest() != record["command_sha256"]
                    or started != record["started"] or not result.stdout.strip().startswith(b"ssh ")
                    or str(directory).encode() not in result.stdout):
                raise Refused("PID reused or bridge identity changed; do not signal")
            os.kill(pid, signal.SIGTERM)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                check = subprocess.run(["ps", "-p", str(pid), "-o", "stat="], capture_output=True)
                if check.returncode or check.stdout.strip().startswith(b"Z"):
                    break
                time.sleep(.1)
            else:
                raise Refused("Recorded bridge did not exit after SIGTERM; no force kill")


def refresh_proxy(config):
    """Fresh scan in a new local directory; preserve every earlier receipt."""
    workspace = private_directory(config["workspace"])
    trivy = Path(config["trivy"])
    if digest(trivy) != config["trivy_sha256"]:
        raise Refused("Pinned scanner changed")
    output = workspace / ("proxy-scan-" + os.urandom(8).hex())
    private_directory(output)
    original = Path(config["proxy_image"])
    for name in ("image.json", "canary.oci.tar"):
        source = original / name
        if source.is_symlink():
            raise Refused("Unexpected image symlink")
        shutil.copyfile(source, output / name)
    cache = workspace / "trivy-cache"
    private_directory(cache)
    for argv in ([str(trivy), "image", "--cache-dir", str(cache), "--download-db-only"],
                 [config["python"], str(INFRA / "scan_built_image.py"), "--image", str(output),
                  "--trivy", str(trivy), "--cache", str(cache)]):
        result = subprocess.run(argv, capture_output=True, timeout=240)
        if result.returncode:
            raise Refused("Fresh proxy scan failed before AWS start; no old PASS fallback")
    verify_scan(output, datetime.now(UTC))
    return {**config, "proxy_image": str(output), "proxy_scan": str(output / "scan.json")}
