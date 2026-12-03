"""Run and dispose one personal GCE source for GCP to RKE2 qualification."""

import argparse
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time
from uuid import uuid4


PROJECT = os.environ.get("SOVA_GCP_TRIAL_PROJECT", "")
REGION = "asia-northeast3"
ZONE = REGION + "-a"
CLIENT_USER = "sovaqual"
LABEL = "sova-qualification"
IAP_API = "iap.googleapis.com"
IAP_CIDR = "35.235.240.0/20"
DESCRIPTION = "Disposable Sova GCE to personal RKE2 qualification "

BOOTSTRAP = r"""#!/bin/bash
set -Eeuo pipefail
umask 027
export DEBIAN_FRONTEND=noninteractive
ssh-keygen -A
printf 'SOVA_GCP_HOSTKEY %s %s\n' 'RUN_ID' "$(awk '{print $1,$2}' /etc/ssh/ssh_host_ed25519_key.pub)" >/dev/ttyS0
trap 'printf "SOVA_GCP_PACKAGE_FAILED RUN_ID\n" >/dev/ttyS0' ERR
apt-get -qq -o Acquire::Retries=2 -o DPkg::Lock::Timeout=60 update
apt-get -qq -o Acquire::Retries=2 -o DPkg::Lock::Timeout=60 install -y --no-install-recommends \
  postgresql-17 python3-fastapi python3-uvicorn python3-psycopg
install -d -m 0755 /var/lib/sova-gcp-qualification
printf '%s\n' 'RUN_ID' >/var/lib/sova-gcp-qualification/identity
printf 'SOVA_GCP_PACKAGE_READY RUN_ID\n' >/dev/ttyS0
"""


def cloud(*args, timeout=120, allow_missing=False, project=None):
    if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", PROJECT):
        raise ValueError("Set SOVA_GCP_TRIAL_PROJECT to the approved personal project ID")
    result = subprocess.run(["gcloud", *args, f"--project={project or PROJECT}", "--quiet", "--format=json"],
                            text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        if allow_missing and re.search(r"was not found|could not be found|does not exist", result.stderr, re.I):
            return None
        raise RuntimeError(result.stderr.strip() or f"GCP command failed ({result.returncode})")
    return json.loads(result.stdout) if result.stdout.strip() else {}


def save(path, document):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(document, indent=2) + "\n")
    temporary.replace(path)


class Source:
    def __init__(self, directory, run_id, *, direct=False):
        if not re.fullmatch(r"[0-9a-f]{12}", run_id):
            raise ValueError("Expected exact qualification run ID")
        self.directory, self.run_id = directory, run_id
        self.name = f"sova-aws-gcp-{run_id}" if direct else f"sova-rke2-{run_id}"
        self.description = f"Disposable Sova AWS and GCP qualification {run_id}" if direct else DESCRIPTION + run_id
        self.direct = direct
        self.resources = (
            ("instances", self.name, f"--zone={ZONE}"),
            ("disks", self.name, f"--zone={ZONE}"),
            ("firewall-rules", self.name, None),
            ("networks subnets", self.name, f"--region={REGION}"),
            ("networks", self.name, None),
        )

    def describe(self, resource):
        kind, name, scope = resource
        return cloud("compute", *kind.split(), "describe", name, *((scope,) if scope else ()), allow_missing=True)

    def owned(self, resource, row):
        kind, name, _ = resource
        if row.get("name") != name or f"/projects/{PROJECT}/" not in row.get("selfLink", ""):
            raise RuntimeError(f"Unexpected {kind} identity")
        if kind in ("instances", "disks"):
            if row.get("labels", {}).get(LABEL) != self.run_id:
                raise RuntimeError(f"Unexpected {kind} label")
        elif row.get("description") != self.description:
            raise RuntimeError(f"Unexpected {kind} description")

    def report(self, phase, **details):
        save(self.directory / "status.json", {"at": datetime.now(UTC).isoformat(), "phase": phase,
             "project": PROJECT, "zone": ZONE, "run_id": self.run_id, "name": self.name, **details})
        print(phase, flush=True)

    def preflight(self):
        project = cloud("projects", "describe", PROJECT)
        if project["projectId"] != PROJECT or project["lifecycleState"] != "ACTIVE" or project.get("parent"):
            raise RuntimeError("Exact active personal GCP project required")
        enabled = {row["config"]["name"] for row in cloud("services", "list", "--enabled")}
        if "compute.googleapis.com" not in enabled:
            raise RuntimeError("Compute API is unavailable")
        if self.direct and IAP_API not in enabled:
            raise RuntimeError("Existing IAP API access is required for a direct cloud trial")
        if any(self.describe(resource) is not None for resource in self.resources):
            raise RuntimeError("Qualification resource names must be new")
        return enabled

    def provision(self, image):
        enabled = self.preflight()
        self.report("PROVISIONING", iap_api_previously_enabled=IAP_API in enabled)
        if IAP_API not in enabled:
            cloud("services", "enable", IAP_API, timeout=180)
        ssh_key = self.directory / "source-ssh"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh_key)], check=True, timeout=10)
        key = ssh_key.with_suffix(".pub").read_text().strip().split()
        ssh_metadata = self.directory / "instance-ssh"
        ssh_metadata.write_text(f"{CLIENT_USER}:{key[0]} {key[1]} {CLIENT_USER}\n")
        startup = self.directory / "startup.sh"
        startup.write_text(BOOTSTRAP.replace("RUN_ID", self.run_id))
        cloud("compute", "networks", "create", self.name, "--subnet-mode=custom", f"--description={self.description}")
        cloud("compute", "networks", "subnets", "create", self.name, f"--network={self.name}",
              f"--region={REGION}", "--range=10.239.90.0/28", f"--description={self.description}")
        cloud("compute", "firewall-rules", "create", self.name, f"--network={self.name}", "--direction=INGRESS",
              "--allow=tcp:22", f"--source-ranges={IAP_CIDR}", f"--target-tags={self.name}", f"--description={self.description}")
        cloud("compute", "disks", "create", self.name, f"--zone={ZONE}", "--image-project=debian-cloud",
              f"--image={image}", "--size=12GB", "--type=pd-balanced", f"--labels={LABEL}={self.run_id}")
        cloud("compute", "instances", "create", self.name, f"--zone={ZONE}", "--machine-type=e2-small",
              f"--subnet={self.name}", f"--disk=name={self.name},boot=yes,auto-delete=yes",
              f"--labels={LABEL}={self.run_id}", f"--tags={self.name}", "--no-service-account", "--no-scopes",
              "--max-run-duration=90m", "--instance-termination-action=DELETE",
              "--metadata=enable-oslogin=FALSE,block-project-ssh-keys=TRUE,serial-port-enable=FALSE",
              f"--metadata-from-file=startup-script={startup},ssh-keys={ssh_metadata}", timeout=240)
        instance = self.describe(self.resources[0])
        self.owned(self.resources[0], instance)
        self.report("INSTANCE_READY", instance_id=instance["id"], iap_api_previously_enabled=IAP_API in enabled)

    def cleanup(self):
        observed = []
        for resource in self.resources:
            item = self.describe(resource)
            if item:
                self.owned(resource, item)
                observed.append(resource[0])
                kind, name, scope = resource
                cloud("compute", *kind.split(), "delete", name, *((scope,) if scope else ()), timeout=180,
                      allow_missing=True)
        remaining = {resource[0]: self.describe(resource) is not None for resource in self.resources}
        report = {"at": datetime.now(UTC).isoformat(), "project": PROJECT, "run_id": self.run_id,
                  "found_during_cleanup": observed, "remaining": remaining,
                  "scoped_billing_resources_remaining": sum(remaining.values())}
        save(self.directory / "cleanup.json", report)
        if any(remaining.values()):
            raise RuntimeError("Some owned GCP assets remain after cleanup")
        return remaining


def stop(_signal, _frame):
    raise InterruptedError("GCE trial interrupted")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--image", default="debian-13-trixie-v20261202")
    parser.add_argument("--cleanup", action="store_true")
    parser.add_argument("--wait-for-rke2", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"debian-13-trixie-v[0-9]{8}", args.image):
        raise ValueError("Pinned Debian 13 image name required")
    if args.cleanup:
        status = json.loads((args.artifacts / "status.json").read_text())
        source = Source(args.artifacts, status["run_id"])
        source.cleanup()
        source.report("CLEANED")
        return
    args.artifacts.mkdir(mode=0o700, exist_ok=False)
    source = Source(args.artifacts, uuid4().hex[:12])
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    outcome = "NOT_COMPLETED"
    try:
        if args.wait_for_rke2:
            source.report("WAITING_FOR_RKE2")
            until = time.monotonic() + 900
            while not (args.artifacts / "target-ready").is_file():
                if (args.artifacts / "finish").is_file() or time.monotonic() >= until:
                    source.report("NOT_PROVISIONED", outcome="TARGET_DID_NOT_BECOME_READY")
                    return
                time.sleep(3)
        source.provision(args.image)
        deadline = time.monotonic() + 4500
        while not (args.artifacts / "finish").is_file() and time.monotonic() < deadline:
            time.sleep(3)
        outcome = "VALIDATION_FINISHED" if (args.artifacts / "finish").is_file() else "VALIDATION_TIMED_OUT"
    except Exception as error:
        (args.artifacts / "provision-failure.txt").write_text(str(error) + "\n")
        raise
    finally:
        # Provisioning has not touched anything until it owns the new scope.
        status_path = args.artifacts / "status.json"
        if status_path.is_file() and json.loads(status_path.read_text())["phase"] in ("PROVISIONING", "INSTANCE_READY"):
            source.report("CLEANING", outcome=outcome)
            try:
                source.cleanup()
            except Exception:
                source.report("CLEANUP_FAILED", outcome=outcome)
                raise
            source.report("CLEANED", outcome=outcome)


if __name__ == "__main__":
    main()
