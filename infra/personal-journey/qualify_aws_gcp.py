"""Run and dispose a fresh personal EC2 and GCE pair for one migration direction."""

import argparse
from contextlib import ExitStack
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import signal
from uuid import uuid4

from botocore.exceptions import ClientError

from aws_direct_trial import ACCOUNT, REGION as AWS_REGION, AWSPeer
from gcp_rke2_canary import TENANT, TrialConfig, gce, reserve
from gcp_trial_source import PROJECT, ZONE, Source, cloud, save
from qualify_gcp_rke2 import interrupted, perform

DIRECTIONS = {"aws-to-gcp": ("aws", "gcp"), "gcp-to-aws": ("gcp", "aws")}
GCE_IMAGE = "debian-13-trixie-v20261202"


def reconcile(make_aws, gcp, report):
    # An error in one provider must leave the other provider's cleanup active.
    def cleanup_aws():
        aws = make_aws()
        remaining = aws.cleanup()
        if not any(remaining.values()) and report.get("aws_access_mode") == "temporary-eice-role":
            aws.remove_temporary_role(report.get("aws_temporary_role_id"))
        return remaining

    for provider, cleanup in (("aws", cleanup_aws), ("gcp", gcp.cleanup)):
        try:
            remaining = cleanup()
            report["cleanup"][provider] = {
                "verified_absent": not any(remaining.values())
            }
        except Exception as error:
            failure = {"verified_absent": False, "error_type": type(error).__name__}
            if isinstance(error, ClientError):
                failure["operation"] = error.operation_name
                failure["error_code"] = error.response["Error"]["Code"]
            report["cleanup"][provider] = failure
    return all(item["verified_absent"] for item in report["cleanup"].values())


def run(directory, direction, profile, cleanup_only=False, preflight_only=False,
        allow_temporary_eice_role=False, measure=False, periodic=False):
    os.umask(0o077)
    path = directory / "result.json"
    if cleanup_only:
        report = json.loads(path.read_text())
        if (report["direction"] != direction or report["aws_account"] != ACCOUNT
                or report["gcp_project"] != PROJECT or report["gcp_zone"] != ZONE
                or report["aws_region"] != AWS_REGION or report["schema_version"] != 1
                or report["scope"] != "direct-private-order-canary" or not report["provisioning_started"]):
            raise ValueError("Cleanup requires the exact private execution receipt")
    else:
        directory.mkdir(mode=0o700, exist_ok=False)
        report = {
            "schema_version": 1, "run_id": uuid4().hex[:12], "direction": direction,
            "aws_account": ACCOUNT, "aws_region": AWS_REGION, "gcp_project": PROJECT, "gcp_zone": ZONE,
            "scope": "direct-private-order-canary", "provisioning_started": False, "preflight_passed": False,
            "started_at": datetime.now(UTC).isoformat(), "passed": False, "cleanup": {},
            "checks": {}, "http_checks": {}, "http_refusals": {}, "steps": [],
            "production_cutover": False, "continuous_service_qualified": False,
        }
        save(path, report)

    gcp = Source(directory, report["run_id"], direct=True)

    def make_aws():
        return AWSPeer(directory, report["run_id"], profile)

    try:
        if not cleanup_only:
            if measure:
                from direct_cloud_monitor import DirectCloudMonitor
            if periodic:
                from qualify_periodic_cloud_probes import periodic_trial

            aws = make_aws()
            image = aws.preflight()
            role = aws.get_eice_role()
            if role is None and not allow_temporary_eice_role and not preflight_only:
                raise RuntimeError("EC2 Instance Connect role is absent, explicit temporary role mode is required")
            report["aws_access_mode"] = (
                "existing-eice-role" if role is not None
                else "temporary-eice-role" if allow_temporary_eice_role
                else "eice-role-absent"
            )
            gcp.preflight()
            gce_image = cloud("compute", "images", "describe", GCE_IMAGE, project="debian-cloud")
            if (gce_image.get("name") != GCE_IMAGE or gce_image.get("status") != "READY"
                    or gce_image.get("architecture") != "X86_64"):
                raise RuntimeError("Pinned GCE Debian x86_64 image differs")
            if any(aws.inventory().values()):
                raise RuntimeError("AWS scope must be empty before creation")
            report.update({"preflight_passed": True, "provisioning_ready": role is not None or allow_temporary_eice_role,
                           "aws_image": image["ImageId"], "gcp_image": GCE_IMAGE})
            if not preflight_only:
                report["provisioning_started"] = True
                save(path, report)
                if role is None:
                    report["aws_temporary_role_id"] = aws.prepare_temporary_role()
                    save(path, report)
                gcp.provision(GCE_IMAGE)
                gcp_status = json.loads((directory / "status.json").read_text())
                if (gcp_status["phase"], gcp_status["project"], gcp_status["zone"], gcp_status["run_id"]) != (
                    "INSTANCE_READY", PROJECT, ZONE, report["run_id"]
                ):
                    raise RuntimeError("Unexpected personal GCE instance receipt")
                instance, endpoint = aws.provision(image)
                report["peer_instances"] = {"aws": instance, "gcp": gcp_status["instance_id"]}
                config = TrialConfig(directory, report["run_id"], scope="aws-gcp")
                report["workload_bundle"] = config.source_digest
                save(path, report)
                aws_port, = reserve(1)
                if aws_port in {config.iap_port, *config.ports.values()}:
                    raise RuntimeError("Loopback tunnel ports overlap")
                providers = DIRECTIONS[direction]
                monitor = None
                if measure:
                    monitor = DirectCloudMonitor(tenant=TENANT, application=config.application, run_id=config.run_id,
                                                 providers=providers, bundle=config.source_digest)
                with ExitStack() as stack:
                    for side, provider in zip(("source", "target"), providers):
                        if provider == "aws":
                            stack.enter_context(aws.workload(config, side, instance, endpoint, aws_port))
                        else:
                            stack.enter_context(gce(config, gcp_status, side=side, source=gcp))
                    if periodic:
                        stack.enter_context(periodic_trial(config, providers, report))
                    try:
                        perform(config, config.source_digest, report, providers=providers, strict_http=True,
                                monitor=monitor)
                    finally:
                        if monitor is not None:
                            save(directory / "monitoring.json", monitor.snapshot(report.get("observed_write_gate_window_ms", {})))
                report["passed"] = True
    except Exception as error:
        report["error_type"] = type(error).__name__
        (directory / "private-failure.txt").write_text(str(error) + "\n")
        raise
    finally:
        try:
            save(path, report)
        finally:
            if report["provisioning_started"]:
                signal.signal(signal.SIGINT, signal.SIG_IGN)
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                report["cleanup_verified"] = reconcile(make_aws, gcp, report)
            report["completed_at"] = datetime.now(UTC).isoformat()
            save(path, report)
    if report["provisioning_started"] and not report.get("cleanup_verified"):
        raise RuntimeError("Cloud inventory reconciliation is incomplete")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--direction", required=True, choices=DIRECTIONS)
    parser.add_argument("--aws-profile", required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--allow-temporary-eice-role", action="store_true")
    parser.add_argument("--measure", action="store_true", help="Capture private OTel client measurements")
    parser.add_argument("--observe-periodic", action="store_true", help="Qualify the recurring observer over the live peers")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--preflight-only", action="store_true")
    actions.add_argument("--cleanup-only", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", PROJECT):
        parser.error("Set SOVA_GCP_TRIAL_PROJECT to the approved personal project ID")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    report = run(args.artifacts, args.direction, args.aws_profile, args.cleanup_only, args.preflight_only,
                 args.allow_temporary_eice_role, args.measure, args.observe_periodic)
    print(json.dumps({key: report.get(key) for key in ("direction", "preflight_passed", "passed", "cleanup_verified")}),
          flush=True)


if __name__ == "__main__":
    main()
