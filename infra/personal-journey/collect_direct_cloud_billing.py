"""Read billing attribution for a recorded personal AWS and GCP trial."""

import argparse
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import subprocess

from botocore.exceptions import BotoCoreError, ClientError

from aws_direct_trial import ACCOUNT, REGION, SDK, AWSPeer
from environment_lifecycle import atomic_json, read_private
from gcp_trial_source import PROJECT, cloud
from sova.adapters.aws_cost_observation import AWSRunCostObservation
from sova.domain.contracts import ContractError, utc


def read_gcp():
    project = cloud("projects", "describe", PROJECT, timeout=25)
    if project["projectId"] != PROJECT or project["lifecycleState"] != "ACTIVE" or project.get("parent"):
        raise ValueError("Expected the recorded personal GCP project")
    listed = subprocess.run(
        ["bq", "--quiet", "ls", f"--project_id={PROJECT}", "--max_results=20", "--format=json"],
        check=False, capture_output=True, text=True, timeout=30,
    )
    if listed.returncode:
        reason = "export_visibility_unavailable"
    else:
        rows = json.loads(listed.stdout) if listed.stdout.strip() else []
        if type(rows) is not list or len(rows) > 20:
            raise ValueError("Unexpected BigQuery dataset inventory")
        reason = "export_binding_required" if rows else "no_visible_export_dataset"
    return {"source": "gcp_bigquery_export", "status": "unavailable", "amount": None,
            "currency": None, "reason": reason}


def read_owned_billing(trial, report):
    if (report["scope"] != "direct-private-order-canary" or report["aws_account"] != ACCOUNT
            or report["aws_region"] != REGION or report["gcp_project"] != PROJECT):
        raise ValueError("Recorded personal cloud trial required")
    peer = AWSPeer(trial, report["run_id"], "default")
    start = utc(datetime.fromisoformat(report["started_at"])).date()
    completed = utc(datetime.fromisoformat(report["completed_at"])).date()
    end = completed + timedelta(days=1)
    if not 1 <= (end-start).days <= 7:
        raise ValueError("Observed trial interval exceeds the billing query bound")
    aws = AWSRunCostObservation(peer.session.client("ce", region_name="us-east-1", config=SDK),
                                run_id=report["run_id"], account_id=ACCOUNT, tag_key="sova-qualification")
    try:
        observed = aws.observe(start=start, end=end)
    except (BotoCoreError, ClientError, ContractError):
        observed = {"available": False, "amount": None, "currency": None, "reason": "billing_query_unavailable"}
    try:
        gcp = read_gcp()
    except (OSError, RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError):
        gcp = {"source": "gcp_bigquery_export", "status": "unavailable", "amount": None,
               "currency": None, "reason": "export_visibility_unavailable"}
    return {
        "version": 1, "tenant_id": "personal", "application_id": "aws-gcp-orders-" + report["run_id"],
        "run_id": report["run_id"], "observed_at": datetime.now(UTC).isoformat(),
        "start": start.isoformat(), "end_exclusive": end.isoformat(),
        "providers": {
            "aws": {"source": "aws_cost_explorer", "status": (
                "unavailable" if not observed["available"] else
                "provisional" if observed["estimated"] else "reported"
            ), "amount": observed["amount"], "currency": observed["currency"], "reason": observed["reason"]},
            "gcp": gcp,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trial", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    trial = args.trial.resolve()
    result = read_owned_billing(trial, read_private(trial / "result.json"))
    atomic_json(args.out.resolve(), result)
    print(json.dumps({provider: {"status": row["status"], "reason": row["reason"]}
                      for provider, row in result["providers"].items()}))


if __name__ == "__main__":
    main()
