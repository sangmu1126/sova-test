"""Read billing attribution for a recorded personal AWS and GCP trial."""

import argparse
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
import json
import os
from pathlib import Path
import re
import subprocess

from botocore.exceptions import BotoCoreError, ClientError

from aws_direct_trial import ACCOUNT, REGION, SDK, AWSPeer
from environment_lifecycle import atomic_json, read_private
from gcp_trial_source import PROJECT, cloud
from sova.adapters.aws_cost_observation import AWSRunCostObservation
from sova.domain.contracts import ContractError, utc


GCP_SOURCE = "gcp_bigquery_export"
EXPORT_TABLE = re.compile(
    r"[a-z][a-z0-9-]{4,28}[a-z0-9]\.[A-Za-z0-9_]{1,64}\."
    r"gcp_billing_export_resource_v1_[A-Za-z0-9_]{1,64}"
)
MAX_BYTES = 64 * 1024**2


def gcp_unavailable(reason):
    return {"source": GCP_SOURCE, "status": "unavailable", "amount": None, "currency": None, "reason": reason}


def gcp_export_command(table, run_id, start, end):
    if not EXPORT_TABLE.fullmatch(table):
        raise ValueError("An exact detailed billing export table is required")
    sql = f"""SELECT currency, CAST(SUM(CAST(cost AS NUMERIC)) AS STRING) AS amount,
       COUNT(*) AS matched_rows
FROM `{table}`
WHERE project.id = @project_id
  AND usage_start_time >= TIMESTAMP(@period_start) AND usage_start_time < TIMESTAMP(@period_end)
  AND cost_type = 'regular'
  AND EXISTS (SELECT 1 FROM UNNEST(labels) AS label
              WHERE label.key = 'sova-qualification' AND label.value = @run_id)
GROUP BY currency
LIMIT 2"""
    return ["bq", "--quiet", f"--project_id={PROJECT}", "--format=json", "query",
            "--use_legacy_sql=false", f"--maximum_bytes_billed={MAX_BYTES}",
            f"--parameter=project_id:STRING:{PROJECT}", f"--parameter=run_id:STRING:{run_id}",
            f"--parameter=period_start:DATE:{start}", f"--parameter=period_end:DATE:{end}", sql]


def gcp_export_amount(rows):
    if rows == []:
        return gcp_unavailable("export_no_matching_rows")
    if (type(rows) is not list or len(rows) != 1 or type(rows[0]) is not dict
            or rows[0].get("currency") != "USD"):
        return gcp_unavailable("export_currency_or_scope_unverified")
    row = rows[0]
    if type(row.get("amount")) is not str or not re.fullmatch(r"-?[0-9]{1,19}(?:\.[0-9]{1,9})?", row["amount"]):
        return gcp_unavailable("export_currency_or_scope_unverified")
    if not re.fullmatch(r"[1-9][0-9]{0,18}", str(row.get("matched_rows"))):
        return gcp_unavailable("export_no_matching_rows")
    try:
        cost = Decimal(row["amount"])
    except InvalidOperation:
        return gcp_unavailable("export_currency_or_scope_unverified")
    if not cost:
        return gcp_unavailable("estimated_zero_not_verified")
    if abs(cost) > Decimal("1e18"):
        return gcp_unavailable("export_currency_or_scope_unverified")
    return {"source": GCP_SOURCE, "status": "provisional", "amount": format(cost, "f"),
            "currency": "USD", "reason": None}


def read_gcp(table, run_id, start, end):
    project = cloud("projects", "describe", PROJECT, timeout=25)
    if project["projectId"] != PROJECT or project["lifecycleState"] != "ACTIVE" or project.get("parent"):
        raise ValueError("Expected the recorded personal GCP project")
    if table is not None:
        query = subprocess.run(gcp_export_command(table, run_id, start, end), check=False,
                               capture_output=True, text=True, timeout=60)
        if query.returncode:
            return gcp_unavailable("export_visibility_unavailable")
        return gcp_export_amount(json.loads(query.stdout))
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
    return gcp_unavailable(reason)


def read_owned_billing(trial, report, gcp_export_table=None):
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
        gcp = read_gcp(gcp_export_table, report["run_id"], start, end)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError):
        gcp = gcp_unavailable("export_visibility_unavailable")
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
    parser.add_argument("--gcp-export-table", help="Allowlisted detailed export table for a bounded billed query")
    args = parser.parse_args()
    os.umask(0o077)
    trial = args.trial.resolve()
    result = read_owned_billing(trial, read_private(trial / "result.json"), args.gcp_export_table)
    atomic_json(args.out.resolve(), result)
    print(json.dumps({provider: {"status": row["status"], "reason": row["reason"]}
                      for provider, row in result["providers"].items()}))


if __name__ == "__main__":
    main()
