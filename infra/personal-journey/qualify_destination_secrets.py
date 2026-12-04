"""Qualify an AWS-to-GCP synthetic secret handoff without compute resources."""

import argparse
import base64
from datetime import UTC, datetime
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
import requests

from sova.adapters.gcp_rest import CLOUD_PLATFORM, GcpApiError, GcpRest
from sova.adapters.kubernetes.https import private_text
from sova.adapters.gcp_secret_manager import API, GcpSecretManagerSource, crc32c
from sova.domain.contracts import identifier
from sova.service.destination_capabilities import CHECKS

REGION = "ap-northeast-2"
AWS_DENIED = {"AccessDenied", "AccessDeniedException"}
NOT_FOUND = "ResourceNotFoundException"
AWS_CONFIG = Config(
    connect_timeout=8, read_timeout=12, retries={"total_max_attempts": 1}
)


def gcp_connection(token, project):
    session = requests.Session()
    session.headers["Authorization"] = "Bearer " + token
    return GcpRest(session, project, timeout=12)


def aws_code(error):
    return error.response["Error"]["Code"]


def aws_read(client, **kwargs):
    return client.get_secret_value(**kwargs)["SecretBinary"]


def aws_denied(call):
    try:
        call()
    except ClientError as exc:
        if aws_code(exc) in AWS_DENIED:
            return True
        raise
    return False


def gcp_denied(call, status, reason):
    try:
        call()
    except GcpApiError as exc:
        if (exc.status, exc.reason) == (status, reason):
            return True
        raise
    return False


def wait_for(read, *, retry=(), seconds=120):
    deadline = time.monotonic() + seconds
    while True:
        try:
            if read():
                return True
        except retry as exc:
            if exc.status != 403 or exc.reason != "PERMISSION_DENIED":
                raise
        if time.monotonic() >= deadline:
            return False
        time.sleep(3)


def store(path, record, *, create=False):
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=".parity-")
    temp = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(record, file, sort_keys=True, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        if create:
            os.link(temp, path)
        else:
            temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def aws_description(client, name):
    try:
        return client.describe_secret(SecretId=name)
    except ClientError as exc:
        if aws_code(exc) == NOT_FOUND:
            return None
        raise


def read_gcp_value(rest, url):
    payload = rest.get(url + ":access")["payload"]
    value = base64.b64decode(payload["data"], validate=True)
    if crc32c(value) != int(payload["dataCrc32c"]):
        raise RuntimeError("secret checksum mismatch")
    return value


def add_version(rest, url, payload):
    return rest.post(
        url + ":addVersion",
        {
            "payload": {
                "data": base64.b64encode(payload).decode(),
                "dataCrc32c": str(crc32c(payload)),
            }
        },
    )["name"].rsplit("/", 1)[-1]


class Trial:
    def __init__(self, account_id, project, nonce):
        self.nonce = nonce
        self.phase = "aws_controls"
        self.names = [f"sova-parity-{nonce}-app", f"sova-parity-{nonce}-sibling"]
        profile = boto3.Session(profile_name="default", region_name=REGION)
        self.sts = profile.client("sts", config=AWS_CONFIG)
        identity = self.sts.get_caller_identity()
        if identity["Account"] != account_id or ":user/" not in identity["Arn"]:
            raise RuntimeError("personal AWS IAM user required")
        self.aws = profile.client("secretsmanager", config=AWS_CONFIG)
        # Force deletion of the exact, owned ARN is idempotent if the reply is lost.
        self.aws_cleanup = profile.client(
            "secretsmanager",
            config=AWS_CONFIG.merge(
                Config(retries={"mode": "standard", "total_max_attempts": 4})
            ),
        )
        self.google_user = subprocess.run(
            ["gcloud", "config", "get-value", "account", "--quiet"],
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
        ).stdout.strip()
        if not re.fullmatch(
            r"[a-zA-Z0-9_.+\-]+@[a-zA-Z0-9.-]+", self.google_user
        ) or self.google_user.endswith(".gserviceaccount.com"):
            raise RuntimeError("personal Google Cloud user required")
        token = subprocess.run(
            [
                "gcloud",
                "auth",
                "print-access-token",
                "--project",
                project,
                "--account",
                self.google_user,
                "--quiet",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=25,
        ).stdout.strip()
        if not token:
            raise RuntimeError("Google Cloud credentials unavailable")
        self.gcp = gcp_connection(token, project)
        self.credentials = f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sova-parity-{nonce}@{project}.iam.gserviceaccount.com"
        self.accounts = (
            f"https://iam.googleapis.com/v1/projects/{project}/serviceAccounts"
        )
        self.service_account = (
            self.accounts + f"/sova-parity-{nonce}@{project}.iam.gserviceaccount.com"
        )
        self.parent = f"{API}/projects/{project}/secrets"
        self.urls = [f"{self.parent}/{name}" for name in self.names]
        active = self.gcp.get(
            f"https://cloudresourcemanager.googleapis.com/v1/projects/{project}"
        )
        if (
            active.get("projectId") != project
            or active.get("lifecycleState") != "ACTIVE"
            or active.get("parent")
        ):
            raise RuntimeError("active personal GCP project required")

    def preflight(self):
        if (
            any(aws_description(self.aws, name) is not None for name in self.names)
            or any(self.gcp.get(url, missing_ok=True) is not None for url in self.urls)
            or self.gcp.get(self.service_account, missing_ok=True) is not None
        ):
            raise RuntimeError("isolated qualification names already exist")

    def mint_gcp_reader(self):
        permission = "iam.serviceAccounts.getAccessToken"
        allowed = self.gcp.post(
            self.service_account + ":testIamPermissions", {"permissions": [permission]}
        )
        if permission not in allowed.get("permissions", []):
            policy = self.gcp.post(self.service_account + ":getIamPolicy")
            if policy.get("bindings") or not policy.get("etag"):
                raise RuntimeError(
                    "temporary service account has an unexpected IAM policy"
                )
            self.gcp.post(
                self.service_account + ":setIamPolicy",
                {
                    "policy": {
                        **policy,
                        "bindings": [
                            {
                                "role": "roles/iam.serviceAccountTokenCreator",
                                "members": ["user:" + self.google_user],
                            }
                        ],
                    }
                },
            )
        token = None

        def mint():
            nonlocal token
            token = self.gcp.post(
                self.credentials + ":generateAccessToken",
                {
                    "scope": [CLOUD_PLATFORM],
                    "lifetime": "900s",
                },
            )["accessToken"]
            return bool(token)

        if not wait_for(mint, retry=(GcpApiError,), seconds=120):
            raise RuntimeError("temporary service account credentials unavailable")
        return gcp_connection(token, self.gcp.project)

    def run(self, statuses, persist):
        initial, sibling, rotated = (secrets.token_bytes(32) for _ in range(3))
        tag = [{"Key": "sova-parity", "Value": self.nonce}]
        arns = [
            self.aws.create_secret(Name=name, SecretBinary=value, Tags=tag)["ARN"]
            for name, value in zip(self.names, (initial, sibling), strict=True)
        ]
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "secretsmanager:GetSecretValue",
                    "Resource": arns[0],
                    "Condition": {
                        "StringEquals": {"secretsmanager:VersionStage": "AWSCURRENT"}
                    },
                }
            ],
        }
        credentials = self.sts.get_federation_token(
            Name=f"sova-parity-{self.nonce}",
            DurationSeconds=900,
            Policy=json.dumps(policy),
        )["Credentials"]
        consumer = boto3.client(
            "secretsmanager",
            region_name=REGION,
            config=AWS_CONFIG,
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
        )

        def current_aws():
            return aws_read(consumer, SecretId=arns[0], VersionStage="AWSCURRENT")

        def mark(provider, check, passed):
            statuses[provider][check] = "verified" if passed else "failed"
            persist()

        source_value = current_aws()
        mark("aws", "current_value", compare_digest(source_value, initial))
        mark(
            "aws",
            "sibling_denied",
            compare_digest(
                aws_read(self.aws, SecretId=arns[1], VersionStage="AWSCURRENT"), sibling
            )
            and aws_denied(
                lambda: aws_read(consumer, SecretId=arns[1], VersionStage="AWSCURRENT")
            ),
        )
        if statuses["aws"]["current_value"] != "verified":
            return
        aws_previous = self.aws.get_secret_value(
            SecretId=arns[0], VersionStage="AWSCURRENT"
        )["VersionId"]
        self.aws.put_secret_value(SecretId=arns[0], SecretBinary=rotated)
        wait_for(lambda: compare_digest(current_aws(), rotated), seconds=30)
        next_value = current_aws()
        mark("aws", "rotation_readback", compare_digest(next_value, rotated))

        def previous_aws_is_visible():
            try:
                value = aws_read(self.aws, SecretId=arns[0], VersionStage="AWSPREVIOUS")
            except ClientError as exc:
                if aws_code(exc) == NOT_FOUND:
                    return False
                raise
            return compare_digest(value, initial)

        mark(
            "aws",
            "old_version_denied",
            wait_for(previous_aws_is_visible, seconds=30)
            and aws_denied(
                lambda: aws_read(consumer, SecretId=arns[0], VersionStage="AWSPREVIOUS")
            )
            and aws_denied(
                lambda: aws_read(consumer, SecretId=arns[0], VersionId=aws_previous)
            ),
        )
        if statuses["aws"]["rotation_readback"] != "verified":
            return

        self.phase = "gcp_create_test_account"
        account = self.gcp.post(
            self.accounts,
            {
                "accountId": f"sova-parity-{self.nonce}",
                "serviceAccount": {
                    "description": f"Temporary Sova qualification {self.nonce}"
                },
            },
        )
        self.phase = "gcp_create_test_secrets"
        for name in self.names:
            self.gcp.post(
                self.parent,
                {
                    "replication": {"automatic": {}},
                    "labels": {"sova-parity": self.nonce},
                },
                params={"secretId": name},
            )
        own, other = self.urls
        self.phase = "gcp_write_test_versions"
        old_version = add_version(self.gcp, own, source_value)
        add_version(self.gcp, other, sibling)
        if not compare_digest(
            GcpSecretManagerSource(self.gcp).current(self.names[1])[1], sibling
        ):
            raise RuntimeError("sibling control could not be verified")
        self.phase = "gcp_single_secret_binding"
        policy = self.gcp.get(own + ":getIamPolicy")
        if policy.get("bindings") or not policy.get("etag"):
            raise RuntimeError("temporary secret already has IAM bindings")
        self.gcp.post(
            own + ":setIamPolicy",
            {
                "policy": {
                    **policy,
                    "bindings": [
                        {
                            "role": "roles/secretmanager.secretAccessor",
                            "members": ["serviceAccount:" + account["email"]],
                        }
                    ],
                }
            },
        )

        self.phase = "gcp_short_lived_reader"
        destination = self.mint_gcp_reader()
        self.phase = "gcp_controls"
        mark(
            "gcp",
            "current_value",
            wait_for(
                lambda: compare_digest(
                    read_gcp_value(destination, own + "/versions/latest"),
                    initial,
                ),
                retry=(GcpApiError,),
            ),
        )
        if statuses["gcp"]["current_value"] != "verified":
            return
        mark(
            "gcp",
            "sibling_denied",
            gcp_denied(
                lambda: destination.get(other + "/versions/latest:access"),
                403,
                "PERMISSION_DENIED",
            ),
        )
        add_version(self.gcp, own, next_value)
        consumer_source = GcpSecretManagerSource(destination)
        mark(
            "gcp",
            "rotation_readback",
            wait_for(
                lambda: compare_digest(
                    consumer_source.current(self.names[0])[1], rotated
                ),
                seconds=30,
            ),
        )
        old_url = f"{own}/versions/{old_version}"
        if not compare_digest(read_gcp_value(destination, old_url), initial):
            return
        disabled = self.gcp.post(old_url + ":disable")
        mark(
            "gcp",
            "old_version_denied",
            disabled.get("state") == "DISABLED"
            and wait_for(
                lambda: gcp_denied(
                    lambda: destination.get(old_url + ":access"),
                    400,
                    "FAILED_PRECONDITION",
                ),
                seconds=30,
            ),
        )

    def cleanup(self):
        result = {}
        for name in self.names:
            try:
                entry = aws_description(self.aws_cleanup, name)
                if entry and {"Key": "sova-parity", "Value": self.nonce} in entry.get(
                    "Tags", []
                ):
                    if not entry.get("DeletedDate"):
                        self.aws_cleanup.delete_secret(
                            SecretId=entry["ARN"], ForceDeleteWithoutRecovery=True
                        )
                result["aws:" + name] = entry is None or wait_for(
                    lambda: aws_description(self.aws_cleanup, name) is None,
                    seconds=45,
                )
            except Exception:
                result["aws:" + name] = False
        for url in (*self.urls, self.service_account):
            try:
                entry = self.gcp.get(url, missing_ok=True)
                if entry and (
                    entry.get("labels", {}).get("sova-parity") == self.nonce
                    or (
                        url == self.service_account
                        and entry.get("description")
                        == f"Temporary Sova qualification {self.nonce}"
                    )
                ):
                    self.gcp.delete(url)
                result["gcp:" + url.rsplit("/", 1)[-1]] = wait_for(
                    lambda: self.gcp.get(url, missing_ok=True) is None,
                    seconds=20,
                )
            except Exception:
                result["gcp:" + url.rsplit("/", 1)[-1]] = False
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--project-source",
        required=True,
        type=Path,
        help="prior private cloud-trial result binding the two personal clouds",
    )
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--application", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--cleanup-only", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    tenant, app = identifier(args.tenant), identifier(args.application)
    prior = json.loads(private_text(args.project_source.absolute(), limit=1048576))
    account_id = prior["aws_account"]
    if (
        type(account_id) is not str
        or not re.fullmatch(r"[0-9]{12}", account_id)
        or prior["cleanup_verified"] is not True
    ):
        parser.error("personal qualification profile required")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.cleanup_only:
        previous = json.loads(args.output.read_text())
        nonce = previous["run_id"].removeprefix("parity-")
        if not re.fullmatch(r"[a-f0-9]{12}", nonce) or (
            previous["tenant_id"],
            previous["application_id"],
        ) != (tenant, app):
            parser.error("invalid qualification receipt")
        verified = all(
            Trial(account_id, prior["gcp_project"], nonce).cleanup().values()
        )
        previous["cleanup_verified"] = verified
        store(args.output, previous)
        print(json.dumps({"cleanup_verified": verified}))
        return 0 if verified else 1
    nonce = secrets.token_hex(6)
    record = {
        "version": 1,
        "tenant_id": tenant,
        "application_id": app,
        "run_id": "parity-" + nonce,
        "observed_at": datetime.now(UTC).isoformat(),
        "scope": "synthetic_managed_secret",
        "providers": {
            provider: dict.fromkeys(CHECKS, "unverified") for provider in ("aws", "gcp")
        },
        "cleanup_verified": False,
    }
    trial = Trial(account_id, prior["gcp_project"], nonce)
    trial.preflight()
    store(args.output, record, create=True)
    try:
        trial.run(record["providers"], lambda: store(args.output, record))
    except Exception as exc:
        details = {"qualification_error": type(exc).__name__, "phase": trial.phase}
        if isinstance(exc, GcpApiError):
            details.update(status=exc.status, reason=exc.reason)
        if isinstance(exc, ClientError):
            details.update(code=aws_code(exc))
        print(json.dumps(details))
    finally:
        record["observed_at"] = datetime.now(UTC).isoformat()
        record["cleanup_verified"] = all(trial.cleanup().values())
        store(args.output, record)
    complete = all(
        status == "verified"
        for row in record["providers"].values()
        for status in row.values()
    )
    print(
        json.dumps(
            {
                "checks": record["providers"],
                "cleanup_verified": record["cleanup_verified"],
            }
        )
    )
    return 0 if complete and record["cleanup_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
