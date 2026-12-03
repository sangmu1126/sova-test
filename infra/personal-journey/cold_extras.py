"""Preserve earlier Sova audit/probe resources in one encrypted standard tar."""

from datetime import UTC, datetime
import hashlib
import io
import json
from pathlib import Path
import tarfile

from cold_backup import ROOT, client, session
from cold_storage import Archive
from environment_lifecycle import Refused, exclusive, read_private

AUDIT_BUCKET = "sova-response-hy1112a-audit-073f0ca3"
PROBES = ("sova-probe-7fb567793c63", "sova-probe-d2d2826d69ab")


def backup_extras(root):
    archive = Archive(root)
    archive.initialize()
    with exclusive(ROOT / ".local-notes/environment/state"):
        if not archive.state.get("complete"):
            raise Refused("Main source archive must complete first")
        if "earlier-resources.tar" in archive.state["entries"]:
            raise Refused("Earlier resource archive already committed")
        definitions = read_private(
            ROOT / ".local-notes/cold-preparation/additional-resources.json"
        )
        definitions["residuals"] = read_private(
            ROOT / ".local-notes/cold-preparation/residuals.json"
        )
        s = session()
        s3 = client(s, "s3")
        sm = client(s, "secretsmanager")
        ecs = client(s, "ecs")
        definitions["task_definitions"] = {}
        for status in ("ACTIVE", "INACTIVE"):
            for page in ecs.get_paginator("list_task_definitions").paginate(
                status=status
            ):
                for arn in page["taskDefinitionArns"]:
                    if ":task-definition/sova-" in arn:
                        definitions["task_definitions"][arn] = (
                            ecs.describe_task_definition(
                                taskDefinition=arn, include=["TAGS"]
                            )
                        )
        names = sorted(
            {r["Name"] for r in definitions["secrets"] if r["Name"] in PROBES}
        )
        if names != sorted(PROBES):
            raise Refused("Probe Secret scope differs")
        object_versions = [
            v for p in definitions["objects"] for v in p.get("Versions", [])
        ]
        manifest = {}

        def produce(stream):
            with tarfile.open(fileobj=stream, mode="w|") as tar:

                def add(name, data):
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    member.mode = 0o600
                    tar.addfile(member, io.BytesIO(data))
                    manifest[name] = {
                        "bytes": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }

                add(
                    "definitions.json",
                    json.dumps(definitions, default=str, sort_keys=True).encode(),
                )
                for name in names:
                    rows = []
                    token = None
                    while True:
                        page = sm.list_secret_version_ids(
                            SecretId=name,
                            IncludeDeprecated=True,
                            **({"NextToken": token} if token else {}),
                        )
                        rows.extend(page["Versions"])
                        token = page.get("NextToken")
                        if not token:
                            break
                    add(
                        "probe/" + name + "/versions.json",
                        json.dumps(rows, default=str).encode(),
                    )
                    for row in rows:
                        result = sm.get_secret_value(
                            SecretId=name, VersionId=row["VersionId"]
                        )
                        add(
                            "probe/" + name + "/" + row["VersionId"] + ".json",
                            json.dumps(
                                {
                                    k: v
                                    for k, v in result.items()
                                    if k != "ResponseMetadata"
                                },
                                default=str,
                            ).encode(),
                        )
                for row in object_versions:
                    result = s3.get_object(
                        Bucket=AUDIT_BUCKET, Key=row["Key"], VersionId=row["VersionId"]
                    )
                    body = result["Body"]
                    try:
                        data = body.read(8 * 1024 * 1024 + 1)
                    finally:
                        body.close()
                    if len(data) != row["Size"] or len(data) > 8 * 1024 * 1024:
                        raise Refused("Unexpected audit object size")
                    name = (
                        "audit/"
                        + hashlib.sha256(
                            (row["Key"] + "\0" + row["VersionId"]).encode()
                        ).hexdigest()
                    )
                    add(name, data)
                add("manifest.json", json.dumps(manifest, sort_keys=True).encode())

        archive.store("earlier-resources.tar", produce)
        archive.verify()
        report = verify_extras(archive)
        archive.state["earlier_resources_verified"] = report
        archive.save()
        print(json.dumps({"earlier_resources_encrypted": True, **report}), flush=True)


def verify_extras(archive):
    actual = {}
    with archive.stream("earlier-resources.tar") as stream:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                if (
                    not member.isfile()
                    or member.size > 8 * 1024 * 1024
                    or member.name.startswith("/")
                    or ".." in member.name.split("/")
                    or member.name in actual
                ):
                    raise Refused("Unsafe or duplicate archive member")
                data = tar.extractfile(member).read()
                if member.name == "manifest.json":
                    expected = json.loads(data)
                else:
                    actual[member.name] = {
                        "bytes": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
        # Drain tar padding so the encrypted child can exit without SIGPIPE.
        while stream.read(1024 * 1024):
            pass
    if actual != expected:
        raise Refused("Historical archive member mismatch")
    return {
        "members": len(actual),
        "audit_objects": sum(n.startswith("audit/") for n in actual),
        "probe_secrets": 2,
        "verified_at": datetime.now(UTC).isoformat(),
    }


def extract_extras(archive):
    """Return bounded small historical records in memory, never plaintext disk."""
    rows = {}
    with archive.stream("earlier-resources.tar") as stream:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            total = 0
            for member in tar:
                if (
                    not member.isfile()
                    or member.size > 8 * 1024 * 1024
                    or member.name in rows
                ):
                    raise Refused("Invalid historical archive")
                total += member.size
                if total > 64 * 1024 * 1024:
                    raise Refused("Historical archive exceeds memory bound")
                rows[member.name] = tar.extractfile(member).read()
        while stream.read(1024 * 1024):
            pass
    manifest = json.loads(rows.pop("manifest.json"))
    if {
        n: {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}
        for n, b in rows.items()
    } != manifest:
        raise Refused("Historical member verification failed")
    return rows


def verify_cloud_extras(restore):
    rows = extract_extras(restore.archive)
    definitions = json.loads(rows["definitions.json"])
    # A separate restored audit bucket proves data recovery without modifying
    # the original Object Lock retention or bypassing any hold.
    bucket = restore.bucket + "-audit"

    def create():
        restore.s3.create_bucket(
            Bucket=bucket,
            CreateBucketConfiguration={"LocationConstraint": "ap-northeast-2"},
            ObjectLockEnabledForBucket=True,
        )
        restore.s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": restore.tags})
        restore.s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        return bucket

    restore.effect("extra_audit_bucket", create)
    count = 0
    for page in definitions["objects"]:
        for row in sorted(
            page.get("Versions", []), key=lambda x: str(x["LastModified"])
        ):
            name = (
                "audit/"
                + hashlib.sha256(
                    (row["Key"] + "\0" + row["VersionId"]).encode()
                ).hexdigest()
            )
            data = rows[name]

            def put(row=row, data=data):
                result = restore.s3.put_object(
                    Bucket=bucket,
                    Key=row["Key"],
                    Body=data,
                    ServerSideEncryption="AES256",
                )
                result = restore.s3.get_object(
                    Bucket=bucket, Key=row["Key"], VersionId=result["VersionId"]
                )
                body = result["Body"]
                try:
                    actual = body.read(len(data) + 1)
                finally:
                    body.close()
                if actual != data:
                    raise Refused("Historical audit cloud restore mismatch")
                return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

            restore.effect("extra_" + name, put)
            count += 1
    for name in PROBES:
        versions = json.loads(rows["probe/" + name + "/versions.json"])
        current = next(
            v for v in versions if "AWSCURRENT" in v.get("VersionStages", [])
        )
        original = json.loads(
            rows["probe/" + name + "/" + current["VersionId"] + ".json"]
        )
        alias = restore.secret_name + "/" + name

        def put(alias=alias, original=original, current=current):
            result = restore.sm.create_secret(
                Name=alias,
                SecretString=original["SecretString"],
                ClientRequestToken=current["VersionId"],
                Tags=restore.tags,
            )
            observed = restore.sm.get_secret_value(SecretId=alias)
            if observed["SecretString"] != original["SecretString"]:
                raise Refused("Historical probe Secret differs")
            return result["ARN"]

        restore.effect("extra_secret/" + name, put)
    restore.state["earlier_resources_cloud_verified"] = {
        "audit_objects": count,
        "probe_secrets": 2,
        "at": datetime.now(UTC).isoformat(),
    }
    restore.save()


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=str, required=True)
    a = p.parse_args()
    try:
        backup_extras(a.archive)
    except Exception as error:
        import traceback

        print(
            json.dumps(
                {
                    "failed_at": [
                        (Path(t.filename).name, t.lineno, t.name)
                        for t in traceback.extract_tb(error.__traceback__)
                    ],
                    "aws_error_code": (getattr(error, "response", None) or {})
                    .get("Error", {})
                    .get("Code"),
                }
            ),
            flush=True,
        )
        print(
            json.dumps(
                {
                    "completed": False,
                    "error_type": type(error).__name__,
                    "originals_retained": True,
                }
            ),
            flush=True,
        )
        raise SystemExit(1) from None
