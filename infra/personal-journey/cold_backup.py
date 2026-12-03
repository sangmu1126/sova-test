"""Archive only the fixed personal Sova source; originals are never deleted here."""

from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import uuid

import boto3
from botocore.config import Config
import requests

from cold_storage import Archive, checkpoint_disk
from environment_lifecycle import (
    ACCOUNT,
    INSTANCE,
    RUN,
    Refused,
    exclusive,
    load_config,
    read_private,
)

BUCKET = "sova-journey-b0be270e62-265233844540"
REPO = "sova-journey-b0be270e62"
SECRET = "sova/qualification/b0be270e62/source"
REGION = "ap-northeast-2"
ROOT = Path(__file__).resolve().parents[2]


def session():
    s = boto3.Session(profile_name="default", region_name=REGION)
    if s.client("sts").get_caller_identity()["Account"] != ACCOUNT:
        raise Refused("Wrong AWS account")
    return s


def client(s, name):
    return s.client(
        name,
        config=Config(
            connect_timeout=10,
            read_timeout=60,
            retries={"mode": "standard", "total_max_attempts": 3},
        ),
    )


def tags(values):
    return {t["Key"]: t["Value"] for t in values}


def wait_snapshot(ec2, snapshot):
    deadline = time.monotonic() + 1800
    while time.monotonic() < deadline:
        item = ec2.describe_snapshots(SnapshotIds=[snapshot], OwnerIds=[ACCOUNT])[
            "Snapshots"
        ][0]
        if item["State"] == "completed":
            if not item["Encrypted"]:
                raise Refused("Unencrypted cloud snapshot")
            return item
        if item["State"] == "error":
            raise Refused("Cloud snapshot failed")
        time.sleep(10)
    raise Refused("Snapshot completion timeout; original retained")


def versions(s3, bucket=BUCKET):
    rows = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        rows.extend(
            {"type": kind, **row}
            for kind in ("Versions", "DeleteMarkers")
            for row in page.get(kind, [])
        )
    return sorted(rows, key=lambda x: (x["Key"], x["VersionId"], x["type"]))


def image_identity(rows):
    return sorted(
        (row["imageDigest"], tuple(sorted(row.get("imageTags", [])))) for row in rows
    )


def backup(root):
    os.umask(0o077)
    archive = Archive(root)
    with exclusive(ROOT / ".local-notes/environment/state"):
        archive.initialize()
        if archive.state.get("complete"):
            raise Refused("Completed archive is immutable")
        s = session()
        ec2, s3, ecr, sm = [
            client(s, n) for n in ("ec2", "s3", "ecr", "secretsmanager")
        ]
        item = ec2.describe_instances(InstanceIds=[INSTANCE])["Reservations"][0][
            "Instances"
        ][0]
        if item["State"]["Name"] != "stopped" or tags(item["Tags"]).get("RunId") != RUN:
            raise Refused("Stopped owned source required")
        mappings = item["BlockDeviceMappings"]
        if len(mappings) != 1 or mappings[0]["DeviceName"] != item["RootDeviceName"]:
            raise Refused("Unexpected source disks")
        volume = ec2.describe_volumes(VolumeIds=[mappings[0]["Ebs"]["VolumeId"]])[
            "Volumes"
        ][0]
        if volume["Size"] != 16 or not volume["Encrypted"]:
            raise Refused("Expected encrypted 16GiB source disk")
        inventory = read_private(ROOT / ".local-notes/cold-preparation/inventory.json")
        if inventory["Reservations"][0]["Instances"][0]["InstanceId"] != INSTANCE:
            raise Refused("Inventory source mismatch")
        if tags(s3.get_bucket_tagging(Bucket=BUCKET)["TagSet"]).get("RunId") != RUN:
            raise Refused("Bucket ownership differs")
        repository = ecr.describe_repositories(repositoryNames=[REPO])["repositories"][
            0
        ]
        if (
            tags(
                ecr.list_tags_for_resource(resourceArn=repository["repositoryArn"])[
                    "tags"
                ]
            ).get("RunId")
            != RUN
        ):
            raise Refused("Image repository ownership differs")
        secret = sm.describe_secret(SecretId=SECRET)
        if tags(secret.get("Tags", [])).get("RunId") != RUN or secret.get(
            "DeletedDate"
        ):
            raise Refused("Secret ownership or availability differs")
        objects = versions(s3)
        images = ecr.describe_images(repositoryName=REPO)["imageDetails"]
        secret_versions, token = [], None
        while True:
            page = sm.list_secret_version_ids(
                SecretId=SECRET,
                IncludeDeprecated=True,
                **({"NextToken": token} if token else {}),
            )
            secret_versions.extend(page["Versions"])
            token = page.get("NextToken")
            if not token:
                break
        archive.state.setdefault("archive_id", uuid.uuid4().hex)
        archive.state.update(
            account=ACCOUNT,
            run_id=RUN,
            source_instance=INSTANCE,
            source_volume=volume["VolumeId"],
            started_at=datetime.now(UTC).isoformat(),
        )
        archive.save()

        def store(name, value):
            if name not in archive.state["entries"]:
                return archive.store_json(name, value)

        store(
            "aws-definition",
            {
                "inventory": inventory,
                "instance": item,
                "volume": volume,
                "secret": secret,
                "s3_versions": objects,
                "ecr": images,
                "secret_versions": secret_versions,
            },
        )
        if "source_snapshot" not in archive.state:
            archive.state["snapshot_intent"] = True
            archive.save()
            found = ec2.describe_snapshots(
                OwnerIds=[ACCOUNT],
                Filters=[
                    {"Name": "tag:ColdArchive", "Values": [archive.state["archive_id"]]}
                ],
            )["Snapshots"]
            if len(found) > 1:
                raise Refused("Multiple archive snapshots")
            snap = (
                found[0]
                if found
                else ec2.create_snapshot(
                    VolumeId=volume["VolumeId"],
                    Description="Sova encrypted offline recovery export",
                    TagSpecifications=[
                        {
                            "ResourceType": "snapshot",
                            "Tags": [
                                {"Key": "RunId", "Value": RUN},
                                {
                                    "Key": "ColdArchive",
                                    "Value": archive.state["archive_id"],
                                },
                                {"Key": "Project", "Value": "sova-user-journey"},
                            ],
                        }
                    ],
                )
            )
            archive.state["source_snapshot"] = snap["SnapshotId"]
            archive.save()
        snapshot = wait_snapshot(ec2, archive.state["source_snapshot"])
        if snapshot["VolumeId"] != volume["VolumeId"]:
            raise Refused("Snapshot source volume differs")
        if "source-root.raw" not in archive.state["entries"]:
            transfer = s.client(
                "ebs",
                config=Config(
                    connect_timeout=10,
                    read_timeout=20,
                    max_pool_connections=16,
                    retries={"total_max_attempts": 2},
                ),
            )
            checkpoint_disk(archive, transfer, snapshot["SnapshotId"], volume["Size"])

        print(
            json.dumps(
                {
                    "phase": "root_disk_encrypted",
                    "bytes": archive.state["entries"]["source-root.raw"]["bytes"],
                }
            ),
            flush=True,
        )
        for index, row in enumerate(objects):
            if row["type"] != "Versions":
                continue
            name = (
                "s3/"
                + hashlib.sha256(
                    (row["Key"] + "\0" + row["VersionId"]).encode()
                ).hexdigest()
            )
            if name in archive.state["entries"]:
                continue
            result = s3.get_object(
                Bucket=BUCKET, Key=row["Key"], VersionId=row["VersionId"]
            )
            store(
                name + "/metadata",
                {
                    k: v
                    for k, v in result.items()
                    if k not in ("Body", "ResponseMetadata")
                },
            )
            body = result["Body"]
            try:

                def copy(stream):
                    while data := body.read(1024 * 1024):
                        stream.write(data)

                entry = archive.store(name, copy)
                if entry["bytes"] != row["Size"]:
                    raise Refused("S3 version size differs")
            finally:
                body.close()
            print(
                json.dumps({"phase": "s3_version_encrypted", "index": index + 1}),
                flush=True,
            )
        auth = ecr.get_authorization_token(registryIds=[ACCOUNT])["authorizationData"][
            0
        ]
        endpoint = auth["proxyEndpoint"]
        if endpoint != f"https://{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com":
            raise Refused("Unexpected registry host")
        registry = requests.Session()
        registry.headers["Authorization"] = "Basic " + auth["authorizationToken"]
        pending = [x["imageDigest"] for x in images]
        done = set()
        while pending:
            digest = pending.pop()
            if digest in done:
                continue
            done.add(digest)
            result = ecr.batch_get_image(
                repositoryName=REPO, imageIds=[{"imageDigest": digest}]
            )
            if result.get("failures") or len(result["images"]) != 1:
                raise Refused("ECR manifest unavailable")
            image = result["images"][0]
            raw = image["imageManifest"].encode()
            if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
                raise Refused("ECR manifest digest mismatch")
            name = "ecr/manifest/" + digest
            if name not in archive.state["entries"]:
                archive.store_bytes(name, raw)
            manifest = json.loads(raw)
            pending.extend(m["digest"] for m in manifest.get("manifests", []))
            for desc in (
                [manifest["config"]] + manifest.get("layers", [])
                if "config" in manifest
                else []
            ):
                blob = desc["digest"]
                name = "ecr/blob/" + blob
                if name in archive.state["entries"]:
                    continue
                with registry.get(
                    endpoint + "/v2/" + REPO + "/blobs/" + blob,
                    stream=True,
                    timeout=(10, 60),
                ) as response:
                    if response.status_code != 200:
                        raise Refused("Registry blob download failed")
                    entry = archive.store(
                        name,
                        lambda stream: [
                            stream.write(chunk)
                            for chunk in response.iter_content(1024 * 1024)
                            if chunk
                        ],
                    )
                if (
                    "sha256:" + entry["sha256"] != blob
                    or entry["bytes"] != desc["size"]
                ):
                    raise Refused("Registry blob digest or size mismatch")
            print(
                json.dumps({"phase": "image_encrypted", "count": len(done)}), flush=True
            )
        registry.close()
        for version in secret_versions:
            name = "secret/" + version["VersionId"]
            if name not in archive.state["entries"]:
                result = sm.get_secret_value(
                    SecretId=SECRET, VersionId=version["VersionId"]
                )
                archive.store_json(
                    name, {k: v for k, v in result.items() if k != "ResponseMetadata"}
                )
        config = load_config(ROOT / ".local-notes/environment/config.json")
        active = read_private(Path(config["workspace"]) / "active.json")
        if active["state"] != "DOWN":
            raise Refused("Warm lifecycle must be DOWN before cold archive")
        paths = [
            ROOT / ".local-notes/environment",
            Path(config["inputs"]),
            Path(config["proxy_image"]),
            Path(config["proxy_scan"]),
            Path(active["inputs"]),
            ROOT.parents[1]
            / "local-dev-records/sova-resource-hibernation-20261129/preserved-state",
        ]
        if "local-recovery-files" not in archive.state:
            output = archive.run(
                "backup",
                "--json",
                "--tag",
                "sova-local-recovery-v1",
                *[str(p) for p in paths],
                timeout=900,
            )
            snapshots = [
                json.loads(line)["snapshot_id"]
                for line in output.splitlines()
                if json.loads(line).get("message_type") == "summary"
            ]
            if len(snapshots) != 1:
                raise Refused("Local recovery files archive missing")
            archive.state["local-recovery-files"] = snapshots[0]
            archive.save()
        # Bind a reproducible copy of tracked code in the encrypted archive.
        bundle = archive.root / "code.bundle"
        if not bundle.exists():
            subprocess.run(
                ["git", "bundle", "create", str(bundle), "--all"],
                cwd=ROOT,
                check=True,
                capture_output=True,
            )
        if "code.bundle" not in archive.state["entries"]:
            with bundle.open("rb") as f:

                def copy_bundle(out):
                    shutil.copyfileobj(f, out, 1024 * 1024)

                archive.store("code.bundle", copy_bundle)
        # No writer was allowed during export; changed inventory blocks cleanup.
        if (
            json.dumps(versions(s3), default=str, sort_keys=True)
            != json.dumps(objects, default=str, sort_keys=True)
            or image_identity(ecr.describe_images(repositoryName=REPO)["imageDetails"])
            != image_identity(images)
            or sm.describe_secret(SecretId=SECRET)["VersionIdsToStages"]
            != secret["VersionIdsToStages"]
            or ec2.describe_instances(InstanceIds=[INSTANCE])["Reservations"][0][
                "Instances"
            ][0]["State"]["Name"]
            != "stopped"
        ):
            raise Refused("Source changed during backup; never delete it")
        if "archive-index" not in archive.state["entries"]:
            archive.store_json(
                "archive-index",
                {k: v for k, v in archive.state.items() if k != "complete"},
            )
        archive.verify()
        archive.state.update(
            complete=True,
            completed_at=datetime.now(UTC).isoformat(),
            cloud_deleted=False,
        )
        archive.save()
        print(
            json.dumps(
                {
                    "phase": "archive_verified",
                    "entries": len(archive.state["entries"]),
                    "originals_deleted": False,
                }
            ),
            flush=True,
        )


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    a = p.parse_args()
    try:
        backup(a.archive)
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
