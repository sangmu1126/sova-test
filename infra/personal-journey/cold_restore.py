"""Rebuild the archived personal source in a separate, tagged AWS environment.

Every mutation has a durable intent. An unresolved intent requires inspection,
not blind retry. The local VM and original source are never changed by trial.
"""

from datetime import UTC, datetime
import hashlib
import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
import time
import uuid

from cold_backup import (
    ACCOUNT,
    REPO,
    REGION,
    ROOT,
    RUN,
    client,
    session,
    wait_snapshot,
)
from cold_storage import Archive, export_snapshot, import_snapshot
from environment_lifecycle import (
    Refused,
    atomic_json,
    exclusive,
    private_directory,
    read_private,
)


class Restore:
    def __init__(self, root, mode):
        if mode not in ("trial", "recovery"):
            raise Refused("Explicit restore mode required")
        self.archive = Archive(root)
        self.archive.initialize()
        if not self.archive.state.get("complete"):
            raise Refused("Completed verified archive required")
        if mode == "recovery" and not self.archive.primary_deleted():
            raise Refused("Proven primary AWS cleanup required before recovery")

        self.root = private_directory(self.archive.root / mode)
        self.path = self.root / "journal.json"
        if self.path.exists():
            self.state = read_private(self.path)
        else:
            self.state = {
                "version": 1,
                "mode": mode,
                "archive_id": self.archive.state["archive_id"],
                "id": uuid.uuid4().hex,
                "steps": {},
                "phase": "PREPARED",
            }
            self.save()
        if (
            self.state["archive_id"] != self.archive.state["archive_id"]
            or self.state["mode"] != mode
        ):
            raise Refused("Restore journal scope mismatch")
        self.definition = json.loads(self.archive.read("aws-definition"))
        self.s = session()
        self.ec2 = client(self.s, "ec2")
        self.ebs = client(self.s, "ebs")
        self.iam = client(self.s, "iam")
        self.s3 = client(self.s, "s3")
        self.ecr = client(self.s, "ecr")
        self.sm = client(self.s, "secretsmanager")
        self.name = (
            (REPO + "-r-" + self.state["id"][:12])
            if mode == "recovery"
            else "sova-cold-trial-" + self.state["id"][:12]
        )
        self.bucket = self.name + "-" + ACCOUNT
        self.secret_name = (
            ("sova/qualification/" + RUN + "/recovery-" + self.state["id"][:12])
            if mode == "recovery"
            else "sova/cold-trial/" + self.state["id"] + "/source"
        )
        self.state["resources"] = {
            "bucket": self.bucket,
            "secret_name": self.secret_name,
            "repository": self.name,
        }
        self.save()
        self.tags = [
            {"Key": "Project", "Value": "sova-user-journey"},
            {"Key": "RunId", "Value": RUN},
            {"Key": "ColdRestore", "Value": self.state["id"]},
            {"Key": "Name", "Value": self.name},
        ]

    def save(self):
        atomic_json(self.path, self.state)

    def effect(self, name, operation):
        prior = self.state["steps"].get(name)
        if prior:
            if prior["state"] != "CONFIRMED":
                raise Refused("Unresolved restore effect: " + name)
            return prior["result"]
        self.state["steps"][name] = {
            "state": "IN_FLIGHT",
            "at": datetime.now(UTC).isoformat(),
        }
        self.save()
        result = operation()
        self.state["steps"][name].update(state="CONFIRMED", result=result)
        self.save()
        return result

    def result(self, name):
        return self.state["steps"][name]["result"]

    def tag_spec(self, kind):
        return [{"ResourceType": kind, "Tags": self.tags}]

    def read_blocks_bounded(self, snapshot, blocks):
        import struct

        body = json.dumps({"snapshot": snapshot, "blocks": blocks}).encode()
        program = ROOT / "infra/personal-journey/cold_block_reader.py"
        for attempt in range(3):
            try:
                result = subprocess.run(
                    [sys.executable, str(program)],
                    input=body,
                    capture_output=True,
                    timeout=45,
                )
                if result.returncode == 0 and len(result.stdout) >= 4:
                    length = struct.unpack(">I", result.stdout[:4])[0]
                    if (
                        length > 65536
                        or len(result.stdout) != 4 + length + len(blocks) * 524288
                    ):
                        raise Refused("Invalid bounded block response")
                    headers = json.loads(result.stdout[4 : 4 + length])
                    if [r["index"] for r in headers] != [
                        b["BlockIndex"] for b in blocks
                    ]:
                        raise Refused("Block response scope changed")
                    rows = []
                    for n, header in enumerate(headers):
                        data = result.stdout[
                            4 + length + n * 524288 : 4 + length + (n + 1) * 524288
                        ]
                        if hashlib.sha256(data).hexdigest() != header["sha256"]:
                            raise Refused("Block pipe checksum differs")
                        rows.append((header["index"], data))
                    return rows
            except subprocess.TimeoutExpired:
                pass
            if attempt == 2:
                raise Refused("Bounded immutable block read failed")
            time.sleep(1)

    def reconcile_disk_verification(self):
        old = self.state["steps"].get("verify_disk")
        if (
            not old
            or old["state"] != "IN_FLIGHT"
            or self.state["steps"].get("upload_disk", {}).get("state") != "CONFIRMED"
        ):
            raise Refused("No read-only verification interruption to reconcile")
        row = self.ec2.describe_snapshots(
            SnapshotIds=[self.result("import_snapshot")], OwnerIds=[ACCOUNT]
        )["Snapshots"][0]
        if (
            row["State"] != "completed"
            or not row["Encrypted"]
            or row["VolumeSize"] != 16
            or {t["Key"]: t["Value"] for t in row["Tags"]}.get("ColdRestore")
            != self.state["id"]
        ):
            raise Refused("Completed owned encrypted snapshot required")
        self.state.setdefault("reconciliations", []).append(
            {
                "operation": "verify_disk",
                "previous": old,
                "read_only_repeated": True,
                "at": datetime.now(UTC).isoformat(),
            }
        )
        del self.state["steps"]["verify_disk"]
        self.save()

    def put_blocks_bounded(self, snapshot, rows):
        import base64

        value = {
            "snapshot": snapshot,
            "blocks": [
                {
                    "index": i,
                    "data": base64.b64encode(data).decode(),
                    "sha256": checksum.hex(),
                }
                for i, data, checksum in rows
            ],
        }
        body = json.dumps(value).encode()
        program = ROOT / "infra/personal-journey/cold_block_writer.py"
        expected = [{"index": i, "sha256": checksum.hex()} for i, _, checksum in rows]
        for attempt in range(3):
            try:
                result = subprocess.run(
                    [sys.executable, str(program)],
                    input=body,
                    capture_output=True,
                    timeout=45,
                )
                if result.returncode == 0 and json.loads(result.stdout) == {
                    "blocks": expected
                }:
                    return
            except subprocess.TimeoutExpired:
                pass
            if attempt == 2:
                raise Refused("Bounded snapshot write batch failed; original retained")
            time.sleep(1)

    def reconcile_pending_disk_upload(self):
        old = self.state["steps"].get("upload_disk")
        if not old or old["state"] != "IN_FLIGHT":
            raise Refused("No interrupted disk upload to reconcile")
        snapshot = self.result("import_snapshot")
        row = self.ec2.describe_snapshots(SnapshotIds=[snapshot], OwnerIds=[ACCOUNT])[
            "Snapshots"
        ][0]
        owned = {t["Key"]: t["Value"] for t in row.get("Tags", [])}
        if (
            row["State"] != "pending"
            or not row["Encrypted"]
            or row["VolumeSize"] != 16
            or owned.get("ColdRestore") != self.state["id"]
            or self.state["steps"].get("register_image")
        ):
            raise Refused(
                "Only owned, unsealed, unconsumed snapshot construction is repeatable"
            )
        self.state.setdefault("reconciliations", []).append(
            {
                "operation": "upload_disk",
                "previous": old,
                "observation": "owned_pending_encrypted_16GiB_snapshot_no_AMI",
                "idempotency": "same snapshot/index/full block SHA256; full disk rewritten then independently read back",
                "at": datetime.now(UTC).isoformat(),
            }
        )
        del self.state["steps"]["upload_disk"]
        self.save()

    def restore_disk(self):
        snapshot = self.effect(
            "import_snapshot",
            lambda: self.ebs.start_snapshot(
                VolumeSize=16,
                Encrypted=True,
                KmsKeyArn=self.definition["volume"]["KmsKeyId"],
                Description="Sova encrypted cold restore",
                ClientToken=self.state["id"],
                Tags=self.tags,
            )["SnapshotId"],
        )
        if "upload_disk" not in self.state["steps"]:

            def upload():
                with self.archive.stream("source-root.raw") as stream:
                    receipt = import_snapshot(
                        self.ebs,
                        snapshot,
                        stream,
                        16,
                        batch_writer=self.put_blocks_bounded,
                    )
                if (
                    receipt["sha256"]
                    != self.archive.state["entries"]["source-root.raw"]["sha256"]
                ):
                    raise Refused("Restored raw disk hash mismatch; do not seal")
                self.state["disk_upload_receipt"] = receipt
                self.save()
                self.ebs.complete_snapshot(
                    SnapshotId=snapshot,
                    ChangedBlocksCount=receipt["blocks"],
                    Checksum=receipt["aggregate"],
                    ChecksumAlgorithm="SHA256",
                    ChecksumAggregationMethod="LINEAR",
                )
                wait_snapshot(self.ec2, snapshot)
                return receipt

            self.effect("upload_disk", upload)
        # Read back every restored logical byte from AWS, independent of upload.
        if "verify_disk" not in self.state["steps"]:

            def verify():
                h = hashlib.sha256()

                class Sink:
                    def write(self, data):
                        h.update(data)

                export_snapshot(
                    self.ebs,
                    snapshot,
                    Sink(),
                    16,
                    batch_reader=self.read_blocks_bounded,
                )
                if (
                    h.hexdigest()
                    != self.archive.state["entries"]["source-root.raw"]["sha256"]
                ):
                    raise Refused("AWS restored disk differs from local archive")
                return {"sha256": h.hexdigest(), "bytes": 16 * 1024**3}

            self.effect("verify_disk", verify)
        original = self.definition["instance"]
        return self.effect(
            "register_image",
            lambda: self.ec2.register_image(
                Name=self.name + "-" + self.state["id"][:8],
                Architecture="arm64",
                BootMode=original.get("BootMode", "uefi"),
                RootDeviceName=original["RootDeviceName"],
                VirtualizationType="hvm",
                EnaSupport=True,
                BlockDeviceMappings=[
                    {
                        "DeviceName": original["RootDeviceName"],
                        "Ebs": {
                            "SnapshotId": snapshot,
                            "VolumeSize": 16,
                            "VolumeType": "gp3",
                            "DeleteOnTermination": True,
                        },
                    }
                ],
                TagSpecifications=self.tag_spec("image"),
            )["ImageId"],
        )

    def restore_objects(self):
        def bucket():
            self.s3.create_bucket(
                Bucket=self.bucket,
                CreateBucketConfiguration={"LocationConstraint": REGION},
            )
            self.s3.put_bucket_tagging(
                Bucket=self.bucket, Tagging={"TagSet": self.tags}
            )
            self.s3.put_public_access_block(
                Bucket=self.bucket,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
            self.s3.put_bucket_encryption(
                Bucket=self.bucket,
                ServerSideEncryptionConfiguration={
                    "Rules": [
                        {
                            "ApplyServerSideEncryptionByDefault": {
                                "SSEAlgorithm": "AES256"
                            }
                        }
                    ]
                },
            )
            self.s3.put_bucket_versioning(
                Bucket=self.bucket, VersioningConfiguration={"Status": "Enabled"}
            )
            self.s3.put_bucket_policy(
                Bucket=self.bucket,
                Policy=json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "s3:*",
                                "Resource": [
                                    "arn:aws:s3:::" + self.bucket,
                                    "arn:aws:s3:::" + self.bucket + "/*",
                                ],
                                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                            }
                        ],
                    }
                ),
            )
            return self.bucket

        self.effect("bucket", bucket)
        rows = sorted(
            self.definition["s3_versions"],
            key=lambda x: (x["LastModified"], x["Key"], x["VersionId"]),
        )
        for row in rows:
            name = (
                "s3/"
                + hashlib.sha256(
                    (row["Key"] + "\0" + row["VersionId"]).encode()
                ).hexdigest()
            )

            def put(row=row, name=name):
                if row["type"] == "DeleteMarkers":
                    return {
                        "version": self.s3.delete_object(
                            Bucket=self.bucket, Key=row["Key"]
                        )["VersionId"],
                        "deleted": True,
                    }
                metadata = json.loads(self.archive.read(name + "/metadata"))
                allowed = (
                    "ContentType",
                    "ContentEncoding",
                    "ContentDisposition",
                    "ContentLanguage",
                    "CacheControl",
                    "Metadata",
                )
                extra = {k: metadata[k] for k in allowed if k in metadata}
                self.upload_object(name, row["Key"], extra)
                head = self.s3.head_object(Bucket=self.bucket, Key=row["Key"])
                checksum = self.object_checksum(
                    row["Key"], head["VersionId"], row["Size"]
                )
                if (
                    head["ContentLength"] != row["Size"]
                    or checksum != self.archive.state["entries"][name]["sha256"]
                ):
                    raise Refused("Restored S3 object differs")
                return {
                    "version": head["VersionId"],
                    "sha256": checksum,
                    "bytes": row["Size"],
                }

            self.effect(name, put)

        observed = {
            (kind, row["Key"], row["VersionId"])
            for page in self.s3.get_paginator("list_object_versions").paginate(
                Bucket=self.bucket
            )
            for kind in ("Versions", "DeleteMarkers")
            for row in page.get(kind, [])
        }
        expected = set()
        for row in rows:
            name = (
                "s3/"
                + hashlib.sha256(
                    (row["Key"] + "\0" + row["VersionId"]).encode()
                ).hexdigest()
            )
            expected.add((row["type"], row["Key"], self.result(name)["version"]))
        if observed != expected or self.s3.list_multipart_uploads(
            Bucket=self.bucket
        ).get("Uploads"):
            raise Refused("Unexpected restored object versions or unfinished uploads")
        self.state["objects_verified"] = {
            "versions": len(expected),
            "at": datetime.now(UTC).isoformat(),
        }
        self.save()

    def object_io(self, value, expected_length=None):
        body = json.dumps({"bucket": self.bucket, **value}).encode()
        for attempt in range(3):
            try:
                result = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "infra/personal-journey/cold_object_io.py"),
                    ],
                    input=body,
                    capture_output=True,
                    timeout=45,
                )
                if result.returncode == 0:
                    if expected_length is None:
                        return json.loads(result.stdout)
                    if len(result.stdout) == expected_length:
                        return result.stdout
            except subprocess.TimeoutExpired:
                pass
            if attempt == 2:
                raise Refused("Bounded version read or identical multipart part failed")
            time.sleep(1)

    def object_checksum(self, key, version, size):
        h = hashlib.sha256()
        for offset in range(0, size, 8 * 1024 * 1024):
            length = min(8 * 1024 * 1024, size - offset)
            h.update(
                self.object_io(
                    {
                        "operation": "read",
                        "key": key,
                        "version": version,
                        "offset": offset,
                        "length": length,
                    },
                    expected_length=length,
                )
            )
        return h.hexdigest()

    def upload_object(self, name, key, extra):
        import base64

        uid = self.effect(
            name + "/multipart",
            lambda: self.s3.create_multipart_upload(
                Bucket=self.bucket,
                Key=key,
                ServerSideEncryption="AES256",
                ChecksumAlgorithm="SHA256",
                **extra,
            )["UploadId"],
        )
        parts = []
        h, size = hashlib.sha256(), 0
        with self.archive.stream(name) as stream:
            while True:
                data = stream.read(8 * 1024 * 1024)
                if not data:
                    break
                h.update(data)
                size += len(data)
                checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()
                value = self.object_io(
                    {
                        "operation": "part",
                        "key": key,
                        "upload": uid,
                        "part": len(parts) + 1,
                        "data": base64.b64encode(data).decode(),
                        "checksum": checksum,
                    }
                )
                if value["ChecksumSHA256"] != checksum:
                    raise Refused("Multipart checksum changed")
                parts.append({"PartNumber": len(parts) + 1, **value})
        entry = self.archive.state["entries"][name]
        if size != entry["bytes"] or h.hexdigest() != entry["sha256"]:
            raise Refused("Object archive stream differs before completion")
        if not parts:
            raise Refused("Empty-object multipart restore is unsupported")
        self.effect(
            name + "/complete",
            lambda: self.s3.complete_multipart_upload(
                Bucket=self.bucket,
                Key=key,
                UploadId=uid,
                MultipartUpload={"Parts": parts},
            )["VersionId"],
        )

    def reconcile_uploaded_object(self, *, allow_absent=False):
        pending = [
            name
            for name, value in self.state["steps"].items()
            if name.startswith("s3/")
            and name.count("/") == 1
            and value["state"] == "IN_FLIGHT"
        ]
        if len(pending) != 1:
            raise Refused("One interrupted object required for explicit reconciliation")
        name = pending[0]
        rows = [
            row
            for row in self.definition["s3_versions"]
            if "s3/"
            + hashlib.sha256(
                (row["Key"] + "\0" + row["VersionId"]).encode()
            ).hexdigest()
            == name
        ]
        if len(rows) != 1 or rows[0]["type"] != "Versions":
            raise Refused("Exact archived object required")
        row = rows[0]
        tags = {
            t["Key"]: t["Value"]
            for t in self.s3.get_bucket_tagging(Bucket=self.bucket)["TagSet"]
        }
        if tags.get("ColdRestore") != self.state[
            "id"
        ] or self.s3.list_multipart_uploads(Bucket=self.bucket).get("Uploads"):
            raise Refused("Owned settled object upload required")
        versions = [
            v
            for p in self.s3.get_paginator("list_object_versions").paginate(
                Bucket=self.bucket, Prefix=row["Key"]
            )
            for v in p.get("Versions", [])
            if v["Key"] == row["Key"]
        ]
        previous = {
            v["result"]["version"]
            for k, v in self.state["steps"].items()
            if k.startswith("s3/") and k.count("/") == 1 and v["state"] == "CONFIRMED"
        }
        candidates = [v for v in versions if v["VersionId"] not in previous]
        if not candidates and allow_absent:
            old = self.state["steps"][name]
            if (
                datetime.now(UTC) - datetime.fromisoformat(old["at"])
            ).total_seconds() < 120:
                raise Refused("Interrupted upload needs a settled observation window")
            self.state.setdefault("reconciliations", []).append(
                {
                    "operation": name,
                    "previous": old,
                    "object_and_multipart_absent": True,
                    "explicit_operator_reconciliation": True,
                    "at": datetime.now(UTC).isoformat(),
                }
            )
            del self.state["steps"][name]
            self.save()
            return
        if len(candidates) != 1 or not candidates[0]["IsLatest"]:
            raise Refused("Ambiguous object version; never repeat upload blindly")
        version = candidates[0]["VersionId"]
        head = self.s3.head_object(
            Bucket=self.bucket, Key=row["Key"], VersionId=version
        )
        metadata = json.loads(self.archive.read(name + "/metadata"))
        for key in (
            "ContentType",
            "ContentEncoding",
            "ContentDisposition",
            "ContentLanguage",
            "CacheControl",
            "Metadata",
        ):
            if head.get(key) != metadata.get(key):
                raise Refused("Object metadata differs")
        checksum = self.object_checksum(row["Key"], version, row["Size"])
        if (
            head["ContentLength"] != row["Size"]
            or checksum != self.archive.state["entries"][name]["sha256"]
        ):
            raise Refused("Object content differs")
        self.state.setdefault("reconciliations", []).append(
            {
                "operation": name,
                "previous": self.state["steps"][name],
                "read_only_repeated": True,
                "at": datetime.now(UTC).isoformat(),
            }
        )
        self.state["steps"][name] = {
            "state": "CONFIRMED",
            "at": datetime.now(UTC).isoformat(),
            "result": {"version": version, "bytes": row["Size"], "sha256": checksum},
        }
        self.save()

    def restore_secret(self):
        current = [
            v
            for v in self.definition["secret_versions"]
            if "AWSCURRENT" in v.get("VersionStages", [])
        ]
        if len(current) != 1:
            raise Refused("Single original current secret required")
        row = current[0]

        def create():
            value = json.loads(
                self.archive.read("secret/" + row["VersionId"], limit=131072)
            )
            if "SecretString" not in value:
                raise Refused("Unsupported secret payload type")
            if self.state["mode"] == "recovery":
                try:
                    old = self.sm.describe_secret(SecretId=self.secret_name)
                except self.sm.exceptions.ResourceNotFoundException:
                    old = None
                if old is not None:
                    if old["ARN"] != self.definition["secret"]["ARN"] or not old.get(
                        "DeletedDate"
                    ):
                        raise Refused(
                            "Existing recovery Secret is not the archived pending-deletion Secret"
                        )
                    self.sm.restore_secret(SecretId=old["ARN"])
                    observed = self.sm.get_secret_value(
                        SecretId=old["ARN"], VersionId=row["VersionId"]
                    )
                    if observed["SecretString"] != value["SecretString"]:
                        raise Refused("Recovered Secret differs")
                    return {"arn": old["ARN"], "current": row["VersionId"]}
            result = self.sm.create_secret(
                Name=self.secret_name,
                SecretString=value["SecretString"],
                ClientRequestToken=row["VersionId"],
                Tags=self.tags,
            )
            return {"arn": result["ARN"], "current": result["VersionId"]}

        result = self.effect("secret", create)
        for version in self.definition["secret_versions"]:
            if version["VersionId"] == row["VersionId"]:
                continue

            def put(version=version):
                value = json.loads(
                    self.archive.read("secret/" + version["VersionId"], limit=131072)
                )
                result = self.sm.put_secret_value(
                    SecretId=self.secret_name,
                    SecretString=value["SecretString"],
                    ClientRequestToken=version["VersionId"],
                    VersionStages=["cold-" + version["VersionId"]],
                )
                return result["VersionId"]

            self.effect("secret_version/" + version["VersionId"], put)
        for version in self.definition["secret_versions"]:
            restored = self.sm.get_secret_value(
                SecretId=self.secret_name, VersionId=version["VersionId"]
            )
            original = json.loads(
                self.archive.read("secret/" + version["VersionId"], limit=131072)
            )
            if restored["SecretString"] != original["SecretString"]:
                raise Refused("Restored Secret version differs")
        return result["arn"]

    def restore_images(self):
        self.effect(
            "repository",
            lambda: self.ecr.create_repository(
                repositoryName=self.name,
                imageTagMutability="IMMUTABLE",
                encryptionConfiguration={"encryptionType": "AES256"},
                imageScanningConfiguration={"scanOnPush": True},
                tags=self.tags,
            )["repository"]["repositoryArn"],
        )
        for name, entry in self.archive.state["entries"].items():
            if not name.startswith("ecr/blob/"):
                continue
            digest = name.removeprefix("ecr/blob/")

            def upload(name=name, entry=entry, digest=digest):
                uid = self.ecr.initiate_layer_upload(repositoryName=self.name)[
                    "uploadId"
                ]
                h, offset = hashlib.sha256(), 0
                with self.archive.stream(name) as stream:
                    while data := stream.read(5 * 1024 * 1024):
                        h.update(data)
                        self.ecr.upload_layer_part(
                            repositoryName=self.name,
                            uploadId=uid,
                            partFirstByte=offset,
                            partLastByte=offset + len(data) - 1,
                            layerPartBlob=data,
                        )
                        offset += len(data)
                if offset != entry["bytes"] or h.hexdigest() != entry["sha256"]:
                    raise Refused("Layer archive mismatch")
                self.ecr.complete_layer_upload(
                    repositoryName=self.name, uploadId=uid, layerDigests=[digest]
                )
                return {"digest": digest, "bytes": offset}

            self.effect(name, upload)
        images = {
            x["imageDigest"]: x.get("imageTags", []) for x in self.definition["ecr"]
        }
        manifests = [
            (name, json.loads(self.archive.read(name)))
            for name in self.archive.state["entries"]
            if name.startswith("ecr/manifest/")
        ]
        # Child manifests precede indexes.
        for name, value in sorted(manifests, key=lambda x: "manifests" in x[1]):
            digest = name.removeprefix("ecr/manifest/")

            def put(name=name, value=value, digest=digest):
                manifest = self.archive.read(name).decode()
                for tag in images.get(digest, []) or [None]:
                    result = self.ecr.put_image(
                        repositoryName=self.name,
                        imageManifest=manifest,
                        imageManifestMediaType=value["mediaType"],
                        **({"imageTag": tag} if tag else {}),
                    )
                    if result["image"]["imageId"]["imageDigest"] != digest:
                        raise Refused("Restored image digest differs")
                return digest

            self.effect(name, put)
        actual = {
            x["imageDigest"]
            for x in self.ecr.describe_images(repositoryName=self.name)["imageDetails"]
        }
        if actual != set(images):
            raise Refused("Restored ECR image set differs")

    def reconcile_vpc_limit_with_original_network(self):
        old = self.state["steps"].get("vpc", {})
        if self.state["mode"] != "trial" or old.get("state") != "IN_FLIGHT":
            raise Refused(
                "Only a failed trial VPC intent can use this operator reconciliation"
            )
        if self.ec2.describe_vpcs(
            Filters=[{"Name": "tag:ColdRestore", "Values": [self.state["id"]]}]
        )["Vpcs"]:
            raise Refused("Trial VPC exists; do not reinterpret an unknown creation")
        original = self.definition["instance"]
        current = self.ec2.describe_instances(InstanceIds=[original["InstanceId"]])[
            "Reservations"
        ][0]["Instances"][0]
        vpc = self.ec2.describe_vpcs(VpcIds=[original["VpcId"]])["Vpcs"][0]
        if (
            current["State"]["Name"] != "stopped"
            or current["VpcId"] != original["VpcId"]
            or {t["Key"]: t["Value"] for t in vpc.get("Tags", [])}.get("RunId") != RUN
        ):
            raise Refused("Stopped original Sova source and owned VPC required")
        subnet = self.ec2.describe_subnets(SubnetIds=[original["SubnetId"]])["Subnets"][
            0
        ]
        if (
            subnet["VpcId"] != vpc["VpcId"]
            or subnet["AvailabilityZone"]
            != self.definition["volume"]["AvailabilityZone"]
        ):
            raise Refused("Original subnet identity differs")
        self.state.setdefault("reconciliations", []).append(
            {
                "operation": "vpc",
                "previous": old,
                "reason": "VpcLimitExceeded; no created trial VPC observed",
                "at": datetime.now(UTC).isoformat(),
            }
        )
        for name, value in (("vpc", vpc["VpcId"]), ("subnet", subnet["SubnetId"])):
            self.state["steps"][name] = {
                "state": "CONFIRMED",
                "borrowed": True,
                "result": value,
                "at": datetime.now(UTC).isoformat(),
            }
        self.state["borrow_original_network"] = True
        self.save()

    def network_and_role(self, secret):
        if self.state.get("borrow_original_network"):
            if self.state["mode"] != "trial":
                raise Refused("Recovery must create its own VPC")
            vpc, subnet = self.result("vpc"), self.result("subnet")
            original = self.definition["instance"]
            if (vpc, subnet) != (original["VpcId"], original["SubnetId"]):
                raise Refused("Borrowed trial network scope changed")
        else:
            vpc = self.effect(
                "vpc",
                lambda: self.ec2.create_vpc(
                    CidrBlock="10.245.0.0/24", TagSpecifications=self.tag_spec("vpc")
                )["Vpc"]["VpcId"],
            )
            self.effect(
                "dns",
                lambda: (
                    self.ec2.modify_vpc_attribute(
                        VpcId=vpc, EnableDnsHostnames={"Value": True}
                    )
                    and True
                ),
            )
            subnet = self.effect(
                "subnet",
                lambda: self.ec2.create_subnet(
                    VpcId=vpc,
                    CidrBlock="10.245.0.0/27",
                    AvailabilityZone=self.definition["volume"]["AvailabilityZone"],
                    TagSpecifications=self.tag_spec("subnet"),
                )["Subnet"]["SubnetId"],
            )
            igw = self.effect(
                "igw",
                lambda: self.ec2.create_internet_gateway(
                    TagSpecifications=self.tag_spec("internet-gateway")
                )["InternetGateway"]["InternetGatewayId"],
            )
            self.effect(
                "igw_attach",
                lambda: (
                    self.ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
                    and True
                ),
            )
            route = self.effect(
                "route",
                lambda: self.ec2.create_route_table(
                    VpcId=vpc, TagSpecifications=self.tag_spec("route-table")
                )["RouteTable"]["RouteTableId"],
            )
            self.effect(
                "route_default",
                lambda: self.ec2.create_route(
                    RouteTableId=route, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw
                )["Return"],
            )
            self.effect(
                "route_association",
                lambda: self.ec2.associate_route_table(
                    RouteTableId=route, SubnetId=subnet
                )["AssociationId"],
            )
        sg = self.effect(
            "sg",
            lambda: self.ec2.create_security_group(
                GroupName=self.name,
                Description="Cold-restored Sova; SSM HTTPS only",
                VpcId=vpc,
                TagSpecifications=self.tag_spec("security-group"),
            )["GroupId"],
        )

        def egress():
            self.ec2.revoke_security_group_egress(
                GroupId=sg,
                IpPermissions=[
                    {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                ],
            )
            self.ec2.authorize_security_group_egress(
                GroupId=sg,
                IpPermissions=[
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ],
            )
            return True

        self.effect("https_only", egress)
        self.effect(
            "role",
            lambda: self.iam.create_role(
                RoleName=self.name,
                AssumeRolePolicyDocument=json.dumps(
                    self.definition["inventory"]["iam_role"]["AssumeRolePolicyDocument"]
                ),
                Tags=self.tags,
            )["Role"]["Arn"],
        )
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject"],
                    "Resource": "arn:aws:s3:::" + self.bucket + "/source/*",
                },
                {
                    "Effect": "Allow",
                    "Action": ["secretsmanager:GetSecretValue"],
                    "Resource": secret,
                },
                {
                    "Effect": "Allow",
                    "Action": ["ecr:GetAuthorizationToken"],
                    "Resource": "*",
                },
                {
                    "Effect": "Allow",
                    "Action": [
                        "ecr:BatchCheckLayerAvailability",
                        "ecr:BatchGetImage",
                        "ecr:GetDownloadUrlForLayer",
                    ],
                    "Resource": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{self.name}",
                },
            ],
        }
        self.effect(
            "role_policy",
            lambda: (
                self.iam.put_role_policy(
                    RoleName=self.name,
                    PolicyName="cold-artifacts",
                    PolicyDocument=json.dumps(policy),
                )
                and True
            ),
        )
        self.effect(
            "role_ssm",
            lambda: (
                self.iam.attach_role_policy(
                    RoleName=self.name,
                    PolicyArn="arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
                )
                and True
            ),
        )
        self.effect(
            "profile",
            lambda: self.iam.create_instance_profile(
                InstanceProfileName=self.name, Tags=self.tags
            )["InstanceProfile"]["Arn"],
        )
        self.effect(
            "profile_role",
            lambda: (
                self.iam.add_role_to_instance_profile(
                    InstanceProfileName=self.name, RoleName=self.name
                )
                and True
            ),
        )
        return subnet, sg

    def launch(self, *, application_only=False):
        if application_only and self.state["mode"] != "recovery":
            raise Refused("Application-only scope is reserved for primary recovery")
        with exclusive(ROOT / ".local-notes/environment/state"):
            if self.state["phase"] == "READY":
                raise Refused("Restore already completed")
            if self.state.get("application_only", application_only) != application_only:
                raise Refused("An existing restoration cannot change scope")
            self.state["application_only"] = application_only
            self.save()
            self.archive.verify()
            ami = self.restore_disk()
            self.restore_objects()
            secret = self.restore_secret()
            self.restore_images()
            subnet, sg = self.network_and_role(secret)
            time.sleep(20)  # Bounded IAM propagation, not a retry of an unknown write.

            def instance():
                self.ec2.get_waiter("image_available").wait(
                    ImageIds=[ami], WaiterConfig={"Delay": 5, "MaxAttempts": 60}
                )
                result = self.ec2.run_instances(
                    ImageId=ami,
                    InstanceType="t4g.small",
                    MinCount=1,
                    MaxCount=1,
                    ClientToken=self.state["id"],
                    IamInstanceProfile={"Name": self.name},
                    NetworkInterfaces=[
                        {
                            "DeviceIndex": 0,
                            "SubnetId": subnet,
                            "Groups": [sg],
                            "AssociatePublicIpAddress": True,
                        }
                    ],
                    MetadataOptions={
                        "HttpTokens": "required",
                        "HttpPutResponseHopLimit": 1,
                    },
                    CreditSpecification={"CpuCredits": "standard"},
                    InstanceInitiatedShutdownBehavior="stop",
                    TagSpecifications=self.tag_spec("instance")
                    + self.tag_spec("volume"),
                )
                return result["Instances"][0]["InstanceId"]

            instance_id = self.effect("instance", instance)
            self.state.update(phase="RUNNING_TRIAL", instance=instance_id)
            self.save()
            try:
                self.verify_guest(instance_id)
                self.verify_application(instance_id)
            finally:
                self.ec2.stop_instances(InstanceIds=[instance_id])
                self.ec2.get_waiter("instance_stopped").wait(
                    InstanceIds=[instance_id],
                    WaiterConfig={"Delay": 5, "MaxAttempts": 60},
                )
            if not application_only:
                from cold_extras import verify_cloud_extras

                verify_cloud_extras(self)
            self.state.update(
                phase="READY",
                ready_at=datetime.now(UTC).isoformat(),
                original_changed=False,
                isolated_restore_verified=True,
                application_renewal_complete=True,
            )
            self.save()
            print(
                json.dumps(
                    {
                        "restored": True,
                        "isolated": True,
                        "instance_stopped": True,
                        "source_data_verified": True,
                    }
                ),
                flush=True,
            )

    def verify_application(self, instance):
        """Renew only the restored copy, then exercise certificate-verified HTTP."""
        from environment_lifecycle import read_private
        from renew_source import script

        active = read_private(ROOT / ".local-notes/environment/state/active.json")
        inputs = self.root / "renewed-inputs"
        expires = datetime.now(UTC) + timedelta(hours=1)

        def prepare():
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "infra/personal-journey/reissue_canary_certificates.py"),
                    "--inputs",
                    active["inputs"],
                    "--output",
                    str(inputs),
                    "--renew-until",
                    expires.isoformat(),
                ],
                capture_output=True,
                timeout=45,
            )
            if result.returncode:
                raise Refused("Restored application PKI preparation failed")
            return {"inputs": str(inputs), "expires_at": expires.isoformat()}

        prepared = self.effect("application_inputs", prepare)
        expires = datetime.fromisoformat(prepared["expires_at"])
        inputs = Path(prepared["inputs"])
        if datetime.now(UTC) >= expires:
            raise Refused("Application restore verification window expired")
        token = hashlib.sha256(
            (self.state["id"] + "-application-renewal").encode()
        ).hexdigest()
        version = self.effect(
            "application_secret_version",
            lambda: self.sm.put_secret_value(
                SecretId=self.secret_name,
                SecretString=(inputs / "source-secret.json").read_text(),
                ClientRequestToken=token,
            )["VersionId"],
        )
        command = script(version, expires, secret_name=self.secret_name)
        # The same fixed application health probe as source-workload.sh; no bypass.
        probe = """import http.client,json,socket,ssl
from pathlib import Path
c=json.loads(Path('/run/sova/config.json').read_text())
host=c['side']+'-app.'+c['run_id']+'.sova.invalid'
context=ssl.create_default_context(cafile='/run/sova/ca.pem')
s=context.wrap_socket(socket.create_connection(('127.0.0.1',8080),timeout=5),server_hostname=host)
s.sendall(('GET /healthz HTTP/1.1\\r\\nHost: '+host+'\\r\\nConnection: close\\r\\n\\r\\n').encode())
r=http.client.HTTPResponse(s);r.begin()
assert r.status==200 and r.getheader('x-sova-deployment')==c['deployment_digest']
assert json.loads(r.read(2049))=={'application_id':c['application_id'],'side':c['side']}
print('restored_application_TLS_HTTP_200')
r.close();s.close()
"""
        import base64

        encoded = base64.b64encode(probe.encode()).decode()
        command += (
            "\nfor attempt in {1..20}; do if nerdctl --namespace sova-b0be270e62 exec orders-app python -c \"import base64;exec(base64.b64decode('"
            + encoded
            + "'))\"; then exit 0; fi; sleep 1; done; exit 1\n"
        )
        ssm = client(self.s, "ssm")
        cid = self.effect(
            "application_verify_command",
            lambda: ssm.send_command(
                InstanceIds=[instance],
                DocumentName="AWS-RunShellScript",
                Comment="Verify actual isolated cold-restored application with renewed TLS",
                Parameters={"commands": [command], "executionTimeout": ["160"]},
            )["Command"]["CommandId"],
        )
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                result = ssm.get_command_invocation(CommandId=cid, InstanceId=instance)
            except ssm.exceptions.InvocationDoesNotExist:
                time.sleep(2)
                continue
            if result["Status"] not in ("Pending", "InProgress", "Delayed"):
                break
            time.sleep(2)
        else:
            raise Refused("Restored application command did not settle")
        if result[
            "Status"
        ] != "Success" or "restored_application_TLS_HTTP_200" not in result.get(
            "StandardOutputContent", ""
        ):
            atomic_json(self.root / "application-failure.json", result)
            raise Refused("Restored application TLS or HTTP verification failed")
        self.state["application"] = {
            "TLS_verified": True,
            "HTTP_status": 200,
            "deployment_digest_verified": True,
            "database_rows_preserved": True,
            "command": cid,
            "expires_at": expires.isoformat(),
            "at": datetime.now(UTC).isoformat(),
        }
        self.save()

    def verify_guest(self, instance):
        ssm = client(self.s, "ssm")
        until = time.monotonic() + 300
        while time.monotonic() < until:
            rows = ssm.describe_instance_information(
                Filters=[{"Key": "InstanceIds", "Values": [instance]}]
            )["InstanceInformationList"]
            if rows and rows[0]["PingStatus"] == "Online":
                break
            time.sleep(3)
        else:
            raise Refused("Restored guest did not become SSM Online")
        script = r"""set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin
test "$(cat /var/lib/sova-journey/run-id)" = b0be270e62
systemctl is-active --quiet containerd
ns=sova-b0be270e62
if ! nerdctl --namespace "$ns" exec orders-db pg_isready -U postgres -d source_orders >/dev/null 2>&1; then nerdctl --namespace "$ns" start orders-db >/dev/null; fi
for i in {1..30}; do if nerdctl --namespace "$ns" exec orders-db pg_isready -U postgres -d source_orders >/dev/null 2>&1; then break; fi; sleep 1; done
nerdctl --namespace "$ns" exec orders-db psql -XAt -U postgres -d source_orders -c "SELECT system_identifier FROM pg_control_system(); SELECT (SELECT count(*) FROM orders),(SELECT count(*) FROM work_items),(SELECT count(*) FROM idempotency_results); SELECT sequencename,last_value FROM pg_sequences WHERE schemaname='public' ORDER BY 1;"
"""

        def execute():
            result = ssm.send_command(
                InstanceIds=[instance],
                DocumentName="AWS-RunShellScript",
                Comment="Isolated cold-restored Sova disk read verification",
                Parameters={"commands": [script], "executionTimeout": ["90"]},
            )
            return result["Command"]["CommandId"]

        command = self.effect("verify_guest_command", execute)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            try:
                result = ssm.get_command_invocation(
                    CommandId=command, InstanceId=instance
                )
            except ssm.exceptions.InvocationDoesNotExist:
                time.sleep(2)
                continue
            if result["Status"] not in ("Pending", "Delayed", "InProgress"):
                break
            time.sleep(2)
        else:
            raise Refused("Guest verification command did not settle")
        if result[
            "Status"
        ] != "Success" or "7709720208587968539\n1|1|1\n" not in result.get(
            "StandardOutputContent", ""
        ):
            atomic_json(self.root / "guest-failure.json", result)
            raise Refused("Restored DB identity or content failed")
        self.state["guest"] = {
            "db_system_id": "7709720208587968539",
            "counts": [1, 1, 1],
            "output_sha256": hashlib.sha256(
                result["StandardOutputContent"].encode()
            ).hexdigest(),
            "command": command,
            "verified_at": datetime.now(UTC).isoformat(),
        }
        self.save()


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--mode", choices=["trial", "recovery"], default="trial")
    p.add_argument("--reconcile-pending-upload", action="store_true")
    p.add_argument("--reconcile-disk-verification", action="store_true")
    p.add_argument("--reconcile-uploaded-object", action="store_true")
    p.add_argument("--reconcile-absent-object", action="store_true")
    p.add_argument("--reuse-original-network-after-vpc-limit", action="store_true")
    a = p.parse_args()
    os.umask(0o077)
    try:
        operation = Restore(a.archive, a.mode)
        if a.reconcile_pending_upload:
            operation.reconcile_pending_disk_upload()
        if a.reconcile_disk_verification:
            operation.reconcile_disk_verification()
        if a.reconcile_uploaded_object:
            operation.reconcile_uploaded_object()
        if a.reconcile_absent_object:
            operation.reconcile_uploaded_object(allow_absent=True)
        if a.reuse_original_network_after_vpc_limit:
            operation.reconcile_vpc_limit_with_original_network()
        operation.launch()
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
                    "restored": False,
                    "error_type": type(error).__name__,
                    "original_deletion_requested": False,
                }
            ),
            flush=True,
        )
        raise SystemExit(1) from None
