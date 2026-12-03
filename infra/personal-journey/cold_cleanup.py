"""Delete only recovery-proven personal Sova resources, never local VM or Git.

Secrets use a 30-day recovery window, not irreversible force deletion.
No Object Lock bypass is used. Changed inventories stop original deletion.
"""

from datetime import UTC, datetime
import hashlib
import json
import subprocess
from pathlib import Path

from botocore.exceptions import ClientError

from cold_backup import (
    ACCOUNT,
    BUCKET,
    INSTANCE,
    REPO,
    ROOT,
    RUN,
    SECRET,
    client,
    image_identity,
    session,
    tags,
    versions,
)
from cold_extras import AUDIT_BUCKET, PROBES, extract_extras
from cold_storage import Archive, PRIMARY_DELETE_STEPS, RETAINABLE_LEGACY_GROUPS
from environment_lifecycle import (
    Refused,
    atomic_json,
    exclusive,
    private_directory,
    read_private,
)


class Cleanup:
    def __init__(self, root, mode):
        self.archive = Archive(root)
        self.archive.initialize()
        if mode not in ("trial", "original"):
            raise Refused("Exact cleanup scope required")
        self.mode = mode
        directory = private_directory(self.archive.root / "cleanup")
        self.path = directory / (mode + ".json")
        self.state = (
            read_private(self.path)
            if self.path.exists()
            else {
                "version": 1,
                "archive_id": self.archive.state["archive_id"],
                "steps": {},
            }
        )
        if self.state["archive_id"] != self.archive.state["archive_id"]:
            raise Refused("Cleanup archive mismatch")
        self.s = session()
        self.ec2 = client(self.s, "ec2")
        self.s3 = client(self.s, "s3")
        self.sm = client(self.s, "secretsmanager")
        self.ecr = client(self.s, "ecr")
        self.iam = client(self.s, "iam")
        self.definition = json.loads(self.archive.read("aws-definition"))

    def save(self):
        atomic_json(self.path, self.state)

    def confirmed(self, name):
        return self.state["steps"].get(name, {}).get("state") == "CONFIRMED"

    def effect(self, name, operation):
        old = self.state["steps"].get(name)
        if old:
            if old["state"] != "CONFIRMED":
                raise Refused("Unsettled cleanup effect: " + name)
            return
        self.state["steps"][name] = {
            "state": "IN_FLIGHT",
            "at": datetime.now(UTC).isoformat(),
        }
        self.save()
        operation()
        self.state["steps"][name]["state"] = "CONFIRMED"
        self.save()

    def bucket(self, name):
        # Caller has checked exact bucket ownership before reaching this helper.
        for page in self.s3.get_paginator("list_object_versions").paginate(Bucket=name):
            batch = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for key in ("Versions", "DeleteMarkers")
                for v in page.get(key, [])
            ]
            if batch:
                result = self.s3.delete_objects(
                    Bucket=name, Delete={"Objects": batch, "Quiet": True}
                )
                if result.get("Errors"):
                    raise Refused("Object retention or deletion failure; never bypass")
        remaining = self.s3.list_object_versions(Bucket=name, MaxKeys=1)
        if remaining.get("Versions") or remaining.get("DeleteMarkers"):
            raise Refused("Bucket still contains versions")
        self.s3.delete_bucket(Bucket=name)
        try:
            self.s3.head_bucket(Bucket=name)
        except ClientError as error:
            if error.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
                return
            raise
        raise Refused("Bucket deletion was not observed")

    def role(self, name):
        for p in self.iam.list_instance_profiles_for_role(RoleName=name)[
            "InstanceProfiles"
        ]:
            self.iam.remove_role_from_instance_profile(
                InstanceProfileName=p["InstanceProfileName"], RoleName=name
            )
            self.iam.delete_instance_profile(
                InstanceProfileName=p["InstanceProfileName"]
            )
        for p in self.iam.list_attached_role_policies(RoleName=name)[
            "AttachedPolicies"
        ]:
            self.iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        for p in self.iam.list_role_policies(RoleName=name)["PolicyNames"]:
            self.iam.delete_role_policy(RoleName=name, PolicyName=p)
        self.iam.delete_role(RoleName=name)

    def secret(self, name):
        metadata = self.sm.describe_secret(SecretId=name)
        if not metadata.get("DeletedDate"):
            self.sm.delete_secret(SecretId=name, RecoveryWindowInDays=30)
        if not self.sm.describe_secret(SecretId=name).get("DeletedDate"):
            raise Refused("Secret deletion scheduling not confirmed")

    def network(self, vpc):
        current = self.ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]
        if self.mode == "original":
            if (
                vpc != self.definition["instance"]["VpcId"]
                or tags(current.get("Tags", [])).get("RunId") != RUN
            ):
                raise Refused("Original VPC scope changed")
            allowed = {
                name: {row[field] for row in self.definition["inventory"][name]}
                for name, field in (
                    ("Subnets", "SubnetId"),
                    ("SecurityGroups", "GroupId"),
                    ("RouteTables", "RouteTableId"),
                    ("InternetGateways", "InternetGatewayId"),
                )
            }
            for key, method, field in (
                ("Subnets", "describe_subnets", "SubnetId"),
                ("SecurityGroups", "describe_security_groups", "GroupId"),
                ("RouteTables", "describe_route_tables", "RouteTableId"),
            ):
                if any(
                    row[field] not in allowed[key]
                    and not (key == "SecurityGroups" and row["GroupName"] == "default")
                    and not (
                        key == "RouteTables"
                        and any(a.get("Main") for a in row.get("Associations", []))
                    )
                    for row in getattr(self.ec2, method)(
                        Filters=[{"Name": "vpc-id", "Values": [vpc]}]
                    )[key]
                ):
                    raise Refused("Unarchived resources exist in original VPC")
        else:
            trial = read_private(self.archive.root / "trial/journal.json")
            if tags(current.get("Tags", [])).get("ColdRestore") != trial["id"]:
                raise Refused("Trial VPC scope changed")
        if self.ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}]
        )["NetworkInterfaces"]:
            raise Refused(
                "VPC still has attached resources; do not delete unrelated dependencies"
            )
        for row in self.ec2.describe_route_tables(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}]
        )["RouteTables"]:
            if any(a.get("Main") for a in row.get("Associations", [])):
                continue
            for a in row.get("Associations", []):
                self.ec2.disassociate_route_table(
                    AssociationId=a["RouteTableAssociationId"]
                )
            self.ec2.delete_route_table(RouteTableId=row["RouteTableId"])
        for row in self.ec2.describe_internet_gateways(
            Filters=[{"Name": "attachment.vpc-id", "Values": [vpc]}]
        )["InternetGateways"]:
            self.ec2.detach_internet_gateway(
                InternetGatewayId=row["InternetGatewayId"], VpcId=vpc
            )
            self.ec2.delete_internet_gateway(InternetGatewayId=row["InternetGatewayId"])
        for row in self.ec2.describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}]
        )["Subnets"]:
            self.ec2.delete_subnet(SubnetId=row["SubnetId"])
        for row in self.ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}]
        )["SecurityGroups"]:
            if row["GroupName"] != "default":
                self.ec2.delete_security_group(GroupId=row["GroupId"])
        self.ec2.delete_vpc(VpcId=vpc)

    def terminate(self, instance):
        self.ec2.terminate_instances(InstanceIds=[instance])
        self.ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance], WaiterConfig={"Delay": 5, "MaxAttempts": 120}
        )

    def trial(self):
        trial = read_private(self.archive.root / "trial/journal.json")
        if trial["archive_id"] != self.archive.state["archive_id"]:
            raise Refused("Trial belongs to another archive")
        owned = self.ec2.describe_instances(
            Filters=[{"Name": "tag:ColdRestore", "Values": [trial["id"]]}]
        )["Reservations"]
        instances = [
            i
            for r in owned
            for i in r["Instances"]
            if i["State"]["Name"] != "terminated"
        ]
        for item in instances:
            if item["InstanceId"] != trial["steps"].get("instance", {}).get("result"):
                raise Refused("Unexpected trial instance")
            self.effect(
                "instance/" + item["InstanceId"],
                lambda item=item: self.terminate(item["InstanceId"]),
            )
        # Read the exact set with this operation's unguessable ownership tag.
        filters = [{"Name": "tag:ColdRestore", "Values": [trial["id"]]}]
        for v in self.ec2.describe_volumes(Filters=filters)["Volumes"]:
            if v["State"] != "available":
                raise Refused("Trial volume still attached")
            self.effect(
                "volume/" + v["VolumeId"],
                lambda v=v: self.ec2.delete_volume(VolumeId=v["VolumeId"]),
            )
        for image in self.ec2.describe_images(Owners=[ACCOUNT], Filters=filters)[
            "Images"
        ]:
            self.effect(
                "image/" + image["ImageId"],
                lambda image=image: self.ec2.deregister_image(ImageId=image["ImageId"]),
            )
        for snapshot in self.ec2.describe_snapshots(
            OwnerIds=[ACCOUNT], Filters=filters
        )["Snapshots"]:
            self.effect(
                "snapshot/" + snapshot["SnapshotId"],
                lambda snapshot=snapshot: self.ec2.delete_snapshot(
                    SnapshotId=snapshot["SnapshotId"]
                ),
            )
        for vpc in self.ec2.describe_vpcs(Filters=filters)["Vpcs"]:
            self.effect(
                "vpc/" + vpc["VpcId"], lambda vpc=vpc: self.network(vpc["VpcId"])
            )
        # A quota-constrained trial can borrow the original subnet, but its
        # tagged SG is always separate. Never delete the borrowed parent VPC.
        for group in self.ec2.describe_security_groups(Filters=filters)[
            "SecurityGroups"
        ]:
            if self.ec2.describe_network_interfaces(
                Filters=[{"Name": "group-id", "Values": [group["GroupId"]]}]
            )["NetworkInterfaces"]:
                raise Refused("Trial group remains attached")
            self.effect(
                "group/" + group["GroupId"],
                lambda group=group: self.ec2.delete_security_group(
                    GroupId=group["GroupId"]
                ),
            )
        for name in (
            trial["steps"].get("bucket", {}).get("result"),
            trial["steps"].get("extra_audit_bucket", {}).get("result"),
        ):
            if name and not self.confirmed("bucket/" + name):
                actual = tags(self.s3.get_bucket_tagging(Bucket=name)["TagSet"])
                if actual.get("ColdRestore") != trial["id"]:
                    raise Refused("Trial bucket identity changed")
                self.effect("bucket/" + name, lambda name=name: self.bucket(name))
        repository = trial["steps"].get("repository", {}).get("result")
        name = "sova-cold-trial-" + trial["id"][:12]
        if repository and not self.confirmed("repository"):
            current = self.ecr.describe_repositories(repositoryNames=[name])[
                "repositories"
            ][0]
            if (
                current["repositoryArn"] != repository
                or tags(
                    self.ecr.list_tags_for_resource(resourceArn=repository)["tags"]
                ).get("ColdRestore")
                != trial["id"]
            ):
                raise Refused("Trial registry ownership changed")
            self.effect(
                "repository",
                lambda: self.ecr.delete_repository(repositoryName=name, force=True),
            )
        for step, value in trial["steps"].items():
            if step == "secret" or step.startswith("extra_secret/"):
                arn = value["result"]["arn"] if step == "secret" else value["result"]
                current = self.sm.describe_secret(SecretId=arn)
                if tags(current["Tags"]).get("ColdRestore") != trial["id"]:
                    raise Refused("Trial secret ownership changed")
                self.effect("secret/" + arn, lambda arn=arn: self.secret(arn))
        if trial["steps"].get("role") and not self.confirmed("role"):
            current = self.iam.get_role(RoleName=name)["Role"]
            if tags(current["Tags"]).get("ColdRestore") != trial["id"]:
                raise Refused("Trial role ownership changed")
            self.effect("role", lambda: self.role(name))
        self.state["completed"] = True
        self.save()

    def verify_original_gate(self):
        if not self.archive.state.get("complete") or not self.archive.state.get(
            "earlier_resources_verified"
        ):
            raise Refused("All source and historical archives must be verified")
        trial = read_private(self.archive.root / "trial/journal.json")
        if trial.get("borrow_original_network"):
            receipt = read_private(self.archive.root / "cleanup/trial.json")
            if (
                receipt.get("archive_id") != self.archive.state["archive_id"]
                or receipt.get("completed") is not True
            ):
                raise Refused(
                    "Borrowed-network trial must be cleaned before original VPC deletion"
                )
        if (
            trial["archive_id"] != self.archive.state["archive_id"]
            or trial.get("phase") != "READY"
            or trial.get("isolated_restore_verified") is not True
            or not trial.get("earlier_resources_cloud_verified")
            or not trial.get("guest")
            or not trial.get("application", {}).get("TLS_verified")
            or trial["steps"].get("verify_disk", {}).get("result", {}).get("sha256")
            != self.archive.state["entries"]["source-root.raw"]["sha256"]
        ):
            raise Refused(
                "Independent disk, DB, object, image and Secret restore proof required"
            )
        self.archive.verify()
        active = read_private(ROOT / ".local-notes/environment/state/active.json")
        if active["state"] != "DOWN":
            raise Refused("Live maintenance or product work prevents deletion")
        counts = subprocess.run(
            [
                "limactl",
                "shell",
                "--workdir=/",
                "sova-rke2-target",
                "--",
                "sudo",
                "-n",
                "/var/lib/rancher/rke2/bin/kubectl",
                "--kubeconfig",
                "/etc/rancher/rke2/rke2.yaml",
                "--request-timeout=15s",
                "-n",
                "sj-b0be270e62",
                "exec",
                "deployment/orders-db",
                "--",
                "psql",
                "-XAt",
                "-U",
                "postgres",
                "-d",
                "sj_control_b0be270e62",
                "-c",
                "SELECT (SELECT count(*) FROM sova_control.plans),(SELECT count(*) FROM sova_control.operations),(SELECT count(*) FROM sova_control.effects)",
            ],
            capture_output=True,
            timeout=45,
        )
        if counts.returncode or counts.stdout.strip() != b"0|0|0":
            raise Refused(
                "Native plans or effects prevent uncoordinated source deletion"
            )

        item = self.ec2.describe_instances(InstanceIds=[INSTANCE])["Reservations"][0][
            "Instances"
        ][0]
        if item["State"]["Name"] != "stopped" or tags(item["Tags"]).get("RunId") != RUN:
            raise Refused("Original source no longer idle and owned")
        archived_instance = self.definition["instance"]
        if str(item["LaunchTime"]) != archived_instance["LaunchTime"] or item.get(
            "StateTransitionReason"
        ) != archived_instance.get("StateTransitionReason"):
            raise Refused("Original source restarted after its disk backup")

        if json.dumps(
            item["BlockDeviceMappings"], default=str, sort_keys=True
        ) != json.dumps(
            self.definition["instance"]["BlockDeviceMappings"], sort_keys=True
        ):
            raise Refused("Original disk attachment changed")
        if json.dumps(versions(self.s3), default=str, sort_keys=True) != json.dumps(
            self.definition["s3_versions"], sort_keys=True
        ):
            raise Refused("Original object inventory changed")
        if image_identity(
            self.ecr.describe_images(repositoryName=REPO)["imageDetails"]
        ) != image_identity(self.definition["ecr"]):
            raise Refused("Original images or tags changed")
        if (
            self.sm.describe_secret(SecretId=SECRET)["VersionIdsToStages"]
            != self.definition["secret"]["VersionIdsToStages"]
        ):
            raise Refused("Original credentials changed")
        for bucket in (BUCKET, AUDIT_BUCKET):
            if self.s3.list_multipart_uploads(Bucket=bucket).get("Uploads"):
                raise Refused(
                    "Uncommitted S3 uploads exist; archive scope must be reconciled"
                )
        extras = json.loads(extract_extras(self.archive)["definitions.json"])
        current = versions(self.s3, AUDIT_BUCKET)
        archived = sorted(
            [
                {"type": kind, **row}
                for page in extras["objects"]
                for kind in ("Versions", "DeleteMarkers")
                for row in page.get(kind, [])
            ],
            key=lambda x: (x["Key"], x["VersionId"], x["type"]),
        )
        if json.dumps(current, default=str, sort_keys=True) != json.dumps(
            archived, sort_keys=True
        ):
            raise Refused("Historical audit records changed after backup")
        for name, saved in extras["roles"].items():
            current = self.iam.get_role(RoleName=name)["Role"]
            if (
                current["RoleId"] != saved["role"]["RoleId"]
                or current["AssumeRolePolicyDocument"]
                != saved["role"]["AssumeRolePolicyDocument"]
            ):
                raise Refused("IAM role identity or trust changed after backup")
            names = self.iam.list_role_policies(RoleName=name)["PolicyNames"]
            policies = {
                n: self.iam.get_role_policy(RoleName=name, PolicyName=n)[
                    "PolicyDocument"
                ]
                for n in names
            }
            if policies != saved["inline"]:
                raise Refused("IAM role permissions changed after backup")
            current_attached = {
                v["PolicyArn"]
                for v in self.iam.list_attached_role_policies(RoleName=name)[
                    "AttachedPolicies"
                ]
            }
            if current_attached != {v["PolicyArn"] for v in saved["attached"]}:
                raise Refused("IAM role managed policies changed after backup")
        for secret in extras["secrets"]:
            if secret["Name"] in PROBES:
                current = self.sm.describe_secret(SecretId=secret["Name"])
                if (
                    current["ARN"] != secret["ARN"]
                    or current["VersionIdsToStages"] != secret["SecretVersionsToStages"]
                ):
                    raise Refused("Historical probe Secret changed")
        return trial

    def original(self):
        if not self.state.get("gate_verified_at"):
            self.verify_original_gate()
            self.state["gate_verified_at"] = datetime.now(UTC).isoformat()
            self.state["archive_index_sha256"] = self.archive.state["entries"][
                "archive-index"
            ]["sha256"]
            self.save()
        elif (
            self.state.get("archive_index_sha256")
            != self.archive.state["entries"]["archive-index"]["sha256"]
        ):
            raise Refused("Cleanup source archive was changed")
        original = self.definition["instance"]
        self.effect("instance", lambda: self.terminate(INSTANCE))
        volume = self.definition["volume"]["VolumeId"]
        if not self.confirmed("volume"):
            self.ec2.get_waiter("volume_available").wait(
                VolumeIds=[volume], WaiterConfig={"Delay": 5, "MaxAttempts": 60}
            )
            self.effect("volume", lambda: self.ec2.delete_volume(VolumeId=volume))
        self.effect("s3", lambda: self.bucket(BUCKET))
        self.effect(
            "ecr", lambda: self.ecr.delete_repository(repositoryName=REPO, force=True)
        )
        self.effect("secret", lambda: self.secret(SECRET))
        role = self.definition["inventory"]["iam_role"]["RoleName"]
        self.effect("role", lambda: self.role(role))
        self.effect("network", lambda: self.network(original["VpcId"]))
        snapshot = self.archive.state["source_snapshot"]
        if not self.confirmed("export_snapshot"):
            current = self.ec2.describe_snapshots(
                SnapshotIds=[snapshot], OwnerIds=[ACCOUNT]
            )["Snapshots"][0]
            if (
                tags(current["Tags"]).get("ColdArchive")
                != self.archive.state["archive_id"]
            ):
                raise Refused("Export snapshot identity differs")
            self.effect(
                "export_snapshot", lambda: self.ec2.delete_snapshot(SnapshotId=snapshot)
            )
        extras = extract_extras(self.archive)
        definitions = json.loads(extras["definitions.json"])
        # Historical audit entries have expired retention. Never use bypass.
        self.effect("historical_audit", lambda: self.bucket(AUDIT_BUCKET))
        for name in PROBES:
            if name not in {r["Name"] for r in definitions["secrets"]}:
                raise Refused("Unarchived historical Secret")
            self.effect(
                "historical_secret/" + name, lambda name=name: self.secret(name)
            )
        for name, definition in definitions["roles"].items():
            if name == role or self.confirmed("historical_role/" + name):
                continue
            current = self.iam.get_role(RoleName=name)["Role"]
            if current["RoleId"] != definition["role"]["RoleId"]:
                raise Refused("Historical role replaced")
            self.effect("historical_role/" + name, lambda name=name: self.role(name))
        ecs = client(self.s, "ecs")
        for arn in definitions.get("task_definitions", {}):

            def task(arn=arn):
                current = ecs.describe_task_definition(taskDefinition=arn)[
                    "taskDefinition"
                ]
                if current["status"] == "ACTIVE":
                    ecs.deregister_task_definition(taskDefinition=arn)
                result = ecs.delete_task_definitions(taskDefinitions=[arn])
                if result.get("failures"):
                    raise Refused("ECS task definition deletion was not accepted")

            self.effect("task/" + arn, task)
        for group_id in ("sg-07c54888e1ac07772", "sg-0f4e20f6f95e1eba0"):
            if self.confirmed("historical_sg/" + group_id):
                continue
            saved = definitions["residuals"][group_id]
            current = self.ec2.describe_security_groups(GroupIds=[group_id])[
                "SecurityGroups"
            ][0]
            if (
                current["GroupName"] != saved["GroupName"]
                or current["VpcId"] != saved["VpcId"]
                or tags(current["Tags"]).get("sova-preview")
                != tags(saved["Tags"]).get("sova-preview")
                or self.ec2.describe_network_interfaces(
                    Filters=[{"Name": "group-id", "Values": [group_id]}]
                )["NetworkInterfaces"]
            ):
                raise Refused(
                    "Historical Sova probe security group is in use or changed"
                )
            self.effect(
                "historical_sg/" + group_id,
                lambda group_id=group_id: self.ec2.delete_security_group(
                    GroupId=group_id
                ),
            )
        self.finish_original([])

    def finish_original(self, retained):
        self.state.update(
            completed=True,
            completed_at=datetime.now(UTC).isoformat(),
            secrets_pending_recoverable_deletion=True,
            retained_legacy_security_groups=retained,
        )
        self.save()
        self.archive.state.update(
            cloud_deleted=not bool(retained),
            primary_resources_deleted=True,
            retained_legacy_security_groups=retained,
            deletion_receipt_sha256=hashlib.sha256(self.path.read_bytes()).hexdigest(),
        )
        self.archive.save()

    def retain_legacy_groups(self):
        if self.mode != "original":
            raise Refused(
                "Legacy retention is only an explicit original cleanup decision"
            )
        if not all(self.confirmed(k) for k in PRIMARY_DELETE_STEPS):
            raise Refused("Primary cleanup must be confirmed before legacy retention")
        required = set(PRIMARY_DELETE_STEPS) | {"historical_audit"}
        definitions = json.loads(extract_extras(self.archive)["definitions.json"])
        required.update("historical_secret/" + name for name in PROBES)
        role = self.definition["inventory"]["iam_role"]["RoleName"]
        required.update(
            "historical_role/" + name for name in definitions["roles"] if name != role
        )
        required.update("task/" + arn for arn in definitions["task_definitions"])
        if not all(self.confirmed(k) for k in required):
            raise Refused(
                "All other cleanup steps must be confirmed before a scoped retention decision"
            )
        allowed = {"historical_sg/" + g for g in RETAINABLE_LEGACY_GROUPS}
        if any(
            v["state"] != "CONFIRMED" and k not in allowed
            for k, v in self.state["steps"].items()
        ):
            raise Refused(
                "Another unresolved effect cannot be reclassified as retained"
            )
        for group_id in RETAINABLE_LEGACY_GROUPS:
            actual = self.ec2.describe_security_groups(GroupIds=[group_id])[
                "SecurityGroups"
            ][0]
            saved = definitions["residuals"][group_id]
            if (
                actual["OwnerId"] != ACCOUNT
                or actual["GroupName"] != saved["GroupName"]
                or actual["VpcId"] != saved["VpcId"]
                or tags(actual["Tags"]).get("sova-preview")
                != tags(saved["Tags"]).get("sova-preview")
                or self.ec2.describe_network_interfaces(
                    Filters=[{"Name": "group-id", "Values": [group_id]}]
                )["NetworkInterfaces"]
            ):
                raise Refused("Retained legacy group identity changed or is in use")
        for group_id in RETAINABLE_LEGACY_GROUPS:
            key = "historical_sg/" + group_id
            previous = self.state["steps"].get(key)
            if previous:
                self.state.setdefault("reconciliations", []).append(
                    {
                        "operation": key,
                        "previous": previous,
                        "reason": "explicit user retention; group still exists; no deletion replayed",
                        "at": datetime.now(UTC).isoformat(),
                    }
                )
            self.state["steps"][key] = {
                "state": "RETAINED",
                "at": datetime.now(UTC).isoformat(),
            }
        self.state["retention_decision"] = (
            "user_confirmed_preserve_shared_rules_and_two_groups"
        )
        self.finish_original(list(RETAINABLE_LEGACY_GROUPS))

    def run(self, *, retain_legacy_groups=False):
        with exclusive(ROOT / ".local-notes/environment/state"):
            if self.state.get("completed"):
                print(
                    json.dumps(
                        {
                            "scope": self.mode,
                            "cleanup_already_completed": True,
                            "retained_legacy_security_groups": self.state.get(
                                "retained_legacy_security_groups", []
                            ),
                        }
                    ),
                    flush=True,
                )
                return
            if retain_legacy_groups:
                self.retain_legacy_groups()
            elif self.mode == "trial":
                self.trial()
            else:
                self.original()
        print(
            json.dumps(
                {
                    "scope": self.mode,
                    "cleanup_completed": True,
                    "local_VM_or_code_deleted": False,
                    "retained_legacy_security_groups": self.state.get(
                        "retained_legacy_security_groups", []
                    ),
                }
            ),
            flush=True,
        )


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", required=True)
    p.add_argument("--mode", choices=["trial", "original"], required=True)
    a = p.parse_args()
    try:
        Cleanup(a.archive, a.mode).run()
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
                {"cleanup_completed": False, "error_type": type(error).__name__}
            ),
            flush=True,
        )
        raise SystemExit(1) from None
