"""Short-lived, single-purpose IAM clients for a run-owned recovery queue."""

from contextlib import contextmanager
from uuid import uuid4

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from aws_direct_trial import REGION, SDK, TAG, wait_for
from sova.domain.contracts import ContractError, canonical_json


@contextmanager
def recovery_queue_roles(peer, registration, operator, record, *, observe_ec2=False):
    names = {
        registration.publisher_principal_arn: ("publisher", ["sqs:SendMessage"]),
        registration.consumer_principal_arn: (
            "consumer", ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"],
        ),
    }
    identity = peer.iam
    sts = peer.session.client("sts", config=SDK)
    tags = [{"Key": TAG, "Value": peer.run_id}]
    created = {}
    policy_name = "QueueOnly"
    role_path = "/sova-recovery/"
    record["sqs_roles_cleanup_verified"] = False

    def lookup(name):
        try:
            return identity.get_role(RoleName=name)["Role"]
        except identity.exceptions.NoSuchEntityException:
            return None

    def assume(arn, role_kind, external_id, role_id):
        try:
            session = sts.assume_role(RoleArn=arn, RoleSessionName=f"recovery-{role_kind}", DurationSeconds=900,
                                      ExternalId=external_id)
        except ClientError as error:
            if error.response["Error"]["Code"] == "AccessDenied":
                return None
            raise
        if session["AssumedRoleUser"]["AssumedRoleId"] != f"{role_id}:recovery-{role_kind}":
            raise ContractError("Assumed wrong recovery queue role")
        credentials = session["Credentials"]
        return boto3.Session(region_name=REGION, aws_access_key_id=credentials["AccessKeyId"],
                             aws_secret_access_key=credentials["SecretAccessKey"],
                             aws_session_token=credentials["SessionToken"]).client(
                                 "sqs", config=SDK.merge(Config(read_timeout=25)), verify=True)

    clients = {}
    try:
        for arn, (role_kind, actions) in names.items():
            role_name = arn.rsplit("/", 1)[1]
            if lookup(role_name) is not None:
                raise ContractError("Run-owned IAM role name is already in use")
            external_id = uuid4().hex
            role = identity.create_role(
                Path=role_path, RoleName=role_name, MaxSessionDuration=3600, Tags=tags,
                AssumeRolePolicyDocument=canonical_json({
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Principal": {"AWS": operator},
                                   "Action": "sts:AssumeRole",
                                   "Condition": {"StringEquals": {"sts:ExternalId": external_id}}}],
                }),
            )["Role"]
            created[role_name] = role["RoleId"]
            if role["Arn"] != arn:
                raise ContractError("IAM returned an unregistered role")
            statements = [
                {"Effect": "Allow", "Action": "sqs:GetQueueAttributes",
                 "Resource": [registration.queue_arn, registration.dead_letter_arn]},
                {"Effect": "Allow", "Action": actions, "Resource": registration.queue_arn},
            ]
            if observe_ec2 and role_kind == "consumer":
                statements.append({"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*",
                                   "Condition": {"StringEquals": {"aws:RequestedRegion": REGION}}})
            identity.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=canonical_json({
                "Version": "2012-10-17", "Statement": statements,
            }))
            clients[role_kind] = wait_for(
                lambda: assume(arn, role_kind, external_id, role["RoleId"]), bool, seconds=75,
            )
        record["sqs_roles_isolated"] = True
        yield clients
    finally:
        for role_name, role_id in created.items():
            role = lookup(role_name)
            if role is not None:
                role_tags = identity.list_role_tags(RoleName=role_name)["Tags"]
                if role["RoleId"] != role_id or role["Path"] != role_path or role_tags != tags:
                    raise ContractError("Refusing to delete IAM role without exact trial identity")
                try:
                    identity.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
                except identity.exceptions.NoSuchEntityException:
                    pass
                identity.delete_role(RoleName=role_name)
        wait_for(lambda: [lookup(name) for name in created], lambda roles: not any(roles), seconds=90)
        record["sqs_roles_cleanup_verified"] = True
