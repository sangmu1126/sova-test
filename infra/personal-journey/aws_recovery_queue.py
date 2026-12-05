"""Create and remove only the personal recovery trial's two standard SQS queues."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
import re

from aws_direct_trial import ACCOUNT, REGION, SDK, TAG, wait_for
from botocore.config import Config
from botocore.exceptions import ClientError

from sova.adapters.sqs_operations import SQSOperationTransport, SQSQueueRegistration
from sova.domain.contracts import ContractError, canonical_json


@contextmanager
def recovery_queue(peer, record):
    identity = peer.session.client("sts", config=SDK).get_caller_identity()
    principal = identity["Arn"]
    if identity["Account"] != ACCOUNT or not re.fullmatch(
        rf"arn:aws:iam::{ACCOUNT}:user/[A-Za-z0-9+=,.@_/-]+", principal,
    ):
        raise ContractError("Use the registered personal test principal")
    now = datetime.now(UTC)
    name = f"sova-pg-recovery-{peer.run_id}"
    registration = SQSQueueRegistration(
        ACCOUNT, REGION, name, name + "-dead", principal, principal,
        ("personal",), now, now + timedelta(minutes=30), max_receives=20,
    )
    client = peer.session.client("sqs", config=SDK.merge(Config(read_timeout=25)), verify=True)
    owned = {registration.queue_name: registration.queue_url, registration.dead_letter_name: registration.dead_letter_url}
    tags = {TAG: peer.run_id}
    record["sqs_cleanup_verified"] = False
    record["sqs_queue_names"] = list(owned)

    def lookup(queue_name):
        try:
            return client.get_queue_url(QueueName=queue_name, QueueOwnerAWSAccountId=ACCOUNT)["QueueUrl"]
        except ClientError as error:
            if error.response["Error"]["Code"] not in {"AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"}:
                raise
            return None

    if any(lookup(queue_name) is not None for queue_name in owned):
        raise ContractError("Recovery trial queue names already exist")

    def create(queue_name, attributes):
        created = client.create_queue(
            QueueName=queue_name, Attributes={"SqsManagedSseEnabled": "true", **attributes}, tags=tags,
        )
        if created["QueueUrl"] != owned[queue_name]:
            raise ContractError("AWS returned an unregistered recovery queue")

    def authenticate(candidate):
        if candidate != registration:
            raise ContractError("Recovery queue registration differs")

    try:
        create(registration.dead_letter_name, {
            "MessageRetentionPeriod": "345600",
            "RedriveAllowPolicy": canonical_json({
                "redrivePermission": "byQueue", "sourceQueueArns": [registration.queue_arn],
            }),
        })
        create(registration.queue_name, {
            "Policy": canonical_json(registration.policy),
            "MessageRetentionPeriod": "86400",
            "VisibilityTimeout": str(registration.visibility_seconds),
            "RedrivePolicy": canonical_json({
                "deadLetterTargetArn": registration.dead_letter_arn, "maxReceiveCount": registration.max_receives,
            }),
        })
        transport = SQSOperationTransport(registration, client, authenticate_registration=authenticate)
        transport.verify()
        yield transport
    finally:
        for queue_name, registered_url in owned.items():
            url = lookup(queue_name)
            if url is not None:
                if url != registered_url or client.list_queue_tags(QueueUrl=url).get("Tags") != tags:
                    raise ContractError("Refusing to delete a queue without exact trial identity")
                client.delete_queue(QueueUrl=url)
        wait_for(lambda: [lookup(queue_name) for queue_name in owned], lambda urls: not any(urls), seconds=90)
        record["sqs_cleanup_verified"] = True
