"""Create and remove only the personal recovery trial's two standard SQS queues."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
import re

from aws_direct_trial import ACCOUNT, REGION, SDK, TAG, wait_for
from aws_recovery_queue_roles import recovery_queue_roles
from botocore.exceptions import ClientError

from sova.adapters.sqs_operations import SQSOperationTransport, SQSQueueRegistration
from sova.domain.contracts import ContractError, canonical_json


@contextmanager
def recovery_queue(peer, record, *, observe_ec2=False):
    identity = peer.session.client("sts", config=SDK).get_caller_identity()
    principal = identity["Arn"]
    if identity["Account"] != ACCOUNT or not re.fullmatch(
        rf"arn:aws:iam::{ACCOUNT}:user/[A-Za-z0-9+=,.@_/-]+", principal,
    ):
        raise ContractError("Use the registered personal test principal")
    now = datetime.now(UTC)
    name = f"sova-pg-recovery-{peer.run_id}"
    role_arn = f"arn:aws:iam::{ACCOUNT}:role/sova-recovery/{name}"
    registration = SQSQueueRegistration(
        ACCOUNT, REGION, name, name + "-dead", role_arn + "-publisher", role_arn + "-consumer",
        ("personal",), now, now + timedelta(minutes=30), max_receives=20,
    )
    client = peer.session.client("sqs", config=SDK, verify=True)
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
        def request():
            try:
                return client.create_queue(
                    QueueName=queue_name, Attributes={"SqsManagedSseEnabled": "true", **attributes}, tags=tags,
                )
            except ClientError as error:
                if error.response["Error"]["Code"] in {"InternalFailure", "Throttling", "RequestThrottled"}:
                    return None
                raise

        created = wait_for(request, bool, seconds=75)
        if created["QueueUrl"] != owned[queue_name]:
            raise ContractError("AWS returned an unregistered recovery queue")

    def authenticate(candidate):
        if candidate != registration:
            raise ContractError("Recovery queue registration differs")

    def verify_initialized(transport):
        try:
            transport.verify()
        except ClientError as error:
            if error.response["Error"]["Code"] in {"AccessDenied", "AccessDeniedException"}:
                return False
            raise
        except ContractError as error:
            if str(error) != "Queue publisher/consumer policy drift":
                raise
            # Immediately after a run-owned CreateQueue, GetQueueAttributes
            # may not show the new policy yet. Do not enable a transport until
            # the production verifier accepts the exact requested policy.
            record["sqs_initial_policy_readback_mismatches"] = record.get("sqs_initial_policy_readback_mismatches", 0) + 1
            return False
        return True

    def require_denied(call):
        try:
            call()
        except ClientError as error:
            if error.response["Error"]["Code"] in {"AccessDenied", "AccessDeniedException"}:
                return
            raise
        raise ContractError("A recovery queue identity has a forbidden capability")

    try:
        with recovery_queue_roles(peer, registration, principal, record, observe_ec2=observe_ec2) as clients:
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
            publisher = SQSOperationTransport(registration, clients["publisher"], authenticate_registration=authenticate)
            consumer = SQSOperationTransport(registration, clients["consumer"], authenticate_registration=authenticate)
            for transport in (publisher, consumer):
                wait_for(lambda: verify_initialized(transport), bool, seconds=75)
            require_denied(lambda: publisher.receive_one(wait_seconds=0))
            require_denied(lambda: clients["consumer"].send_message(
                QueueUrl=registration.queue_url, MessageBody="scope-check",
            ))
            require_denied(lambda: client.send_message(QueueUrl=registration.queue_url, MessageBody="scope-check"))
            record["sqs_runtime_permission_denials"] = 3
            yield publisher, consumer
    finally:
        for queue_name, registered_url in owned.items():
            url = lookup(queue_name)
            if url is not None:
                if url != registered_url or client.list_queue_tags(QueueUrl=url).get("Tags") != tags:
                    raise ContractError("Refusing to delete a queue without exact trial identity")
                client.delete_queue(QueueUrl=url)
        wait_for(lambda: [lookup(queue_name) for queue_name in owned], lambda urls: not any(urls), seconds=90)
        record["sqs_cleanup_verified"] = True
