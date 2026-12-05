"""Measure real SQS redrive and CloudWatch alarm transitions in disposable AWS."""

import argparse
import json
from pathlib import Path
import signal
import time
from uuid import uuid4

from aws_direct_trial import SDK, TAG, AWSPeer, wait_for
from aws_recovery_queue import recovery_queue
from sova.domain.contracts import ContractError, canonical_json
from sova.domain.operations import OutboxEvent


def qualify(peer, record):
    monitor = peer.session.client("cloudwatch", config=SDK)
    sqs = peer.session.client("sqs", config=SDK)
    with recovery_queue(peer, record) as (publisher, consumer):
        registration = consumer.registration
        name = registration.dead_letter_name
        alarm_name = name + "-visible"
        tags = [{"Key": TAG, "Value": peer.run_id}]

        def alarms():
            return monitor.describe_alarms(AlarmNames=[alarm_name])["MetricAlarms"]

        if alarms():
            raise ContractError("A recovery trial alarm name already exists")
        record["alarm_name"] = alarm_name
        try:
            monitor.put_metric_alarm(
                AlarmName=alarm_name, Tags=tags, Namespace="AWS/SQS",
                MetricName="ApproximateNumberOfMessagesVisible", Dimensions=[{"Name": "QueueName", "Value": name}],
                Statistic="Maximum", Period=60, EvaluationPeriods=1, DatapointsToAlarm=1, Threshold=1,
                ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="notBreaching",
                ActionsEnabled=False,
            )
            wait_for(alarms, lambda entries: len(entries) == 1 and entries[0]["StateValue"] == "OK", seconds=180)
            event = OutboxEvent("disposable-no-admission", "operation.requested.v1", canonical_json({
                "tenant_id": "personal", "application_id": "orders", "operation_id": "unregistered",
                "plan_id": "plan", "plan_digest": "a" * 64, "approval_id": "approval", "approval_revision": 1,
            }))
            started = time.monotonic()
            msg = publisher.publish(event)
            count = 0
            for _ in range(registration.max_receives + 10):
                delivery = consumer.receive_one(wait_seconds=4)
                if delivery is None:
                    if count >= registration.max_receives:
                        break
                    continue
                if delivery.event != event or delivery.message_id != msg.message_id:
                    raise ContractError("Unexpected object in the disposable recovery queue")
                count = delivery.receive_count
                consumer.defer(delivery, seconds=1)
                time.sleep(1.1)
            if count != registration.max_receives:
                raise ContractError("SQS did not reach the registered retry budget")

            def dead_letters():
                return sqs.get_queue_attributes(QueueUrl=registration.dead_letter_url,
                    AttributeNames=["ApproximateNumberOfMessages"])["Attributes"].get("ApproximateNumberOfMessages")

            wait_for(dead_letters, lambda count: count == "1", seconds=120)
            redriven = time.monotonic()
            _, = wait_for(alarms, lambda entries: len(entries) == 1 and entries[0]["StateValue"] == "ALARM", seconds=300)
            alarmed = time.monotonic()
            record.update(source_attempts=count, messages_visible_on_dlq=1,
                          redrive_seconds=round(redriven - started, 3),
                          cloudwatch_alarm_seconds=round(alarmed - started, 3))
            message, = sqs.receive_message(QueueUrl=registration.dead_letter_url, WaitTimeSeconds=8)["Messages"]
            assert json.loads(message["Body"])["event_id"] == event.event_id
            sqs.delete_message(QueueUrl=registration.dead_letter_url, ReceiptHandle=message["ReceiptHandle"])
            wait_for(alarms, lambda entries: len(entries) == 1 and entries[0]["StateValue"] == "OK", seconds=300)
            record["alarm_cleared_after_message_removal"] = True
        finally:
            found = alarms()
            if found:
                alarm, = found
                if monitor.list_tags_for_resource(ResourceARN=alarm["AlarmArn"])["Tags"] != tags:
                    raise ContractError("Refusing to remove an alarm without the exact trial tag")
                monitor.delete_alarms(AlarmNames=[alarm_name])
            wait_for(alarms, lambda entries: not entries, seconds=75)
            record["alarm_cleanup_verified"] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", required=True, type=Path)
    directory = parser.parse_args().artifacts.resolve()
    directory.mkdir(mode=0o700, exist_ok=False)
    peer = AWSPeer(directory, uuid4().hex[:12], "default")
    record = {"scope": "personal-aws-recovery-dead-letter", "run_id": peer.run_id}

    def interrupted(number, _frame):
        raise SystemExit(128 + number)

    signal.signal(signal.SIGTERM, interrupted)
    try:
        qualify(peer, record)
    finally:
        (directory / "result.json").write_text(json.dumps(record, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
