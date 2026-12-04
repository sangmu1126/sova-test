"""Run the same attachment requests against AWS S3 and a loopback S3 gateway.

Use unique, empty test buckets. No application endpoint or existing bucket is
modified. This exercises the data plane; no key-management evidence is issued.
"""

import base64
import hashlib
import json
from uuid import uuid4

import pytest
from botocore.exceptions import ClientError

from examples.consultation.objects import ObjectUnavailable, S3Objects

CONTENT = b"synthetic attachment for destination compatibility"
PREFIX = "attachments"
ATTACHMENT_ID = "395f5f7e-f212-42f6-ae57-b91c8e84de38"
KEY = f"{PREFIX}/{ATTACHMENT_ID}"
CHECKSUM = base64.b64encode(hashlib.sha256(CONTENT).digest()).decode("ascii")
DENIAL = {"AccessDenied", "Forbidden", "403"}


@pytest.fixture
def local_attachment_bucket(s3_stores):
    root = s3_stores["root"]("target")
    name = f"sova-attachment-{uuid4().hex[:12]}"
    root.create_bucket(Bucket=name)
    try:
        set_attachment_policy(root, name, s3_stores["principals"]["target"]["app"])
        yield name, s3_stores["as"]("target", "app"), s3_stores["as"]("target", "other")
    finally:
        delete_attachment_bucket(root, name)


@pytest.fixture
def aws_attachment_bucket(aws, aws_s3_store):
    root = aws_s3_store["root"]
    name = f"sova-test-attachment-{aws['run']}-{uuid4().hex[:8]}"
    root.create_bucket(
        Bucket=name, CreateBucketConfiguration={"LocationConstraint": aws["region"]}
    )
    try:
        root.put_bucket_tagging(Bucket=name, Tagging={"TagSet": aws["tags"]})
        policy = aws_s3_store["principals"]["app"]
        set_attachment_policy(root, name, policy)
        yield name, aws_s3_store["as"]("app"), aws_s3_store["as"]("other")
    finally:
        delete_attachment_bucket(root, name)


def set_attachment_policy(root, bucket, principal):
    root.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": principal},
                        "Action": ["s3:GetObject", "s3:PutObject"],
                        "Resource": f"arn:aws:s3:::{bucket}/{PREFIX}/*",
                    }
                ],
            }
        ),
    )


def delete_attachment_bucket(root, bucket):
    for key in (KEY, "unregistered/sample"):
        root.delete_object(Bucket=bucket, Key=key)
    root.delete_bucket(Bucket=bucket)
    with pytest.raises(ClientError) as missing:
        root.head_bucket(Bucket=bucket)
    assert missing.value.response["ResponseMetadata"]["HTTPStatusCode"] == 404


def required_checksum_read(client, bucket, key):
    response = client.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    try:
        assert response["ContentLength"] == len(CONTENT)
        assert response["ContentType"] == "application/octet-stream"
        assert response["CacheControl"] == "no-store"
        assert response.get("ChecksumSHA256") == CHECKSUM
        assert response["Body"].read(len(CONTENT) + 1) == CONTENT
    finally:
        response["Body"].close()


def assert_attachment_contract(fixture):
    bucket, app, other = fixture
    key = KEY
    fields = dict(
        Bucket=bucket,
        Key=key,
        ContentType="application/octet-stream",
        CacheControl="no-store",
        IfNoneMatch="*",
    )
    app.put_object(**fields, Body=CONTENT, ChecksumSHA256=CHECKSUM)
    required_checksum_read(app, bucket, key)

    with pytest.raises(ClientError) as conflict:
        app.put_object(**fields, Body=b"conflicting write")
    assert conflict.value.response["ResponseMetadata"]["HTTPStatusCode"] == 412
    required_checksum_read(app, bucket, key)

    with pytest.raises(ClientError) as bad_checksum:
        app.put_object(
            Bucket=bucket, Key=key, Body=b"wrong content", ChecksumSHA256=CHECKSUM
        )
    assert bad_checksum.value.response["Error"]["Code"] in {
        "BadDigest",
        "InvalidDigest",
    }
    required_checksum_read(app, bucket, key)

    with pytest.raises(ClientError) as read_denied:
        other.get_object(Bucket=bucket, Key=key)
    assert read_denied.value.response["Error"]["Code"] in DENIAL
    with pytest.raises(ClientError) as write_denied:
        app.put_object(
            Bucket=bucket, Key="unregistered/sample", Body=CONTENT, IfNoneMatch="*"
        )
    assert write_denied.value.response["Error"]["Code"] in DENIAL


@pytest.mark.s3
def test_onprem_attachment_data_plane(local_attachment_bucket):
    assert_attachment_contract(local_attachment_bucket)


@pytest.mark.aws_live
def test_aws_attachment_data_plane(aws_attachment_bucket):
    assert_attachment_contract(aws_attachment_bucket)


@pytest.mark.s3
def test_aws_managed_attachment_profile_refuses_gateway_without_key_evidence(
    local_attachment_bucket,
):
    bucket, app, _ = local_attachment_bucket
    app.put_object(
        Bucket=bucket,
        Key=KEY,
        Body=CONTENT,
        ChecksumSHA256=CHECKSUM,
        ContentType="application/octet-stream",
        CacheControl="no-store",
    )
    required_checksum_read(app, bucket, KEY)
    owner = "111122223333"
    store = S3Objects(
        app,
        bucket=bucket,
        prefix=PREFIX,
        account_id=owner,
        kms_key_id=f"arn:aws:kms:{app.meta.region_name}:{owner}:key/{ATTACHMENT_ID}",
    )
    with pytest.raises(ObjectUnavailable):
        store.get(ATTACHMENT_ID)
