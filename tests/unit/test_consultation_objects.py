"""S3 SDK contract doubles; not a claim of real S3/KMS qualification."""

import base64
import hashlib
from io import BytesIO
import json
import ssl
from unittest.mock import Mock
from uuid import uuid4

import boto3
from botocore import exceptions
from botocore.response import StreamingBody
from botocore.stub import Stubber
import pytest

from examples.consultation.objects import S3Objects, ObjectUnavailable
from examples.consultation.onprem_objects import OnPremS3Objects, TransitCipher, _RotatingS3Client

ACCOUNT = "111122223333"
KMS = (
    "arn:aws:kms:ap-northeast-2:"
    + ACCOUNT
    + ":key/12345678-1234-1234-1234-123456789abc"
)


@pytest.mark.parametrize("exception,alert,reason", [
    (ssl.SSLCertVerificationError, None, "transit_tls_peer_identity"),
    (ssl.SSLEOFError, None, "transit_tls_interrupted"),
    (ssl.SSLError, "TLSV13_ALERT_CERTIFICATE_REQUIRED", "transit_tls_client_rejected"),
    (ssl.SSLError, "TLSV1_ALERT_UNKNOWN_CA", "transit_tls_client_rejected"),
    (ssl.SSLError, "TLSV1_ALERT_INTERNAL_ERROR", "transit_tls_peer_error"),
    (ssl.SSLError, "private host diagnostic", "transit_tls"),
])
def test_transit_returns_only_safe_tls_diagnosis_and_never_retries(monkeypatch, exception, alert, reason):
    error = exception("private transport error")
    error.reason = alert
    connection = Mock()
    connection.getresponse.side_effect = error
    tls = object()
    monkeypatch.setattr(TransitCipher, "_context", lambda self: tls)
    monkeypatch.setattr("examples.consultation.onprem_objects.private_ca", lambda path: path)
    monkeypatch.setattr("examples.consultation.onprem_objects.private_text", lambda path: "fixture-token")
    connect = Mock(return_value=connection)
    monkeypatch.setattr("examples.consultation.onprem_objects.http.client.HTTPSConnection", connect)
    cipher = TransitCipher(
        endpoint="https://transit.invalid", ca_file="/ca", token_file="/token",
        mount="transit", key="attachments", scope="tenant/app",
    )
    with pytest.raises(ObjectUnavailable, match="^" + reason + "$"):
        cipher.encrypt(str(uuid4()), b"synthetic")
    connect.assert_called_once_with("transit.invalid", None, timeout=5, context=tls)
    connection.request.assert_called_once()
    connection.getresponse.assert_called_once()
    connection.close.assert_called_once()


@pytest.mark.parametrize("failure,reason", [
    (exceptions.SSLError(endpoint_url="https://storage.fixture", error="bad certificate"), "s3_read_tls"),
    (exceptions.EndpointConnectionError(endpoint_url="https://storage.fixture"), "s3_read_connection"),
    (exceptions.ReadTimeoutError(endpoint_url="https://storage.fixture"), "s3_read_timeout"),
    (exceptions.ConnectionClosedError(endpoint_url="https://storage.fixture"), "s3_read_interrupted"),
    (exceptions.IncompleteReadError(actual_bytes=3, expected_bytes=7), "s3_read_interrupted"),
    (exceptions.FlexibleChecksumError(error_msg="wrong digest"), "s3_read_integrity_failed"),
    (OSError("unexpected I/O"), "s3_read_transport"),
])
def test_onprem_read_failure_preserves_safe_diagnosis_and_does_not_decrypt(failure, reason):
    client, cipher = Mock(), Mock()
    client.get_object.side_effect = failure
    store = OnPremS3Objects(client, bucket="sova-private-fixture", prefix="apps/app-a", cipher=cipher)
    key = str(uuid4())
    with pytest.raises(ObjectUnavailable, match="^" + reason + "$"):
        store.get(key)
    client.get_object.assert_called_once_with(
        Bucket="sova-private-fixture", Key="apps/app-a/" + key, ChecksumMode="ENABLED",
    )
    cipher.decrypt.assert_not_called()


def test_onprem_unconfirmed_write_keeps_safe_readback_diagnosis_without_resending():
    client, cipher = Mock(), Mock()
    cipher.encrypt.return_value = b"vault:v1:c2FtcGxl"
    client.put_object.side_effect = exceptions.ReadTimeoutError(endpoint_url="https://private.storage")
    client.get_object.side_effect = exceptions.EndpointConnectionError(endpoint_url="https://private.storage")
    store = OnPremS3Objects(client, bucket="sova-private-fixture", prefix="apps/app-a", cipher=cipher)

    with pytest.raises(ObjectUnavailable, match="^s3_write_unconfirmed$") as result:
        store.put(str(uuid4()), b"sample")

    assert result.value.code == "object_store_unavailable" and result.value.status == 503
    assert isinstance(result.value.__cause__, ObjectUnavailable)
    assert str(result.value.__cause__) == "s3_read_connection"
    client.put_object.assert_called_once()
    client.get_object.assert_called_once()
    cipher.decrypt.assert_not_called()


def replace_credentials(path, raw, mode=0o600):
    ready = path.with_suffix(".new")
    ready.touch(mode=0o600, exist_ok=False)
    ready.write_text(raw)
    ready.chmod(mode)
    ready.replace(path)


def test_onprem_credential_rotation_keeps_in_flight_stream_and_retires_clients(tmp_path):
    path = tmp_path / "credential"
    old, new = Mock(), Mock()
    factory = Mock(side_effect=[old, new])
    client = _RotatingS3Client(path, factory)
    first = {"version": 1, "access_key": "first", "secret_key": "fixture-first"}
    second = first | {"access_key": "second", "secret_key": "fixture-second"}
    replace_credentials(path, json.dumps(first))
    with client.borrow() as in_flight:
        assert in_flight is old
        with client.borrow() as same:
            assert same is old
        replace_credentials(path, json.dumps(second))
        with client.borrow() as current:
            assert current is new
            old.close.assert_not_called()
            client.close()
            new.close.assert_not_called()
        new.close.assert_called_once_with()
        with pytest.raises(ObjectUnavailable, match="^s3_credentials_unavailable$"):
            with client.borrow():
                pytest.fail("Closed clients must not be reacquired")
        old.close.assert_not_called()
    old.close.assert_called_once_with()
    assert [call.args for call in factory.call_args_list] == [
        ("first", "fixture-first"), ("second", "fixture-second"),
    ]


@pytest.mark.parametrize("problem", ["missing", "permissions", "wrong-type", "duplicates", "symlink"])
def test_onprem_invalid_rotation_never_falls_back_to_previous_key(tmp_path, problem):
    path = tmp_path / "credential"
    raw = '{"version": 1, "access_key": "first", "secret_key": "fixture-first"}'
    replace_credentials(path, raw)
    client, cipher = Mock(), Mock()
    factory = Mock(return_value=client)
    rotating = _RotatingS3Client(path, factory)
    with rotating.borrow():
        pass
    store = OnPremS3Objects(rotating, bucket="sova-private-fixture", prefix="apps/app-a", cipher=cipher)
    if problem == "missing":
        path.unlink()
    elif problem == "permissions":
        replace_credentials(path, raw, mode=0o644)
    elif problem == "wrong-type":
        replace_credentials(path, raw.replace('"first"', 'null'))
    elif problem == "duplicates":
        replace_credentials(path, raw.replace('"version": 1', '"version": 2, "version": 1'))
    else:
        original = path.rename(tmp_path / "legacy")
        path.symlink_to(original)
    try:
        with pytest.raises(ObjectUnavailable, match="^s3_credentials_unavailable$"):
            store.get(str(uuid4()))
        with pytest.raises(ObjectUnavailable, match="^s3_credentials_unavailable$"):
            store.put(str(uuid4()), b"synthetic")
        client.get_object.assert_not_called()
        client.put_object.assert_not_called()
        cipher.encrypt.assert_not_called()
        cipher.decrypt.assert_not_called()
        factory.assert_called_once()
    finally:
        store.close()


@pytest.fixture
def objects():
    client = boto3.client(
        "s3",
        region_name="ap-northeast-2",
        aws_access_key_id="synthetic",
        aws_secret_access_key="synthetic",
    )
    with Stubber(client) as stub:
        yield (
            S3Objects(
                client,
                bucket="sova-private-fixture",
                prefix="apps/app-a",
                kms_key_id=KMS,
                account_id=ACCOUNT,
            ),
            stub,
        )
        stub.assert_no_pending_responses()
    client.close()


def expected_get(key):
    return dict(
        Bucket="sova-private-fixture",
        ExpectedBucketOwner=ACCOUNT,
        Key="apps/app-a/" + key,
        ChecksumMode="ENABLED",
    )


def response(data):
    return dict(
        Body=StreamingBody(BytesIO(data), len(data)),
        ContentLength=len(data),
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=KMS,
        ChecksumSHA256=base64.b64encode(hashlib.sha256(data).digest()).decode(),
    )


def test_s3_write_is_owner_scoped_encrypted_checked_and_nonoverwriting(objects):
    store, stub = objects
    key = str(uuid4())
    data = b"synthetic attachment"
    stub.add_response(
        "put_object",
        {},
        dict(
            Bucket=store.bucket,
            ExpectedBucketOwner=ACCOUNT,
            ContentType="application/octet-stream",
            CacheControl="no-store",
            Key=store.prefix + "/" + key,
            Body=data,
            IfNoneMatch="*",
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=KMS,
            ChecksumSHA256=base64.b64encode(hashlib.sha256(data).digest()).decode(),
        ),
    )
    store.put(key, data)
    stub.add_response("get_object", response(data), expected_get(key))
    assert store.get(key) == data


@pytest.mark.parametrize(
    "field,value",
    [
        ("ServerSideEncryption", "AES256"),
        ("SSEKMSKeyId", "different-key"),
        ("ChecksumSHA256", "incorrect"),
        ("ContentLength", 2000000),
    ],
)
def test_different_encryption_checksum_or_oversize_object_is_not_accepted(
    objects, field, value
):
    store, stub = objects
    key = str(uuid4())
    result = response(b"synthetic")
    result[field] = value
    stub.add_response("get_object", result, expected_get(key))
    with pytest.raises(ObjectUnavailable):
        store.get(key)
    assert result["Body"]._raw_stream.closed


def test_owner_or_kms_permission_failure_is_generic_and_not_success(objects):
    store, stub = objects
    key = str(uuid4())
    stub.add_client_error(
        "get_object",
        service_error_code="AccessDenied",
        http_status_code=403,
        expected_params=expected_get(key),
    )
    with pytest.raises(ObjectUnavailable) as exc:
        store.get(key)
    assert str(exc.value) == ""


def test_cross_account_kms_and_mutable_key_alias_registration_rejected(objects):
    store, _ = objects
    for key in ("alias/application-key", KMS.replace(ACCOUNT, "999988887777")):
        with pytest.raises(ValueError):
            S3Objects(
                store.client,
                bucket=store.bucket,
                prefix=store.prefix,
                kms_key_id=key,
                account_id=ACCOUNT,
            )
