import asyncio
import hashlib
from threading import Event
from unittest.mock import Mock

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("opentelemetry.sdk")
import boto3
import httpx
from examples.consultation.service import configured_objects
from examples.consultation.objects import LocalObjects, S3Objects


def test_local_backend_is_explicit_and_never_falls_back_from_a_cloud_failure(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("CONSULTATION_OBJECT_DIR", str(tmp_path / "objects"))
    monkeypatch.setenv("CONSULTATION_OBJECT_BACKEND", "local")
    assert isinstance(configured_objects(), LocalObjects)
    monkeypatch.setenv("CONSULTATION_OBJECT_BACKEND", "unknown")
    with pytest.raises(ValueError):
        configured_objects()


def test_consultation_never_accepts_a_stalled_or_inconsistent_request_body(monkeypatch):
    from examples.consultation import service

    origin = "http://127.0.0.1:8794"
    monkeypatch.setattr(service, "BODY_READ_SECONDS", 0.1)
    store = Mock(environment="source")
    application = service.create_app(store, origin=origin, objects=Mock())
    headers = {"Origin": origin, "Content-Type": "application/json"}

    async def slow_body():
        yield b"{"
        await asyncio.sleep(1)
        yield b"}"

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=application), base_url=origin) as client:
            stalled = await client.post("/api/session", content=slow_body(),
                                        headers=headers | {"Content-Length": "2"})
            assert stalled.status_code == 408
            assert stalled.json() == {"error": "body_timeout"}
            divergent = await client.post("/api/session", content=b'{"invite":"test"}',
                                          headers=headers | {"Content-Length": "1"})
            assert divergent.status_code == 400
            wide = await client.post("/api/session", content=b"{}",
                                    headers=headers | {"Content-Length": "0000000000002"})
            assert wide.status_code == 413

    try:
        asyncio.run(run())
        assert store.mock_calls == []
    finally:
        application.state.telemetry.close()


def test_cancelled_attachment_request_keeps_its_permit_until_storage_finishes(monkeypatch):
    from examples.consultation import service

    origin = "http://127.0.0.1:8794"
    started, release = Event(), Event()
    content = b"synthetic bytes"
    store, objects = Mock(environment="source"), Mock()
    store.attachment.return_value = {"id": "fixture", "filename": "synthetic.txt", "byte_length": len(content),
                                     "content_digest": hashlib.sha256(content).hexdigest()}

    def slow_read(_):
        started.set()
        assert release.wait(5)
        return content

    objects.get.side_effect = slow_read
    monkeypatch.setattr(service, "ATTACHMENT_CONCURRENCY", 1)
    app = service.create_app(store, origin=origin, objects=objects)
    path = "/api/rooms/demo/attachments/fixture"

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=origin,
                                     cookies={"consultation_session": "fixture"},
                                     headers={"X-Consultation-CSRF": "fixture"}) as client:
            first = asyncio.create_task(client.get(path))
            try:
                assert await asyncio.to_thread(started.wait, 3)
                first.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await first
                overload = await client.get(path)
                assert overload.status_code == 503 and overload.headers["retry-after"] == "2"
                assert overload.json() == {"error": "attachment_capacity"}
                assert objects.get.call_count == 1
            finally:
                release.set()

            async with asyncio.timeout(3):
                while (recovered := await client.get(path)).status_code == 503:
                    await asyncio.sleep(0.01)
            assert recovered.content == content

    try:
        asyncio.run(run())
    finally:
        app.state.telemetry.close()


def test_s3_configuration_uses_fixed_owner_key_region_and_bounded_transport(
    monkeypatch,
):
    client = Mock()
    client.meta.region_name = "ap-northeast-2"
    factory = Mock(return_value=client)
    monkeypatch.setattr(boto3, "client", factory)
    values = {
        "CONSULTATION_OBJECT_BACKEND": "s3",
        "CONSULTATION_S3_REGION": "ap-northeast-2",
        "CONSULTATION_S3_BUCKET": "sova-private-fixture",
        "CONSULTATION_S3_PREFIX": "apps/app-a",
        "CONSULTATION_S3_OWNER_ACCOUNT": "111122223333",
        "CONSULTATION_S3_KMS_KEY_ARN": "arn:aws:kms:ap-northeast-2:111122223333:key/12345678-1234-1234-1234-123456789abc",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    result = configured_objects()
    assert isinstance(result, S3Objects)
    config = factory.call_args.kwargs["config"]
    assert (
        config.connect_timeout == 2
        and config.read_timeout == 3
        and config.retries["total_max_attempts"] == 1
    )
    monkeypatch.setenv("AWS_ENDPOINT_URL_S3", "https://unregistered.invalid")
    factory.reset_mock()
    with pytest.raises(ValueError):
        configured_objects()
    factory.assert_not_called()


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://s3.internal",
        "https://s3.internal/path",
        "https://s3.internal?destination=aws",
        "https://user@s3.internal",
        "https://s3.internal:0",
        "https://s3.internal\n",
    ],
)
def test_onprem_object_storage_rejects_unpinned_origin(monkeypatch, endpoint):
    monkeypatch.setenv("CONSULTATION_OBJECT_BACKEND", "onprem-s3")
    monkeypatch.setenv("CONSULTATION_ONPREM_S3_ENDPOINT", endpoint)
    factory = Mock()
    monkeypatch.setattr(boto3, "client", factory)
    with pytest.raises(ValueError, match="HTTPS origin"):
        configured_objects()
    factory.assert_not_called()


def test_collector_reloads_only_a_private_token_and_stops_before_unregistered_requests(tmp_path, monkeypatch):
    import requests

    from examples.consultation.telemetry import _CollectorSession

    token = tmp_path / "token"
    token.touch(mode=0o600)
    token.write_text("a" * 40)
    endpoint = "https://collector.internal:4318/v1/traces"
    issued = []

    def send(_, request, **kwargs):
        issued.append((request.headers["Authorization"], kwargs["allow_redirects"]))
        response = requests.Response()
        response.status_code = 200
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    with _CollectorSession(endpoint, token) as session:
        current = requests.Request("POST", endpoint).prepare()
        session.send(current, allow_redirects=True)
        replacement = tmp_path / "next"
        replacement.touch(mode=0o600)
        replacement.write_text("b" * 40)
        replacement.replace(token)
        session.send(current, allow_redirects=True)
        token.chmod(0o644)
        with pytest.raises(requests.exceptions.InvalidHeader, match="unavailable"):
            session.send(current)
        foreign = requests.Request("POST", "https://collector.internal:4318/v1/logs").prepare()
        with pytest.raises(requests.exceptions.InvalidURL, match="Unregistered"):
            session.send(foreign)
    assert issued == [("Bearer " + "a" * 40, False), ("Bearer " + "b" * 40, False)]
