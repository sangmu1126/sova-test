from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta

import pytest

from sova.adapters.otel_collector import TelemetryProducer, collector_configuration
from sova.adapters.otlp_projection import project_otlp, project_otlp_health_events
from sova.domain.contracts import ContractError


@pytest.fixture
def producer(scope, now):
    return TelemetryProducer(
        "source",
        scope,
        "a" * 64,
        4318,
        "/secrets/source.token",
        ("/health", "/rooms/{room_id}/messages"),
        now + timedelta(minutes=5),
    )


def test_configuration_separates_credentials_and_overwrites_identity(producer, now):
    target = replace(
        producer,
        producer_id="target",
        port=4319,
        token_file="/secrets/target.token",
        scope=replace(producer.scope, environment_id="target"),
    )
    config = collector_configuration(
        (producer, target), backend_endpoint="https://backend:8443", now=now
    )
    assert len(config["receivers"]) == len(config["service"]["pipelines"]) == 2
    assert (
        config["extensions"]["bearertokenauth/source"]["filename"]
        != config["extensions"]["bearertokenauth/target"]["filename"]
    )
    assert (
        "keep_keys(resource.attributes, [])"
        in config["processors"]["transform/source"]["trace_statements"][0]["statements"]
    )
    assert "file" not in config["exporters"]
    assert all("tls" in value for value in config["exporters"].values())


@pytest.mark.parametrize(
    "endpoint",
    ["http://backend", "https://user:secret@backend", "https://backend?token=secret"],
)
def test_backend_must_be_fixed_https_without_embedded_secret(producer, now, endpoint):
    with pytest.raises(ContractError):
        collector_configuration((producer,), backend_endpoint=endpoint, now=now)


def test_expired_or_duplicate_producer_blocked(producer, now):
    for producers in ((producer, producer), (replace(producer, valid_until=now),)):
        with pytest.raises(ContractError):
            collector_configuration(
                producers, backend_endpoint="https://backend", now=now
            )


def test_distinct_metric_backend_gets_distinct_credentials(producer, now):
    producer = replace(producer, operational_signals=True)
    config = collector_configuration((producer,), backend_endpoint="https://backend:8443",
                                     metrics_backend_endpoint="https://metrics:8443", now=now)
    assert config["service"]["pipelines"]["metrics/source"]["exporters"] == ["otlp_http/metrics"]
    assert "otlp_http/metrics" not in config["service"]["pipelines"]["traces/source"]["exporters"]
    assert config["extensions"]["bearertokenauth/metrics"]["filename"] == "/secrets/metrics-backend.token"
    assert config["exporters"]["otlp_http/metrics"]["tls"]["cert_file"] == "/tls/metrics-client.pem"
    with pytest.raises(ContractError):
        collector_configuration((producer,), backend_endpoint="https://BACKEND:8443",
                                metrics_backend_endpoint="https://backend:8443/otlp", now=now)


def frame(producer, now):
    module = pytest.importorskip(
        "opentelemetry.proto.collector.trace.v1.trace_service_pb2"
    )
    msg = module.ExportTraceServiceRequest()
    resource = msg.resource_spans.add()
    for key, value in producer.labels.items():
        attr = resource.resource.attributes.add(key=key)
        attr.value.string_value = value
    span = resource.scope_spans.add().spans.add()
    span.trace_id = bytes.fromhex("1" * 32)
    span.span_id = bytes.fromhex("2" * 16)
    span.name = "private-customer-name"
    span.kind = 2
    span.end_time_unix_nano = int((now - timedelta(seconds=1)).timestamp() * 10**9)
    span.start_time_unix_nano = span.end_time_unix_nano - 100000000
    span.attributes.add(key="http.route").value.string_value = "/health"
    span.attributes.add(key="http.response.status_code").value.int_value = 200
    span.attributes.add(key="db.statement").value.string_value = "private sql"
    return msg


def test_projection_authenticates_before_parse_and_keeps_only_safe_fields(
    producer, now
):
    calls = []
    message = frame(producer, now)
    result = project_otlp(
        message.SerializeToString(),
        (producer,),
        authenticate_collector=lambda: calls.append("auth"),
        now=now,
    )
    assert calls == ["auth"] and len(result) == 1
    assert result[0].scope == producer.scope
    assert "private" not in repr(asdict(result[0]))


def test_projection_rejects_forged_resource_and_future_or_unknown_route(producer, now):
    for mutate in ("resource", "future", "route", "duplicate"):
        msg = frame(producer, now)
        resource = msg.resource_spans[0]
        span = resource.scope_spans[0].spans[0]
        if mutate == "resource":
            resource.resource.attributes[0].value.string_value = "attacker"
        if mutate == "future":
            span.end_time_unix_nano = int(
                (now + timedelta(minutes=1)).timestamp() * 10**9
            )
        if mutate == "route":
            span.attributes[0].value.string_value = "/private-user-id"
        if mutate == "duplicate":
            span.attributes.add(key="http.route").value.string_value = "/health"
        with pytest.raises(ContractError):
            project_otlp(
                msg.SerializeToString(),
                (producer,),
                authenticate_collector=lambda: None,
                now=now,
            )


def test_projection_transport_denial_precedes_any_parsing(producer, now):
    def deny():
        raise PermissionError("untrusted collector")

    with pytest.raises(PermissionError):
        project_otlp(b"invalid", (producer,), authenticate_collector=deny, now=now)

    msg = frame(producer, now)
    with pytest.raises(ContractError, match="boundary"):
        project_otlp(msg.SerializeToString(), (producer,), authenticate_collector=lambda: False, now=now)


@pytest.mark.parametrize("field", ["events", "links"])
def test_collector_projection_does_not_accept_spans_with_filtered_shape(producer, now, field):
    msg = frame(producer, now)
    span = msg.resource_spans[0].scope_spans[0].spans[0]
    getattr(span, field).add()
    with pytest.raises(ContractError, match="events or links"):
        project_otlp(msg.SerializeToString(), (producer,), authenticate_collector=lambda: True, now=now)


def test_client_or_internal_span_cannot_inflate_server_request_counts(producer, now):
    for kind in (0, 1, 3, 4, 5):
        message = frame(producer, now)
        message.resource_spans[0].scope_spans[0].spans[0].kind = kind
        with pytest.raises(ContractError, match="server spans"):
            project_otlp(
                message.SerializeToString(),
                (producer,),
                authenticate_collector=lambda: None,
                now=now,
            )


def test_spans_and_health_share_an_exclusive_producer_expiry(producer):
    expiry = datetime(2026, 12, 12, 5, 25, 0, 1, tzinfo=UTC)
    expiry_ns = 1797053100000001000
    now = expiry - timedelta(seconds=1)
    producer = replace(producer, operational_signals=True, valid_until=expiry)
    trace = frame(producer, now)
    span = trace.resource_spans[0].scope_spans[0].spans[0]

    module = pytest.importorskip("opentelemetry.proto.collector.logs.v1.logs_service_pb2")
    log = module.ExportLogsServiceRequest()
    resource = log.resource_logs.add()
    for key, value in producer.labels.items():
        resource.resource.attributes.add(key=key).value.string_value = value
    event = resource.scope_logs.add().log_records.add(event_name="sova.workload.ready",
                                                      trace_id=span.trace_id, span_id=span.span_id)

    args = {"producers": (producer,), "authenticate_collector": lambda: True, "now": now}
    span.end_time_unix_nano = event.time_unix_nano = expiry_ns - 1
    assert project_otlp(trace.SerializeToString(), **args)[0].end_ns == expiry_ns - 1
    assert project_otlp_health_events(log.SerializeToString(), **args)[0].timestamp_ns == expiry_ns - 1
    span.end_time_unix_nano = event.time_unix_nano = expiry_ns
    with pytest.raises(ContractError, match="exceeds producer registration"):
        project_otlp(trace.SerializeToString(), **args)
    with pytest.raises(ContractError, match="outside the ingestion window"):
        project_otlp_health_events(log.SerializeToString(), **args)


@pytest.mark.parametrize("fault", [None, "body", "attributes", "event", "future", "old", "scope", "opt-out", "conflict", "trace", "authorization"])
def test_projected_health_event_has_registered_scope_and_trace(producer, now, fault):
    module = pytest.importorskip("opentelemetry.proto.collector.logs.v1.logs_service_pb2")
    producer = replace(producer, operational_signals=fault != "opt-out")
    message = module.ExportLogsServiceRequest()
    resource = message.resource_logs.add()
    for key, value in producer.labels.items():
        attr = resource.resource.attributes.add(key=key)
        attr.value.string_value = value
    group = resource.scope_logs.add()
    event = group.log_records.add(event_name="sova.workload.degraded", trace_id=b"\x01" * 16, span_id=b"\x02" * 8,
                                  time_unix_nano=int(now.timestamp() * 10**9))
    if fault == "body":
        event.body.string_value = "private payload"
    if fault == "attributes":
        event.attributes.add(key="device.id").value.string_value = "private attribute"
    if fault == "event":
        event.event_name = "unknown.event"
    if fault == "future":
        event.time_unix_nano += 60 * 10**9
    if fault == "old":
        event.time_unix_nano -= 1800 * 10**9
    if fault == "scope":
        resource.resource.attributes[0].value.string_value = "foreign-tenant"
    if fault == "trace":
        event.trace_id = bytes(16)
    duplicate = group.log_records.add()
    duplicate.CopyFrom(event)
    if fault == "conflict":
        duplicate.event_name = "sova.workload.recovered"
    args = (message.SerializeToString(), (producer,))
    if fault is not None:
        with pytest.raises(ContractError):
            project_otlp_health_events(*args, authenticate_collector=lambda: fault != "authorization", now=now)
        return
    clean, = project_otlp_health_events(*args, authenticate_collector=lambda: True, now=now)
    assert clean.scope == producer.scope and clean.deployment_digest == producer.deployment_digest
    assert (clean.trace_id, clean.span_id, clean.timestamp_ns, clean.event) == (
        "01" * 16, "02" * 8, event.time_unix_nano, event.event_name)
