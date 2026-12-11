"""Normalize bounded HTTP traces and health events from an authenticated Collector.

Not a general OTLP server. The transport must authenticate the collector first;
resource labels alone never authenticate a producer. Unknown fields, schema URLs,
events, links, names and raw attributes are not retained in the projection.
"""

from sova_security.contracts.authority import require_accept

from sova.domain.contracts import ContractError, utc
from sova.domain.telemetry import WorkloadHealthEvent, normalize_http_span, utc_nanoseconds
from sova.adapters.otel_collector import TelemetryProducer


def _attributes(items):
    if len(items) > 64:
        raise ContractError("Too many telemetry attributes")
    result = {}
    for item in items:
        if item.key in result:
            raise ContractError("Duplicate telemetry attribute")
        kind = item.value.WhichOneof("value")
        if kind in {"string_value", "int_value", "bool_value", "double_value"}:
            result[item.key] = getattr(item.value, kind)
        else:
            result[item.key] = None
    return result


def _authenticate_batch(raw, producers, authenticate_collector):
    require_accept(authenticate_collector)
    if (
        type(raw) is not bytes
        or not 0 < len(raw) <= 1048576
        or type(producers) is not tuple
        or not 1 <= len(producers) <= 16
        or any(not isinstance(p, TelemetryProducer) for p in producers)
    ):
        raise ContractError("Bounded OTLP protobuf and registered producers required")


def _decode(message, raw):
    from google.protobuf.message import DecodeError

    try:
        message.ParseFromString(raw)
    except DecodeError as exc:
        raise ContractError("Invalid OTLP protobuf") from exc
    return message


def _producer(resource, producers, now):
    labels = _attributes(resource.attributes)
    matches = [p for p in producers if labels == p.labels and now < p.valid_until]
    if len(matches) != 1:
        raise ContractError("Collector resource identity is unregistered or expired")
    return matches[0]


def project_otlp(raw, producers, *, authenticate_collector, now):
    _authenticate_batch(raw, producers, authenticate_collector)
    try:
        from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
            ExportTraceServiceRequest,
        )
    except ImportError as exc:
        raise ContractError(
            "OTLP projection requires the observability/demo extra"
        ) from exc
    message = _decode(ExportTraceServiceRequest(), raw)
    total = sum(
        len(group.spans)
        for resource in message.resource_spans
        for group in resource.scope_spans
    )
    if total > 4096:
        raise ContractError("OTLP span capacity exceeded")
    now = utc(now)
    future_limit = utc_nanoseconds(now) + 5 * 10**9
    output = []
    for resource in message.resource_spans:
        p = _producer(resource.resource, producers, now)
        expiry = utc_nanoseconds(p.valid_until)
        for group in resource.scope_spans:
            for span in group.spans:
                if span.kind != 2:
                    raise ContractError("Only registered HTTP server spans qualify")
                if span.events or span.links:
                    raise ContractError("Unprojected span events or links rejected")
                attrs = _attributes(span.attributes)
                projected = normalize_http_span(
                    {
                        "trace_id": span.trace_id.hex(),
                        "span_id": span.span_id.hex(),
                        "start_ns": span.start_time_unix_nano,
                        "end_ns": span.end_time_unix_nano,
                        "attributes": attrs,
                    },
                    scope=p.scope,
                    deployment_digest=p.deployment_digest,
                    allowed_routes=p.routes,
                )
                if projected.end_ns > future_limit:
                    raise ContractError("Future telemetry observation rejected")
                if projected.end_ns >= expiry:
                    raise ContractError("Telemetry observation exceeds producer registration")
                output.append(projected)
    return tuple(output)


def project_otlp_health_events(raw, producers, *, authenticate_collector, now):
    _authenticate_batch(raw, producers, authenticate_collector)
    try:
        from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
    except ImportError as exc:
        raise ContractError("OTLP projection requires the observability/demo extra") from exc

    message = _decode(ExportLogsServiceRequest(), raw)
    if sum(len(group.log_records) for resource in message.resource_logs for group in resource.scope_logs) > 512:
        raise ContractError("OTLP event capacity exceeded")
    now = utc(now)
    now_ns = utc_nanoseconds(now)
    output = {}
    for resource in message.resource_logs:
        producer = _producer(resource.resource, producers, now)
        upper = min(now_ns + 5 * 10**9, utc_nanoseconds(producer.valid_until) - 1)
        if not producer.operational_signals:
            raise ContractError("Operational telemetry is disabled for this producer")
        for group in resource.scope_logs:
            for record in group.log_records:
                if (record.attributes or record.severity_text or record.severity_number or record.flags
                        or record.body.WhichOneof("value") not in (None, "string_value") or record.body.string_value):
                    raise ContractError("Unfiltered operational event payload rejected")
                if not now_ns - 900 * 10**9 <= record.time_unix_nano <= upper:
                    raise ContractError("Operational event outside the ingestion window")
                event = WorkloadHealthEvent(producer.scope, producer.deployment_digest,
                                            record.trace_id.hex(), record.span_id.hex(),
                                            record.time_unix_nano, record.event_name)
                key = (event.scope, event.deployment_digest, event.trace_id, event.span_id)
                if key in output and output[key] != event:
                    raise ContractError("Conflicting operational health events for one span")
                output[key] = event
    return tuple(output.values())
