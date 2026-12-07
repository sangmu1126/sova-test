"""Actual OTel SDK instrumentation with explicit resource identity and bounded output.

No automatic HTTP headers, URLs, SQL, exception messages, prompts, customer IDs,
or message bodies are recorded. Collector loss is reported, not hidden.
"""

import json
import os
from collections import deque
from pathlib import Path
from threading import Lock
from time import time_ns
from urllib.parse import urlsplit

import requests
from opentelemetry.sdk._logs import LoggerProvider
from opentelemetry.sdk._logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SpanExporter,
    SpanExportResult,
    SimpleSpanProcessor,
)
from opentelemetry.trace import SpanKind

from .private_files import private_text


class BoundedSpans(SpanExporter):
    def __init__(self, capacity=2048):
        self.rows = deque(maxlen=capacity)
        self.dropped = 0
        self.lock = Lock()

    def export(self, spans):
        with self.lock:
            for span in spans:
                if span.kind != SpanKind.SERVER:
                    continue
                if len(self.rows) == self.rows.maxlen:
                    self.dropped += 1
                self.rows.append(
                    {
                        "trace_id": f"{span.context.trace_id:032x}",
                        "span_id": f"{span.context.span_id:016x}",
                        "start_ns": span.start_time,
                        "end_ns": span.end_time,
                        "attributes": {
                            key: value
                            for key, value in span.attributes.items()
                            if key
                            in {
                                "http.route",
                                "http.request.method",
                                "http.response.status_code",
                            }
                        },
                    }
                )
        return SpanExportResult.SUCCESS

    def snapshot(self):
        with self.lock:
            return {
                "spans": list(self.rows),
                "dropped_count": self.dropped,
                "sampled": True,
            }

    def shutdown(self):
        pass


class WorkloadTelemetry:
    def __init__(
        self, *, application_id, environment, deployment_revision, exporter=None, log_exporter=None
    ):
        self.buffer = BoundedSpans()
        resource = Resource({
            "service.name": "consultation",
            "sova.application.id": application_id,
            "deployment.environment.name": environment,
            "service.version": deployment_revision,
        })
        self.provider = TracerProvider(resource=resource)
        self.log_provider = None
        self.logger = None
        self.health_lock = Lock()
        self.healthy = None
        if log_exporter is not None:
            self.log_provider = LoggerProvider(resource=resource, shutdown_on_exit=False)
            self.log_provider.add_log_record_processor(BatchLogRecordProcessor(
                log_exporter, max_queue_size=64, max_export_batch_size=16,
                schedule_delay_millis=1000, export_timeout_millis=2000,
            ))
            self.logger = self.log_provider.get_logger("consultation.readiness", "1")
        self.provider.add_span_processor(SimpleSpanProcessor(self.buffer))
        if exporter is not None:
            self.provider.add_span_processor(
                BatchSpanProcessor(
                    exporter,
                    max_queue_size=256,
                    max_export_batch_size=64,
                    schedule_delay_millis=1000,
                    export_timeout_millis=2000,
                )
            )
        self.tracer = self.provider.get_tracer("consultation.http", "1")

    def span(self, method, route):
        return self.tracer.start_as_current_span(
            method + " " + route,
            kind=SpanKind.SERVER,
            record_exception=False,
            set_status_on_exception=False,
            attributes={"http.request.method": method, "http.route": route},
        )

    def observe_health(self, status):
        if self.logger is None or (status != 200 and not 500 <= status <= 599):
            return
        healthy = status == 200
        with self.health_lock:
            if healthy == self.healthy:
                return
            event = ("sova.workload.degraded" if not healthy else
                     "sova.workload.ready" if self.healthy is None else "sova.workload.recovered")
            self.healthy = healthy
            self.logger.emit(timestamp=time_ns(), event_name=event, body="")

    def close(self):
        self.provider.shutdown()
        if self.log_provider is not None:
            self.log_provider.shutdown()


def _collector_token(path):
    token = private_text(path)
    if not 32 <= len(token) <= 4096 or any(not "!" <= char <= "~" for char in token):
        raise ValueError("Bounded collector credential required")
    return token


class _CollectorSession(requests.Session):
    def __init__(self, endpoint, token_file):
        super().__init__()
        self.trust_env = False
        self.endpoint = requests.Request("POST", endpoint).prepare().url
        self.token_file = token_file

    def send(self, request, **kwargs):
        if request.method != "POST" or request.url != self.endpoint:
            raise requests.exceptions.InvalidURL("Unregistered collector request")
        try:
            token = _collector_token(self.token_file)
        except (OSError, ValueError):
            raise requests.exceptions.InvalidHeader("Collector credential unavailable") from None
        request.headers["Authorization"] = "Bearer " + token
        response = super().send(request, **(kwargs | {"allow_redirects": False}))
        if 300 <= response.status_code <= 399:
            response.close()
            raise requests.exceptions.InvalidURL("Registered collector returned a redirect")
        return response


def configured_telemetry(*, application_id, environment, deployment_revision):
    """Pin the collector route and read the current operator-issued token per request."""
    args = {"application_id": application_id, "environment": environment, "deployment_revision": deployment_revision}
    path = os.environ.get("CONSULTATION_OTLP_CONFIG_FILE")
    if not path:
        return WorkloadTelemetry(**args)
    from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    if not Path(path).is_absolute():
        raise ValueError("Absolute private telemetry configuration path required")
    config = json.loads(private_text(path))
    if type(config) is not dict or set(config) != {"origin", "ca_file", "cert_file", "key_file", "token_file"}:
        raise ValueError("Exact collector configuration required")
    origin = config["origin"]
    if type(origin) is not str or not 1 <= len(origin) <= 255 or any(not "!" <= c <= "~" for c in origin):
        raise ValueError("Exact HTTPS collector authority required")
    parsed = urlsplit(origin)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or origin != "https://" + parsed.netloc
            or parsed.port == 0 or any(c in parsed.netloc for c in "\\%")):
        raise ValueError("Exact HTTPS collector authority required")
    paths = [config[name] for name in ("ca_file", "cert_file", "key_file", "token_file")]
    if any(type(item) is not str or not Path(item).is_absolute() for item in paths):
        raise ValueError("Absolute collector credential references required")
    ca, cert, key, token_path = paths
    _collector_token(token_path)
    private_text(key)
    options = {"certificate_file": ca, "client_certificate_file": cert, "client_key_file": key,
               "headers": {"Content-Type": "application/x-protobuf"}, "timeout": 2}
    traces, logs = origin + "/v1/traces", origin + "/v1/logs"
    return WorkloadTelemetry(**args,
        exporter=OTLPSpanExporter(endpoint=traces, session=_CollectorSession(traces, token_path), **options),
        log_exporter=OTLPLogExporter(endpoint=logs, session=_CollectorSession(logs, token_path), **options),
    )
