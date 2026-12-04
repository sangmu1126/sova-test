"""Per-run HTTP client telemetry for the personal AWS and GCP trial."""

from datetime import UTC, datetime, timedelta
from threading import Lock

from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind

from sova.domain.contracts import ResourceScope
from sova.domain.telemetry import normalize_http_span, observation_window

PROBE_COUNT = 12


class DirectCloudMonitor:
    def __init__(self, *, tenant, application, run_id, providers, bundle):
        self.tenant, self.application, self.run_id = tenant, application, run_id
        self.providers = dict(zip(("source", "target"), providers, strict=True))
        self.bundle = bundle.removeprefix("sha256:")
        self.started = datetime.now(UTC)
        self.phase = "before"
        self.exporter = InMemorySpanExporter()
        self.tracing = TracerProvider()
        self.tracing.add_span_processor(SimpleSpanProcessor(self.exporter))
        self.tracer = self.tracing.get_tracer("sova.direct_cloud_qualification")
        self.attempts = 0
        self.lock = Lock()

    def request(self, cloud_request, side, method, path, *, kind, **kwargs):
        route = path.partition("?")[0]
        with self.lock:
            if self.attempts >= 64:
                raise RuntimeError("Direct-cloud monitoring sample limit reached")
            self.attempts += 1
        attrs = {"http.route": route, "http.request.method": method,
                 "sova.provider": self.providers[side], "sova.measurement.kind": kind,
                 "sova.migration.phase": self.phase if kind == "orders" else "baseline"}
        # Do not capture request headers, query values, response bodies or exception strings.
        with self.tracer.start_as_current_span("http canary", kind=SpanKind.CLIENT, attributes=attrs,
                                               record_exception=False, set_status_on_exception=False) as span:
            try:
                response = cloud_request(side, method, path, **kwargs)
            except Exception:
                span.set_attribute("sova.transport_failure", True)
                raise
            span.set_attribute("http.response.status_code", response[0])
            return response

    def snapshot(self, write_windows):
        final_spans = self.exporter.get_finished_spans()
        now = datetime.now(UTC)
        groups = {}
        for span in final_spans:
            attrs = span.attributes
            key = attrs["sova.provider"], attrs["sova.measurement.kind"], attrs["sova.migration.phase"]
            groups.setdefault(key, []).append(span)
        windows = []
        for (provider, kind, phase), spans in sorted(groups.items()):
            scope = ResourceScope(self.tenant, self.application, provider, "private-https-canary")
            status_spans = tuple(normalize_http_span({
                "trace_id": f"{span.context.trace_id:032x}", "span_id": f"{span.context.span_id:016x}",
                "start_ns": span.start_time, "end_ns": span.end_time, "attributes": dict(span.attributes),
            }, scope=scope, deployment_digest=self.bundle, allowed_routes=("/healthz", "/orders"))
                for span in spans if "http.response.status_code" in span.attributes)
            window = observation_window(
                status_spans, scope=scope, deployment_digest=self.bundle, start=self.started,
                end=now, observed_at=now, valid_until=now + timedelta(minutes=5), now=now,
                dropped_count=None,
            )
            windows.append({
                "provider": provider, "kind": kind, "phase": phase, "attempts": len(spans),
                "responses": window["observed_requests"], "http_5xx": window["observed_failures"],
                "transport_failures": len(spans) - window["observed_requests"],
                "response_p95_ms": window["observed_p95_ms"],
            })
        self.tracing.shutdown()
        return {
            "version": 1, "tenant_id": self.tenant, "application_id": self.application,
            "run_id": self.run_id, "observed_at": now.isoformat(), "method": "otel_client_sdk",
            "workload_digest": self.bundle, "unreconciled_attempts": self.attempts - len(final_spans),
            "windows": windows, "write_windows_ms": write_windows,
        }
