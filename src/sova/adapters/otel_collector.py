"""Generate a bounded standard Collector configuration, not a custom collector.

Receiver authentication is separate per registered producer. Client-supplied
resource labels are replaced, not trusted. Deployers still owe CNI/egress,
secret delivery/rotation, host isolation and HA qualification. This configuration
exports to an authenticated HTTPS backend; it never writes raw OTLP to disk.
"""

from dataclasses import dataclass
from datetime import datetime
import json
import re
from urllib.parse import urlsplit

from sova.domain.contracts import ContractError, ResourceScope, digest, utc
from sova.domain.telemetry import OPERATIONAL_EVENTS


COLLECTOR_IMAGE = "otel/opentelemetry-collector-contrib@sha256:340c9ca6a36617084c6661bdc4f0fe92b7cda5a805d61673ec8db375fddc522b"


@dataclass(frozen=True, slots=True)
class TelemetryProducer:
    producer_id: str
    scope: ResourceScope
    deployment_digest: str
    port: int
    token_file: str
    routes: tuple[str, ...]
    valid_until: datetime
    operational_signals: bool = False

    def __post_init__(self):
        if (
            type(self.producer_id) is not str
            or not re.fullmatch("[a-z][a-z0-9_-]{0,31}", self.producer_id)
            or not isinstance(self.scope, ResourceScope)
        ):
            raise ContractError("Registered telemetry producer identity required")
        digest(self.deployment_digest)
        if type(self.port) is not int or not 1024 <= self.port <= 65535:
            raise ContractError("Bounded producer listener port required")
        if type(self.token_file) is not str or not re.fullmatch(
            r"/secrets/[a-z0-9_-]{1,64}\.token", self.token_file
        ):
            raise ContractError("Fixed mounted telemetry token filename required")
        if (
            type(self.routes) is not tuple
            or not 1 <= len(self.routes) <= 64
            or len(set(self.routes)) != len(self.routes)
        ):
            raise ContractError("Explicit unique route templates required")
        for route in self.routes:
            if type(route) is not str or not re.fullmatch(
                r"/[A-Za-z0-9_/{}/.-]{0,127}", route
            ):
                raise ContractError("Bounded route template required")
        if type(self.operational_signals) is not bool:
            raise ContractError("Operational signal opt-in must be boolean")
        object.__setattr__(self, "valid_until", utc(self.valid_until))

    @property
    def labels(self):
        return {
            "sova.tenant.id": self.scope.tenant_id,
            "sova.application.id": self.scope.application_id,
            "sova.environment.id": self.scope.environment_id,
            "sova.resource.id": self.scope.resource_id,
            "sova.deployment.digest": self.deployment_digest,
            "service.name": "consultation",
        }


def _scope_statements(producer):
    return [
        "keep_keys(resource.attributes, [])",
        'set(instrumentation_scope.name, "sova.registered-workload")',
        'set(instrumentation_scope.version, "1")',
        "keep_keys(instrumentation_scope.attributes, [])",
        *(f"set(resource.attributes[{json.dumps(key)}], {json.dumps(value)})"
          for key, value in producer.labels.items()),
    ]


def _add_operational_signals(config, producer, receiver, trace_pipeline, metrics_exporter):
    suffix = producer.producer_id
    reject, clean = "filter/operational-" + suffix, "transform/operational-" + suffix
    connector = "spanmetrics/" + suffix
    events = " or ".join(f'log.event_name == {json.dumps(code)}' for code in OPERATIONAL_EVENTS)
    config["processors"][reject] = {"error_mode": "propagate", "log_conditions": [f"not ({events})"]}
    config["processors"][clean] = {"error_mode": "propagate", "log_statements": [{
        "context": "log", "statements": [
            'set(body, "")', 'set(severity_text, "")', "set(severity_number, 0)", "set(flags, 0)",
            "keep_keys(attributes, [])", *_scope_statements(producer),
        ],
    }]}
    config.setdefault("connectors", {})[connector] = {
        "namespace": "sova.sampled_http",
        "add_resource_attributes": True,
        "aggregation_cardinality_limit": 256,
        "resource_metrics_cache_size": 1,
        "metrics_flush_interval": "2s",
        "metrics_expiration": "60s",
        "exemplars": {"enabled": False},
        "exclude_dimensions": ["span.name", "span.kind", "status.code"],
        "dimensions": [{"name": "http.route"}, {"name": "http.response.status_code"}],
        "histogram": {"unit": "ms", "explicit": {"buckets": ["5ms", "25ms", "100ms", "500ms", "2s", "10s"]}},
    }
    trace_pipeline["exporters"].append(connector)
    pipelines = config["service"]["pipelines"]
    pipelines["logs/" + suffix] = {"receivers": [receiver], "processors": ["memory_limiter", reject, clean, "batch"],
                                   "exporters": ["otlp_http/backend"]}
    pipelines["metrics/" + suffix] = {"receivers": [connector], "processors": ["memory_limiter", "batch"],
                                      "exporters": [metrics_exporter]}


def _require_backend(endpoint):
    if type(endpoint) is not str or not 1 <= len(endpoint) <= 512 or any(c.isspace() for c in endpoint):
        raise ContractError("Registered HTTPS telemetry backend required")
    try:
        parsed = urlsplit(endpoint)
        port = parsed.port
    except ValueError:
        raise ContractError("Registered HTTPS telemetry backend required") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment or port == 0
            or any(c in endpoint for c in "\\?#")):
        raise ContractError("Registered HTTPS telemetry backend required")
    return parsed


def collector_configuration(producers, *, backend_endpoint, now, metrics_backend_endpoint=None):
    if (
        type(producers) is not tuple
        or not 1 <= len(producers) <= 16
        or any(not isinstance(p, TelemetryProducer) for p in producers)
    ):
        raise ContractError("Bounded immutable producer registrations required")
    if any(
        len({getattr(p, key) for p in producers}) != len(producers)
        for key in ("producer_id", "port", "token_file", "scope")
    ):
        raise ContractError(
            "Producer IDs, scopes, listeners and credentials must be distinct"
        )
    if any(utc(now) >= p.valid_until for p in producers):
        raise ContractError("Expired telemetry producer registration")
    backend = _require_backend(backend_endpoint)
    metrics = _require_backend(metrics_backend_endpoint) if metrics_backend_endpoint is not None else None
    if metrics is not None and (
        (metrics.hostname, metrics.port or 443) == (backend.hostname, backend.port or 443)
        or not any(p.operational_signals for p in producers)
    ):
        raise ContractError("Metrics export requires an independent destination and enabled signals")
    config = {
        "extensions": {
            "bearertokenauth/backend": {"filename": "/secrets/backend.token"}
        },
        "receivers": {},
        "processors": {
            "memory_limiter": {
                "check_interval": "1s",
                "limit_mib": 64,
                "spike_limit_mib": 16,
            },
            "batch": {
                "timeout": "200ms",
                "send_batch_size": 64,
                "send_batch_max_size": 128,
            },
        },
        "exporters": {
            "otlp_http/backend": {
                "endpoint": backend_endpoint,
                "compression": "none",
                "auth": {"authenticator": "bearertokenauth/backend"},
                "tls": {
                    "ca_file": "/tls/ca.pem",
                    "cert_file": "/tls/collector.pem",
                    "key_file": "/tls/collector.key",
                },
                "timeout": "3s",
                "sending_queue": {
                    "enabled": True,
                    "queue_size": 64,
                    "num_consumers": 1,
                },
                "retry_on_failure": {
                    "enabled": True,
                    "initial_interval": "1s",
                    "max_interval": "2s",
                    "max_elapsed_time": "5s",
                },
            }
        },
        "service": {
            "extensions": ["bearertokenauth/backend"],
            "pipelines": {},
            "telemetry": {"logs": {"level": "warn"}},
        },
    }
    metrics_exporter = "otlp_http/backend"
    if metrics is not None:
        metrics_exporter = "otlp_http/metrics"
        config["extensions"]["bearertokenauth/metrics"] = {"filename": "/secrets/metrics-backend.token"}
        config["service"]["extensions"].append("bearertokenauth/metrics")
        config["exporters"][metrics_exporter] = config["exporters"]["otlp_http/backend"] | {
            "endpoint": metrics_backend_endpoint,
            "auth": {"authenticator": "bearertokenauth/metrics"},
            "tls": {"ca_file": "/tls/metrics-ca.pem", "cert_file": "/tls/metrics-client.pem",
                    "key_file": "/tls/metrics-client.key"},
        }
    for p in producers:
        suffix = p.producer_id
        auth = "bearertokenauth/" + suffix
        receiver = "otlp/" + suffix
        reject = "filter/" + suffix
        clean = "transform/" + suffix
        config["extensions"][auth] = {"filename": p.token_file}
        config["service"]["extensions"].append(auth)
        config["receivers"][receiver] = {
            "protocols": {
                "http": {
                    "endpoint": f"0.0.0.0:{p.port}",
                    "auth": {"authenticator": auth},
                    "tls": {
                        "cert_file": "/tls/collector.pem",
                        "key_file": "/tls/collector.key",
                        "client_ca_file": "/tls/ca.pem",
                    },
                }
            }
        }
        route_allow = " or ".join(
            f'span.attributes["http.route"] == {json.dumps(route)}'
            for route in p.routes
        )
        method_allow = " or ".join(
            f'span.attributes["http.request.method"] == {json.dumps(method)}'
            for method in ("GET", "POST", "PUT", "DELETE", "HEAD")
        )
        config["processors"][reject] = {
            "error_mode": "propagate",
            "trace_conditions": [
                "span.kind != SPAN_KIND_SERVER",
                "Len(span.events) > 0",
                "Len(span.links) > 0",
                f"not ({route_allow})",
                f"not ({method_allow})",
                'not IsInt(span.attributes["http.response.status_code"])',
                'span.attributes["http.response.status_code"] < 100 or span.attributes["http.response.status_code"] > 599',
            ],
        }
        statements = [
            'set(name, "HTTP")',
            'set(trace_state, "")',
            'set(status.message, "")',
            'keep_keys(attributes, ["http.route", "http.request.method", "http.response.status_code"])',
            *_scope_statements(p),
        ]
        config["processors"][clean] = {
            "error_mode": "propagate",
            "trace_statements": [{"context": "span", "statements": statements}],
        }
        trace_pipeline = {
            "receivers": [receiver],
            "processors": ["memory_limiter", reject, clean, "batch"],
            "exporters": ["otlp_http/backend"],
        }
        config["service"]["pipelines"]["traces/" + suffix] = trace_pipeline
        if p.operational_signals:
            _add_operational_signals(config, p, receiver, trace_pipeline, metrics_exporter)
    return config
