"""Read bounded, currently registered sampled metrics over dedicated mTLS."""

import asyncio
from datetime import timedelta
import hashlib
import json
import math
from pathlib import Path
import re
import ssl

from sova.adapters.kubernetes.https import private_text
from sova.adapters.otel_collector import _require_backend
from sova.domain.contracts import ContractError, digest, utc
from sova.domain.json_documents import json_document


_LABELS = ("sova_tenant_id", "sova_application_id", "sova_environment_id", "sova_resource_id", "sova_deployment_digest")
SAMPLED_HEALTH_METRIC = "sova_sampled_http_calls_total"
ALERT_EVALUATION_METRIC = "sova_health_alert_evaluation"
HEALTH_ALERTS = ("SovaSampledHealthErrors", "SovaHealthTelemetryAbsent")
ATTACHMENT_ALERT = "SovaSampledAttachmentErrors"
ATTACHMENT_ROUTE = "/api/rooms/{room_id}/attachments/{attachment_id}"
_WINDOW_SECONDS = 45
_ALERT_WINDOW_SECONDS = 15
_LIMIT = 32768


def check_metrics_backend(spec):
    paths = ("ca_file", "certificate_file", "key_file")
    if type(spec) is not dict or set(spec) != {"origin", "ca_sha256", *paths}:
        raise ContractError("Exact operator-registered metrics backend required")
    origin = _require_backend(spec["origin"])
    if origin.path != "" or any(type(spec[name]) is not str or not Path(spec[name]).is_absolute() for name in paths):
        raise ContractError("Registered HTTPS origin and private credential paths required")
    digest(spec["ca_sha256"])


def _context(spec):
    ca = private_text(spec["ca_file"])
    if hashlib.sha256(ca.encode()).hexdigest() != spec["ca_sha256"]:
        raise ContractError("Registered metric observer CA differs")
    for name in ("certificate_file", "key_file"):
        private_text(spec[name])
    context = ssl.create_default_context(cadata=ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(spec["certificate_file"], spec["key_file"])
    return context


def sampled_health_labels(scope, revision):
    return dict(zip(_LABELS, (scope.tenant_id, scope.application_id, scope.environment_id, scope.resource_id, revision),
                    strict=True)) | {"http_route": "/health"}


def label_matchers(labels):
    return ",".join(key + "=" + json.dumps(value, ensure_ascii=False) for key, value in labels.items())


def _currently_sampled(selected, window):
    return f"({selected} and (time() - timestamp({selected}) <= {window}))"


def _query(labels):
    scoped = label_matchers(labels)
    alerts = 'ALERTS{' + scoped + ',alertname=~"' + "|".join(HEALTH_ALERTS) + '"}'
    attachment = labels | {"http_route": ATTACHMENT_ROUTE}
    attachment_alert = 'ALERTS{' + label_matchers(attachment) + ',alertname="' + ATTACHMENT_ALERT + '"}'
    return " or ".join((_currently_sampled(SAMPLED_HEALTH_METRIC + "{" + scoped + "}", _WINDOW_SECONDS),
                        _currently_sampled(ALERT_EVALUATION_METRIC + "{" + scoped + "}", _ALERT_WINDOW_SECONDS),
                        _currently_sampled(alerts, _ALERT_WINDOW_SECONDS),
                        _currently_sampled(attachment_alert, _ALERT_WINDOW_SECONDS)))


async def _read(spec, context, query, timestamp, transport):
    import httpx

    async with asyncio.timeout(4):
        async with httpx.AsyncClient(verify=context, transport=transport, trust_env=False, follow_redirects=False) as client:
            async with client.stream("GET", spec["origin"] + "/api/v1/query",
                                     params={"query": query, "time": str(timestamp)},
                                     headers={"accept": "application/json", "accept-encoding": "identity"}) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise ContractError("Metrics response unavailable")
                body = bytearray()
                async for chunk in response.aiter_raw(chunk_size=4096):
                    body.extend(chunk)
                    if len(body) > _LIMIT:
                        raise ContractError("Metrics response exceeds its bound")
    return json_document(body.decode(), _LIMIT)


def _rows(document):
    data = document.get("data") if type(document) is dict and document.get("status") == "success" else None
    if type(data) is not dict or data.get("resultType") != "vector":
        raise ContractError("Expected a bounded metrics vector")
    series = data.get("result")
    if type(series) is not list or len(series) > 16 + len(HEALTH_ALERTS) + 2:
        raise ContractError("Metrics vector exceeds per-workload limit")
    if any(type(row) is not dict or type(row.get("metric")) is not dict for row in series):
        raise ContractError("Invalid sampled metric row")
    return series


def _row_sample(row, labels, requested_at):
    metric, value = row["metric"], row.get("value")
    if any(metric.get(key) != expected for key, expected in labels.items()):
        raise ContractError("Metric scope or deployment differs")
    if (type(value) is not list or len(value) != 2 or type(value[0]) not in (int, float)
            or not math.isfinite(value[0]) or abs(value[0] - requested_at) > 0.01 or type(value[1]) is not str):
        raise ContractError("Invalid sampled metric value")
    return metric, value[1]


def _series(document, labels, requested_at):
    series = _rows(document)
    if len(series) > 16:
        raise ContractError("Too many status counter series")
    statuses = {}
    for row in series:
        metric, value = _row_sample(row, labels, requested_at)
        if metric.get("__name__") != SAMPLED_HEALTH_METRIC:
            raise ContractError("Metric scope or deployment differs")
        status = metric.get("http_response_status_code")
        if (not re.fullmatch(r"[0-9]{1,12}", value)
                or type(status) is not str or not re.fullmatch(r"[1-5][0-9]{2}", status) or status in statuses):
            raise ContractError("Ambiguous or invalid sampled counter")
        statuses[status] = int(value)
    return [{"http_status": int(key), "sampled_count": count} for key, count in sorted(statuses.items())]


def _observe(document, labels, requested_at):
    active = {}
    evaluated = False
    counters = []
    for row in _rows(document):
        metric_name = row["metric"].get("__name__")
        alert = row["metric"].get("alertname")
        expected = labels | {"http_route": ATTACHMENT_ROUTE} if metric_name == "ALERTS" and alert == ATTACHMENT_ALERT else labels
        metric, value = _row_sample(row, expected, requested_at)
        if metric_name == SAMPLED_HEALTH_METRIC:
            counters.append(row)
            continue
        if metric_name == ALERT_EVALUATION_METRIC and value == "1" and not evaluated:
            evaluated = True
            continue
        name, state = metric.get("alertname"), metric.get("alertstate")
        if (metric_name != "ALERTS" or value != "1" or name not in (*HEALTH_ALERTS, ATTACHMENT_ALERT)
                or state not in ("pending", "firing") or name in active):
            raise ContractError("Unknown or ambiguous workload alert observation")
        active[name] = state
    points = _series({"status": "success", "data": {"resultType": "vector", "result": counters}}, labels, requested_at)
    return points, {"evaluation": "observed" if evaluated else "unverified",
                    "active": [{"name": name, "state": state} for name, state in sorted(active.items())] if evaluated else []}


def read_prometheus_samples(spec, bindings, *, clock, transport=None):
    import httpx

    started = utc(clock())
    resources = []
    expires = started + timedelta(seconds=20)
    try:
        check_metrics_backend(spec)
        context = _context(spec)
    except (ContractError, ValueError, OSError):
        context = None
    for scope, (revision, deadline) in bindings.items():
        row = {"environment_id": scope.environment_id, "resource_id": scope.resource_id,
               "deployment_digest": revision, "status": "unavailable", "counts": [],
               "alerts": {"evaluation": "unverified", "active": []}}
        now = utc(clock())
        if now >= deadline:
            row["status"] = "expired"
        elif context is not None and started <= now < started + timedelta(seconds=8):
            try:
                labels = sampled_health_labels(scope, revision)
                raw = asyncio.run(_read(spec, context, _query(labels), now.timestamp(), transport))
                rows, alerts = _observe(raw, labels, now.timestamp())
                finish = utc(clock())
                if now <= finish < min(deadline, started + timedelta(seconds=8)):
                    row.update(status="observed" if rows else "empty", counts=rows, alerts=alerts)
                    expires = min(expires, deadline)
            except (ContractError, httpx.HTTPError, ValueError, OSError):
                pass
        resources.append(row)
    return {"source": "prometheus_sampled_http", "authorizes_execution": False,
            "observed_at": started.isoformat(), "valid_until": expires.isoformat(),
            "workloads": resources}
