"""Exercise native Prometheus and Alertmanager on a disposable internal network."""

import argparse
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlencode
from uuid import uuid4

from sova.service.prometheus_alert_rules import alert_rules
from sova.service.prometheus_samples import (
    ATTACHMENT_ALERT, ATTACHMENT_ROUTE, HEALTH_ALERTS, SAMPLED_HEALTH_METRIC, _observe, _query, sampled_health_labels,
)
from sova.domain.contracts import ResourceScope


ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "deploy/observability/metrics"


def docker(*args, check=True, stdin=None):
    return subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True, check=check, timeout=30)


def mount(source, path, *, readonly=True):
    return ["--mount", f"type=bind,src={source},dst={path}" + (",readonly" if readonly else "")]


def otlp_payload(path, revision):
    from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
    from opentelemetry.proto.metrics.v1.metrics_pb2 import AGGREGATION_TEMPORALITY_CUMULATIVE

    request = ExportMetricsServiceRequest()
    workload = request.resource_metrics.add()
    for label, value in sampled_health_labels(ResourceScope("tenant-qualification", "orders", "source", "app"),
                                               revision).items():
        if label.startswith("sova_"):
            workload.resource.attributes.add(key=label.replace("_", ".")).value.string_value = value
    series = workload.scope_metrics.add().metrics.add(name=SAMPLED_HEALTH_METRIC.removesuffix("_total"))
    series.sum.aggregation_temporality = AGGREGATION_TEMPORALITY_CUMULATIVE
    series.sum.is_monotonic = True
    now = time.time_ns()
    for status, before, after in (("200", 10, 11), ("503", 0, 4)):
        for offset, value in ((60, before), (50, after)):
            point = series.sum.data_points.add(start_time_unix_nano=now - 100_000_000_000,
                                              time_unix_nano=now - offset * 1_000_000_000, as_int=value)
            point.attributes.add(key="http.route").value.string_value = "/health"
            point.attributes.add(key="http.response.status_code").value.string_value = status
    path.write_bytes(request.SerializeToString())


SEND = """
import http.client, ssl, sys, urllib.error, urllib.request
ctx = ssl.create_default_context(cafile='/tls/ca.pem')
if sys.argv[2] != 'anonymous':
    ctx.load_cert_chain('/tls/' + sys.argv[2] + '.pem', '/tls/' + sys.argv[2] + '.key')
client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
trace = sys.argv[3] == 'trace'
payload = '/exchange/health.pb' if trace else '/exchange/metrics.pb'
data = open(payload, 'rb').read() if sys.argv[3] in ('otlp', 'trace') else (b'{}' if sys.argv[3] == 'json' else None)
headers = {'Content-Type':'application/x-protobuf' if sys.argv[3] in ('otlp', 'trace') else 'application/json'}
if trace:
    headers['Authorization'] = 'Bearer ' + open('/exchange/source.token').read().strip()
req = urllib.request.Request(sys.argv[1], data, headers=headers)
try:
    with client.open(req, timeout=3) as response:
        print(response.read(32769).decode() if sys.argv[3] == 'query' else response.status)
except urllib.error.HTTPError as exc:
    print(exc.code)
except (urllib.error.URLError, ssl.SSLError, http.client.RemoteDisconnected, TimeoutError):
    print('tls_or_transport_denied')
"""


def main(argv=None, *, capture_http=None, attachments=False):
    sys.path.insert(0, str(ROOT / "tests/integration"))
    from test_otel_collector_runtime import certificates

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", required=True, type=Path)
    for label in ("prometheus", "alertmanager", "python", "haproxy"):
        parser.add_argument("--" + label, required=True)
    parser.add_argument("--collector")
    args = parser.parse_args(argv)
    if bool(args.collector) != bool(capture_http):
        parser.error("A Collector image and an owned HTTP workload must be supplied together")
    images = {name: getattr(args, name) for name in ("prometheus", "alertmanager", "python", "haproxy", "collector")
              if getattr(args, name) is not None}
    for image in images.values():
        if not re.fullmatch(r"(?:[a-z0-9./_-]+@)?sha256:[0-9a-f]{64}", image):
            parser.error("Exactly pinned local test images are required")
    args.artifacts.mkdir(mode=0o700)
    out = args.artifacts.resolve()
    route = ATTACHMENT_ROUTE if attachments else "/health"
    alert_name = ATTACHMENT_ALERT if attachments else HEALTH_ALERTS[0]
    owner = "sova-alert-" + uuid4().hex[:12]
    result = {"images": images,
              "selected_alert": alert_name, "shared_environment_used": False, "qualification_issued": False}
    uid = f"{os.getuid()}:{os.getgid()}"

    try:
        with TemporaryDirectory(prefix="sova-alert-") as directory, ExitStack() as cleanup:
            private = Path(directory)
            tls = private / "tls"
            certificates(tls, extra_names=("alertmanager", "alertmanager-client", "prometheus", "receiver"))
            collector_tls, observer_tls = private / "collector-tls", private / "observer-tls"
            certificates(collector_tls)
            certificates(observer_tls)
            if collector_tls.joinpath("ca.pem").read_bytes() == observer_tls.joinpath("ca.pem").read_bytes():
                raise RuntimeError("Collector and observer trust roots must differ")
            config = private / "config"
            config.mkdir(mode=0o700)
            exchange = private / "exchange"
            exchange.mkdir(mode=0o700)
            (config / "url").write_text("https://receiver.sova.internal:9443/alerts\n")
            listener = tls / "prometheus-listener.pem"
            listener.write_bytes((tls / "prometheus.pem").read_bytes() + (tls / "prometheus.key").read_bytes())
            listener.chmod(0o600)
            now = datetime.now(UTC)
            revision = "a" * 64
            reg = {"version": 1, "tenant_id": "tenant-qualification", "bindings": [
                {"application_id": "orders", "environment_id": "source", "resource_id": "app",
                 "deployment_digest": revision, "valid_until": (now + timedelta(minutes=5)).isoformat(),
                 "attachment_errors": attachments}]}
            rules = alert_rules(reg, now=now)
            (config / "prometheus.yml").write_text((CONFIG / "prometheus.yml").read_text() + "\n" +
                                                   (CONFIG / "prometheus-alerting.yml").read_text())
            (config / "rules.json").write_text(json.dumps(rules))
            result["rules_sha256"] = hashlib.sha256((config / "rules.json").read_bytes()).hexdigest()

            docker("network", "create", "--internal", "--label", "sova.qualification=" + owner, owner)
            cleanup.callback(docker, "network", "rm", owner)

            def run(role, image, command, mounts, *, flags=(), peer=None):
                name = owner + "-" + role
                alias = role + ".sova.internal"
                result[role] = name

                def remove():
                    existing = docker("inspect", "--format", '{{index .Config.Labels "sova.qualification"}}', name,
                                      check=False)
                    if existing.returncode != 0:
                        return
                    if existing.stdout.strip() != owner:
                        raise RuntimeError("Refusing to remove an unowned alert container")
                    logs = docker("logs", name, check=False)
                    (out / (role + ".log")).write_text(logs.stdout + logs.stderr)
                    docker("rm", "-f", name)
                cleanup.callback(remove)
                network = ("--network", owner, "--network-alias", alias) if peer is None else ("--network", "container:" + peer)
                docker("run", "-d", "--pull", "never", "--name", name, "--label", "sova.qualification=" + owner,
                       *network, "--user", uid,
                       "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--pids-limit", "64",
                       "--memory", "384m", "--cpus", "0.6", *mounts, *flags, image, *command)
                return name

            def files(mapping):
                return [arg for source, destination in mapping.items() for arg in mount(source, destination)]

            receiver = run("receiver", args.python, ["/scripts/receiver.py"], files({
                ROOT / "tests/qualification_alert_receiver.py": "/scripts/receiver.py",
                **{tls / name: "/tls/" + name for name in ("ca.pem", "receiver.pem", "receiver.key",
                                                             "metrics-collector.pem", "metrics-collector.key",
                                                             "producer.pem", "producer.key")},
                **{collector_tls / ("metrics-collector." + suffix): "/tls/collector." + suffix for suffix in ("pem", "key")},
                **{observer_tls / ("observer." + suffix): "/tls/observer." + suffix for suffix in ("pem", "key")},
            }) + mount(out, "/proof", readonly=False) + mount(exchange, "/exchange"), flags=("--entrypoint", "python3"))
            run("alertmanager", args.alertmanager, ["--config.file=/config/alertmanager.yml", "--storage.path=/state",
                "--web.config.file=/config/web.yml", "--cluster.listen-address="], files({
                CONFIG / "alertmanager.yml": "/config/alertmanager.yml",
                CONFIG / "alertmanager-web.yml": "/config/web.yml", config / "url": "/secrets/workload-alert-webhook-url",
                tls / "alertmanager.pem": "/tls/alertmanager-server.pem", tls / "alertmanager.key": "/tls/alertmanager-server.key",
                tls / "alertmanager-client.pem": "/tls/alertmanager-client.pem",
                tls / "alertmanager-client.key": "/tls/alertmanager-client.key",
            }) + mount(tls / "ca.pem", "/tls/receiver-ca.pem") + mount(tls / "ca.pem", "/tls/prometheus-ca.pem"),
                flags=("--tmpfs", f"/state:rw,nosuid,noexec,size=16m,uid={os.getuid()},gid={os.getgid()},mode=0700"))
            prometheus = run("prometheus", args.prometheus, ["--config.file=/config/prometheus.yml", "--storage.tsdb.path=/state",
                "--web.listen-address=127.0.0.1:9090", "--web.enable-otlp-receiver", "--storage.tsdb.retention.size=32MB"], files({
                config / "prometheus.yml": "/config/prometheus.yml", config / "rules.json": "/rules/workload-health.json",
                tls / "prometheus.pem": "/tls/prometheus-client.pem", tls / "prometheus.key": "/tls/prometheus-client.key",
            }) + mount(tls / "ca.pem", "/tls/alertmanager-ca.pem"),
                flags=("--tmpfs", f"/state:rw,nosuid,noexec,size=64m,uid={os.getuid()},gid={os.getgid()},mode=0700"))
            run("metrics-proxy", args.haproxy, ["-W", "-db", "-f", "/config/haproxy.cfg"], files({
                CONFIG / "haproxy.cfg": "/config/haproxy.cfg",
                listener: "/tls/collector-listener.pem",
                collector_tls / "ca.pem": "/tls/collector-ca.pem",
                observer_tls / "ca.pem": "/tls/observer-ca.pem",
            }) + mount(listener, "/tls/observer-listener.pem"), flags=("--entrypoint", "haproxy"), peer=prometheus)

            if args.collector:
                from sova.adapters.otel_collector import TelemetryProducer, collector_configuration

                routes = ("/health", route) if attachments else (route,)
                producer = TelemetryProducer("source", ResourceScope("tenant-qualification", "orders", "source", "app"),
                    revision, 4318, "/secrets/source.token", routes, now + timedelta(minutes=5),
                    operational_signals=True)
                tokens = private / "secrets"
                tokens.mkdir(mode=0o700)
                for token in (exchange / "source.token", tokens / "backend.token", tokens / "metrics-backend.token"):
                    token.touch(mode=0o600)
                    token.write_text(secrets.token_hex(32))
                profile = collector_configuration((producer,), backend_endpoint="https://receiver.sova.internal:9443",
                    metrics_backend_endpoint="https://prometheus.sova.internal:9443/api/v1/otlp", now=now)
                collector_config = config / "collector.json"
                collector_config.write_text(json.dumps(profile))
                run("collector", args.collector, ["--config=/config/collector.json"], files({
                    collector_config: "/config/collector.json",
                    exchange / "source.token": "/secrets/source.token",
                    tokens / "backend.token": "/secrets/backend.token",
                    tokens / "metrics-backend.token": "/secrets/metrics-backend.token",
                    **{tls / name: "/tls/" + name for name in ("ca.pem", "collector.pem", "collector.key")},
                    collector_tls / "metrics-collector.pem": "/tls/metrics-client.pem",
                    collector_tls / "metrics-collector.key": "/tls/metrics-client.key",
                }) + mount(tls / "ca.pem", "/tls/metrics-ca.pem"))

            def send(host, port, path, mode, *, client="metrics-collector"):
                return docker("exec", receiver, "python3", "-c", SEND,
                              f"https://{host}.sova.internal:{port}/{path}", client, mode).stdout.strip()

            start = time.monotonic()
            deadline = start + 40
            while send("prometheus", 9444, "-/ready", "get", client="observer") != "200":
                if time.monotonic() >= deadline:
                    raise RuntimeError("Private Prometheus readiness timed out")
                time.sleep(.25)
            result["unauthenticated_receiver"] = send("receiver", 9443, "alerts", "json", client="anonymous")
            result["wrong_receiver_identity"] = send("receiver", 9443, "alerts", "json")
            result["wrong_alertmanager_identity"] = send("alertmanager", 9093, "-/ready", "get")
            assert result["unauthenticated_receiver"] == result["wrong_alertmanager_identity"] == "tls_or_transport_denied"
            assert result["wrong_receiver_identity"] == "403"
            otlp_payload(exchange / "metrics.pb", revision)
            ingest_path = "api/v1/otlp/v1/metrics"
            limits = {
                "observer_on_ingest": send("prometheus", 9443, ingest_path, "otlp", client="observer"),
                "collector_on_observer": send("prometheus", 9444, "api/v1/query", "get", client="collector"),
                "collector_query_denied": send("prometheus", 9443, "api/v1/query", "get", client="collector"),
                "observer_post_denied": send("prometheus", 9444, ingest_path, "otlp", client="observer"),
                "observer_admin_denied": send("prometheus", 9444, "api/v1/admin/tsdb/snapshot", "get", client="observer"),
                "direct_backend_denied": send("prometheus", 9090, "-/ready", "get", client="observer"),
            }
            assert limits == {"observer_on_ingest": "tls_or_transport_denied", "collector_on_observer": "tls_or_transport_denied",
                "collector_query_denied": "403", "observer_post_denied": "403", "observer_admin_denied": "403",
                "direct_backend_denied": "tls_or_transport_denied"}, limits
            result["separate_prometheus_roles"] = limits
            if capture_http:
                statuses = []

                def send_sample(phase):
                    payload, responses = capture_http(phase)
                    (exchange / "health.pb").write_bytes(payload)
                    outcome = send("collector", 4318, "v1/traces", "trace", client="producer")
                    assert outcome == "200", outcome
                    statuses.extend(responses)

                send_sample("healthy")
                send_sample("first-failure")
                # The real span-metrics connector needs two distinct flushes for increase().
                time.sleep(6)
                send_sample("repeated-failure")
                send_sample("recovered")
                result["application_http_responses"] = statuses
                result["source_samples"] = "application-http-through-collector"
                result["application_route"] = route
            else:
                otlp_payload(exchange / "metrics.pb", revision)
                assert send("prometheus", 9443, ingest_path, "otlp", client="collector") == "200"
                result["source_samples"] = "synthetic-otlp"
            deadline = time.monotonic() + (185 if capture_http else 125)
            evidence = out / "notifications.jsonl"
            labels = sampled_health_labels(ResourceScope("tenant-qualification", "orders", "source", "app"), revision)
            saw_pending, saw_firing = False, False
            while time.monotonic() < deadline:
                try:
                    records = [json.loads(line) for line in evidence.read_text().splitlines()]
                except (FileNotFoundError, ValueError):
                    records = []
                at = time.time()
                output = send("prometheus", 9444, "api/v1/query?" + urlencode({"query": _query(labels), "time": at}),
                              "query", client="observer")
                _, projected = _observe(json.loads(output), labels, at)
                selected = next((item["state"] for item in projected["active"] if item["name"] == alert_name), None)
                saw_pending |= selected == "pending"
                saw_firing |= selected == "firing"
                if attachments:
                    assert all(item["name"] != HEALTH_ALERTS[0] for item in projected["active"])
                relevant = [(row["status"], row["http_status"]) for row in records if row["alert"] == alert_name]
                if relevant[:3] == [("firing", 503), ("firing", 204), ("resolved", 204)]:
                    result["delivery"] = relevant
                    result["scoped_api_firing_seen"] = saw_firing
                    result["scoped_api_pending_seen"] = saw_pending
                    result["scoped_api_after_resolution"] = projected
                    assert saw_firing and projected["evaluation"] == "observed" and selected is None
                    break
                time.sleep(2)
            else:
                raise RuntimeError(f"Missing firing, repeated delivery or resolution: {relevant}")
    finally:
        result["network_removed"] = docker("network", "inspect", owner, check=False).returncode != 0
        result["containers_removed"] = all(docker("inspect", result[role], check=False).returncode != 0
            for role in (*images, "metrics-proxy", "receiver") if role in result)
        (out / "qualification.json").write_text(json.dumps(result, indent=2) + "\n")
    assert result["network_removed"] and result["containers_removed"]


if __name__ == "__main__":
    main()
