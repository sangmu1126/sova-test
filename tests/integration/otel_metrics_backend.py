"""Disposable, private Prometheus OTLP backend for the Collector qualification."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import time
from uuid import uuid4

import pytest


UPSTREAM = "docker.io/prom/prometheus@sha256:c523006440e714e0e53405b77e9f6ee668871d9855fc1c853fd43f5b990c34d2"


@contextmanager
def prometheus_runtime(docker, session, tmp_path, image):
    import requests

    if not re.fullmatch(r"(?:[a-z0-9./_-]+@)?sha256:[0-9a-f]{64}", image):
        pytest.fail("Metrics qualification requires an immutable Prometheus image")
    root = Path(__file__).resolve().parents[2] / "deploy/observability/metrics"
    tls = tmp_path / "tls"
    run_id = "sova-prometheus-test-" + uuid4().hex
    uid, gid = os.getuid(), os.getgid()
    volume = run_id + "-data"
    data_mount = f"type=volume,src={volume},dst=/metrics,volume-nocopy"
    options = {"verify": str(tls / "ca.pem"), "cert": (str(tls / "observer.pem"), str(tls / "observer.key")),
               "timeout": 2.0}
    docker("volume", "create", "--label", "io.sova.fixture=" + run_id, volume)
    try:
        docker("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
               "--cap-add", "CHOWN", "--user", "0:0", "--mount", data_mount, "--entrypoint", "/bin/sh",
               UPSTREAM, "-c", f"mkdir -m 0700 /metrics/data && chown {uid}:{gid} /metrics/data")
        docker("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
               "--user", f"{uid}:{gid}", "--mount", data_mount, "--entrypoint", "/bin/sh",
               UPSTREAM, "-c", "test -w /metrics/data && test -x /metrics/data")
        docker("run", "-d", "--pull", "never", "--name", run_id, "--label", "io.sova.fixture=" + run_id,
               "--user", f"{uid}:{gid}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--read-only", "--memory", "320m", "--cpus", "0.5", "-p", "127.0.0.1::9090",
               "--mount", data_mount, "--mount", f"type=bind,src={root},dst=/config,readonly",
               "--mount", f"type=bind,src={tls},dst=/tls,readonly", image,
               "--config.file=/config/prometheus.yml", "--web.config.file=/config/web.yml",
               "--web.enable-otlp-receiver", "--storage.tsdb.path=/metrics/data", "--storage.tsdb.retention.time=1d",
               "--storage.tsdb.retention.size=64MB", "--query.timeout=3s", "--query.max-concurrency=4",
               "--query.max-samples=100000")
        def mapping():
            address = docker("port", run_id, "9090/tcp").stdout.strip()
            assert re.fullmatch(r"127\.0\.0\.1:[0-9]+", address)
            return address.rsplit(":", 1)[-1]

        port = mapping()
        base = f"https://127.0.0.1:{port}"

        def ready():
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                try:
                    if session.get(base + "/-/ready", **options).status_code == 200:
                        return
                except requests.RequestException:
                    pass
                time.sleep(.15)
            pytest.fail("Own Prometheus instance did not become ready: " + docker("logs", run_id).stderr[-3000:])

        def query(at=None):
            params = {"query": 'sova_sampled_http_calls_total{sova_tenant_id="tenant-test",sova_application_id="consultation",http_route="/health",http_response_status_code="200"}'}
            if at is not None:
                params["time"] = str(at)
            response = session.get(base + "/api/v1/query", params=params, **options)
            assert response.status_code == 200
            body = response.json()
            assert body["status"] == "success" and body["data"]["resultType"] == "vector"
            return body["data"]["result"]

        def restart():
            nonlocal base
            docker("restart", "--time", "8", run_id)
            base = f"https://127.0.0.1:{mapping()}"
            session.close()
            ready()

        def observer_registration():
            ca, cert, key = (tls / filename for filename in ("ca.pem", "observer.pem", "observer.key"))
            for path in (ca, cert, key):
                path.chmod(0o600)
            return {"origin": base, "ca_file": str(ca), "ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest(),
                    "certificate_file": str(cert), "key_file": str(key)}

        ready()
        with requests.Session() as refused:
            refused.trust_env = False
            for cert in (None, (str(tls / "producer.pem"), str(tls / "producer.key"))):
                with pytest.raises(requests.ConnectionError):
                    refused.get(base + "/-/ready", **(options | {"cert": cert}))
        yield f"https://host.docker.internal:{port}/api/v1/otlp", query, restart, observer_registration
    finally:
        docker("rm", "-f", run_id, check=False)
        docker("volume", "rm", volume, check=False)
        label = "label=io.sova.fixture=" + run_id
        assert not docker("ps", "-aq", "--filter", label).stdout.strip()
        assert not docker("volume", "ls", "-q", "--filter", label).stdout.strip()
