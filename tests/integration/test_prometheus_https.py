"""Actual loopback Prometheus query transport and mutual TLS identity check."""

from datetime import UTC, datetime, timedelta
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import ssl
from threading import Thread

from qualification_postgres import certificates
from sova.domain.contracts import ResourceScope
from sova.service.prometheus_samples import read_prometheus_samples, sampled_health_labels


NOW = datetime(2026, 12, 7, tzinfo=UTC)
SCOPE = ResourceScope("tenant", "application", "source", "gateway")
REVISION = "a" * 64


def test_pinned_metrics_connects_without_dns_but_checks_sni_host_and_mutual_tls(tmp_path, monkeypatch):
    certificates(tmp_path, peer_hostname="metrics.invalid")
    ca, certificate, key = (tmp_path / item for item in ("ca.pem", "client.pem", "client-key.pem"))
    for path in (ca, certificate, key):
        path.chmod(0o600)
    accepted = []
    labels = sampled_health_labels(SCOPE, REVISION)
    row = {"metric": labels | {"__name__": "sova_sampled_http_calls_total", "http_response_status_code": "200"},
           "value": [NOW.timestamp(), "1"]}
    reply = json.dumps({"status": "success", "data": {"resultType": "vector", "result": [row]}}).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            accepted.append((self.headers["Host"], bool(self.connection.getpeercert())))
            self.send_response(200)
            self.send_header("content-length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, fmt, *args):
            pass

    def guarded_dns(host, *args, **kwargs):
        assert host == "127.0.0.1"
        return original(host, *args, **kwargs)

    original = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", guarded_dns)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as backend:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(tmp_path / "server/server.pem", tmp_path / "server/server-key.pem")
        tls.load_verify_locations(cafile=ca)
        tls.verify_mode = ssl.CERT_REQUIRED
        backend.socket = tls.wrap_socket(backend.socket, server_side=True)
        thread = Thread(target=backend.serve_forever, daemon=True)
        thread.start()
        port = backend.server_port
        spec = {"origin": f"https://metrics.invalid:{port}", "network_address": "127.0.0.1",
                "ca_file": str(ca), "ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest(),
                "certificate_file": str(certificate), "key_file": str(key)}
        bindings = {SCOPE: (REVISION, NOW + timedelta(minutes=1))}
        try:
            def read(config):
                return read_prometheus_samples(config, bindings, clock=lambda: NOW)["workloads"][0]

            assert read(spec)["counts"] == [{"http_status": 200, "sampled_count": 1}]
            for bad in (
                spec | {"origin": f"https://other.invalid:{port}"},
                spec | {"network_address": "169.254.169.254"},
                spec | {"origin": f"https://127.0.0.2:{port}"},
            ):
                assert read(bad)["status"] == "unavailable"
            assert accepted == [(f"metrics.invalid:{port}", True)]
        finally:
            backend.shutdown()
            thread.join(timeout=5)
