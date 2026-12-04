"""Verify a recurring observer against two local TLS origin processes."""

from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
from threading import Thread
import time

from environment_lifecycle import atomic_json
from gcp_rke2_canary import certificates
from sova.service.operational_reads import OperationalReadModels


BUNDLE = "sha256:" + "a" * 64
RUNNER = Path(__file__).resolve().parents[1] / "infra/personal-journey/run_direct_cloud_probes.py"


def app(cert_path, key_path, side, application, status):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            body = json.dumps({"application_id": application, "side": side}).encode()
            self.send_response(status["code"])
            self.send_header("X-Sova-Side", side)
            self.send_header("X-Sova-Deployment", BUNDLE)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    http.socket = context.wrap_socket(http.socket, server_side=True)
    Thread(target=http.serve_forever, daemon=True).start()
    return http


def main(output):
    os.umask(0o077)
    output.mkdir(mode=0o700)
    ca, pem, material = certificates(output, "recurring")
    states = {p: {"code": 200} for p in ("aws", "gcp")}
    app_id, run = "local-orders", "recurring-local"
    spec = {
        "version": 1, "tenant_id": "local", "application_id": app_id, "run_id": run,
        "interval_seconds": 5, "expires_at": (datetime.now(UTC) + timedelta(minutes=3)).isoformat(),
        "endpoints": {},
    }
    path = output / "probe-status.json"
    with ExitStack() as stack:
        for provider, side in (("aws", "source"), ("gcp", "target")):
            hostname, cert, key = material[side, "app"]
            cert_path, key_path = (output / (provider + extension) for extension in (".pem", ".key"))
            cert_path.write_bytes(cert)
            key_path.write_bytes(key)
            origin = app(cert_path, key_path, side, app_id, states[provider])
            stack.callback(origin.server_close)
            stack.callback(origin.shutdown)
            spec["endpoints"][provider] = {
                "port": origin.server_port, "server_name": hostname, "application_id": app_id, "side": side,
                "deployment": BUNDLE, "ca_file": str(ca), "ca_sha256": sha256(pem).hexdigest(),
            }
        config = output / "probe-config.json"
        atomic_json(config, spec)
        profile = sha256(config.read_bytes()).hexdigest()
        observations = OperationalReadModels([{
            "tenant_id": "local", "application_id": app_id, "health": None, "cost": None,
            "cross_cloud": {"run_id": run, "monitoring_file": None, "pricing_file": None,
                            "periodic": {"file": str(path), "profile_sha256": profile}},
        }])

        def evidence(name, expected, event_count, process=None, after=""):
            until = time.monotonic() + 20
            while True:
                if process is not None and process.poll() is not None:
                    raise RuntimeError("Periodic observer stopped unexpectedly")
                frame = observations.read("local", app_id)["cross_cloud"]["periodic"]
                rows, events = frame.get("providers", {}), frame.get("events", [])
                if (rows.get("aws", {}).get("status") == expected and len(events) == event_count
                        and frame.get("observed_at", "") > after):
                    atomic_json(output / (name + ".json"), frame)
                    return frame
                if time.monotonic() >= until:
                    raise RuntimeError(f"Expected periodic state not seen: {name} / {frame}")
                time.sleep(0.1)

        def start():
            return subprocess.Popen([sys.executable, str(RUNNER), "--config", str(config), "--state-dir", str(output)])

        def stop(process):
            process.terminate()
            process.wait(timeout=8)
            if process.returncode != 0:
                raise RuntimeError("Observer did not exit cleanly")

        process = start()
        try:
            normal = evidence("initial", "normal", 0, process)
            assert normal["providers"]["gcp"]["status"] == "normal"
            states["aws"]["code"] = 503
            watch = evidence("watch", "watch", 0, process)
            assert watch["providers"]["aws"]["outcome"] == "http_error"
            incident = evidence("incident", "incident", 1, process)
            assert incident["providers"]["gcp"]["status"] == "normal"
        finally:
            stop(process)

        process = start()
        try:
            restarted = evidence("after-restart", "incident", 1, process, after=incident["observed_at"])
            assert restarted["events"] == incident["events"]
            states["aws"]["code"] = 200
            recovered = evidence("recovered", "normal", 2, process)
            assert [event["kind"] for event in recovered["events"]] == ["opened", "recovered"]
        finally:
            stop(process)
        stale = evidence("collector-stopped", "unknown", 2)
        assert stale["providers"]["gcp"]["status"] == "unknown"
        assert stale["events"] == recovered["events"]
        print("TLS probe: normal -> watch -> incident -> restart -> recovery -> collector stale")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
