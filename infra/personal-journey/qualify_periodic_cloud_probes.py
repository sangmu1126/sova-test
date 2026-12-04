"""Qualify the periodic read-only observer in an already scoped cloud trial."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import time

from environment_lifecycle import atomic_json, read_private
from gcp_rke2_canary import TENANT
from sova.service.direct_cloud_status import project_status


@contextmanager
def periodic_trial(config, providers, report):
    state = config.directory / "periodic"
    state.mkdir(mode=0o700)
    spec = {"version": 1, "tenant_id": TENANT, "application_id": config.application,
            "run_id": config.run_id, "interval_seconds": 5,
            "expires_at": (datetime.now(UTC) + timedelta(minutes=8)).isoformat(), "endpoints": {}}
    for side, provider in zip(("source", "target"), providers, strict=True):
        spec["endpoints"][provider] = {
            "port": config.ports[side, "app"], "server_name": config.certs[side, "app"][0],
            "application_id": config.application, "side": side, "deployment": config.source_digest,
            "ca_file": str(config.ca_path.resolve()), "ca_sha256": sha256(config.ca_pem).hexdigest(),
        }
    path = state / "config.json"
    atomic_json(path, spec)
    profile = sha256(path.read_bytes()).hexdigest()
    command = Path(__file__).resolve().with_name("run_direct_cloud_probes.py")
    with (state / "observer.log").open("x") as log:
        process = subprocess.Popen([sys.executable, str(command), "--config", str(path), "--state-dir", str(state)],
                                   stdout=log, stderr=subprocess.STDOUT)
        try:
            rounds = []
            deadline = time.monotonic() + 45
            while len(rounds) < 2:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Recurring AWS/GCP monitoring did not verify two TLS rounds")
                sample = state / "probe-status.json"
                if sample.is_file():
                    frame = project_status(read_private(sample), (TENANT, config.application),
                                           config.run_id, profile, datetime.now(UTC))
                    timestamp = frame["observed_at"]
                    if frame["state"] == "fresh" and all(r["status"] == "normal" for r in frame["providers"].values()):
                        if not rounds or timestamp != rounds[-1]["observed_at"]:
                            rounds.append(frame)
                time.sleep(0.25)
            report["periodic"] = {"profile_sha256": profile, "file": "periodic/probe-status.json",
                                  "verified_rounds": len(rounds), "both_tls_apps_responded": True}
            atomic_json(state / "verified-rounds.json", rounds)
            yield
            if process.poll() is not None:
                raise RuntimeError("Recurring monitor stopped before the trial finished")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            if "periodic" in report:
                report["periodic"]["stopped"] = process.returncode == 0
