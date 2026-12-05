"""Launch the packaged recovery process with scoped AWS credentials and private files."""

from contextlib import contextmanager
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import httpx


class RecoveryService:
    def __init__(self, directory, *, binding, route, queue, plan, operation, approval, issuer, credentials,
                 ledger, routing, standby, application, origin, ca, token):
        self.directory = directory
        directory.mkdir(mode=0o700)
        self.processes = 0
        credential_file = self._write("aws-credentials", "[default]\n" + "\n".join((
            "aws_access_key_id=" + credentials.access_key,
            "aws_secret_access_key=" + credentials.secret_key,
            "aws_session_token=" + credentials.token,
        )))
        doc = {"binding": asdict(binding), "route": asdict(route), "queue": asdict(queue),
               "plan_id": plan.plan_id, "plan_digest": plan.fingerprint, "operation_id": operation,
               "approval_id": approval, "approver": "recovery-approver", "evidence_issuer": issuer,
               "ledger_dsn_file": self._write("ledger-dsn", ledger),
               "route_dsn_file": self._write("route-dsn", routing),
               "standby_dsn_file": self._write("standby-dsn", standby),
               "target_app_dsn_file": self._write("application-dsn", application),
               "readback_url": origin + "/ready", "readback_ca_file": self._write("ca.pem", ca),
               "readback_ca_sha256": sha256(ca.encode()).hexdigest(),
               "readback_token_file": self._write("readback-token", token),
               "tenant_header": "x-qualification-tenant", "application_header": "x-qualification-run"}
        raw = json.dumps(doc, sort_keys=True, default=lambda date: date.isoformat())
        self.env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR", "PYTHONPATH") if key in os.environ}
        self.env.update(SOVA_PHYSICAL_RECOVERY_FILE=self._write("deployment.json", raw),
                        SOVA_PHYSICAL_RECOVERY_SHA256=sha256(raw.encode()).hexdigest(),
                        AWS_SHARED_CREDENTIALS_FILE=credential_file, AWS_CONFIG_FILE="/dev/null",
                        AWS_EC2_METADATA_DISABLED="true")

    def clear_private_inputs(self):
        for name in ("aws-credentials", "ledger-dsn", "route-dsn", "standby-dsn", "application-dsn",
                     "ca.pem", "readback-token", "deployment.json"):
            (self.directory / name).unlink(missing_ok=True)

    def _write(self, name, content):
        path = self.directory / name
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
            file.write(content)
        return str(path)

    @contextmanager
    def launch(self, *, overrides=None):
        self.processes += 1
        path = Path(self._write(f"worker-{self.processes}.log", ""))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        command = [sys.executable, "-m", "sova.service.main", "run-physical-recovery", "--health-port", str(port)]
        with path.open("ab") as log:
            process = subprocess.Popen(command, env={**self.env, **(overrides or {})},
                                       stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            try:
                yield RunningRecoveryService(process, path, port)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                        raise AssertionError("Recovery process did not drain after SIGTERM") from None


class RunningRecoveryService:
    def __init__(self, process, log, port):
        self.process, self.log, self.port = process, log, port

    def wait_for_outcome(self, status, *, timeout=18):
        deadline = time.monotonic() + timeout
        expected = "recovery outcome " + status
        while time.monotonic() < deadline:
            if expected in self.log.read_text():
                return
            if self.process.poll() is not None:
                raise AssertionError(f"Recovery process failed; inspect {self.log}")
            time.sleep(.1)
        raise AssertionError(f"Recovery process did not report {status}; inspect {self.log}")

    def check_ready(self):
        with httpx.Client(trust_env=False, timeout=2) as client:
            assert client.get(f"http://127.0.0.1:{self.port}/healthz").status_code == 200
            assert client.get(f"http://127.0.0.1:{self.port}/readyz").status_code == 200
