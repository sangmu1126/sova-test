"""Periodically verify two registered, already-connected HTTPS app endpoints."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
import os
from pathlib import Path
import re
import signal
import socket
import ssl
from threading import Event, Timer
import time

from environment_lifecycle import atomic_json, exclusive, read_private
from sova.adapters.kubernetes.https import private_text
from sova.domain.contracts import ContractError, digest, identifier, utc
from sova.domain.json_documents import json_document
from sova.service.direct_cloud_status import PROVIDERS, next_status


def local_port(value):
    if type(value) is not int or not 1024 <= value <= 65535:
        raise ValueError("Expected an existing private tunnel port")
    return value


class Endpoint:
    def __init__(self, row):
        if type(row) is not dict or set(row) != {"port", "server_name", "application_id", "side", "deployment", "ca_file", "ca_sha256"}:
            raise ValueError("Exact registered endpoint fields required")
        self.port = local_port(row["port"])
        self.name = row["server_name"]
        if type(self.name) is not str or not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+){1,20}", self.name):
            raise ValueError("Exact DNS identity required")
        self.application = identifier(row["application_id"])
        self.side = row["side"]
        if self.side not in ("source", "target") or not row["deployment"].startswith("sha256:"):
            raise ValueError("Expected app runtime identity")
        self.deployment = "sha256:" + digest(row["deployment"][7:])
        ca = Path(row["ca_file"])
        if not ca.is_absolute():
            raise ValueError("Use an absolute registered CA path")
        authority = private_text(ca, limit=65536)
        if sha256(authority.encode()).hexdigest() != digest(row["ca_sha256"]):
            raise ValueError("Registered TLS authority changed")
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_verify_locations(cadata=authority)

    def status(self):
        connection = HTTPSConnection(self.name, timeout=3, context=self.tls)
        # Absolute probe duration. A peer sending one byte every few seconds
        # must not stretch a recurring sample indefinitely.
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as raw:
            with self.tls.wrap_socket(raw, server_hostname=self.name) as peer:
                connection.sock = peer
                timer = Timer(3, self.interrupt, args=(peer,))
                timer.daemon = True
                timer.start()
                try:
                    connection.request("GET", "/healthz", headers={"Connection": "close"})
                    response = connection.getresponse()
                    if (response.getheader("x-sova-side"), response.getheader("x-sova-deployment")) != (
                        self.side, self.deployment
                    ):
                        return "identity_mismatch"
                    if response.status != 200:
                        return "http_error"
                    size = response.getheader("Content-Length")
                    if not size or not re.fullmatch(r"[1-9][0-9]{0,3}", size) or int(size) > 1024:
                        return "identity_mismatch"
                    content = response.read(int(size))
                    try:
                        identity = json_document(content.decode(), 1024)
                    except (ContractError, ValueError):
                        return "identity_mismatch"
                    expected = {"application_id": self.application, "side": self.side}
                    return "ok" if identity == expected else "identity_mismatch"
                finally:
                    timer.cancel()
                    connection.close()

    @staticmethod
    def interrupt(connection):
        try:
            connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def probe(self):
        began = time.monotonic()
        try:
            result = self.status()
        except ssl.SSLCertVerificationError:
            result = "identity_mismatch"
        except (OSError, HTTPException):
            result = "unreachable"
        return result, round((time.monotonic() - began) * 1000, 3)


def observe(config_file, state_dir):
    config = private_text(config_file, limit=65536)
    spec = json_document(config, 65536)
    if type(spec) is not dict or set(spec) != {
        "version", "tenant_id", "application_id", "run_id", "endpoints", "interval_seconds", "expires_at"
    } or type(spec["version"]) is not int or spec["version"] != 1:
        raise ValueError("Versioned private probe configuration required")
    scope = identifier(spec["tenant_id"]), identifier(spec["application_id"])
    run_id = identifier(spec["run_id"])
    identity = sha256(config.encode()).hexdigest()
    interval = spec["interval_seconds"]
    if type(interval) is not int or not 5 <= interval <= 300:
        raise ValueError("Probe interval must be 5–300 seconds")
    end = utc(datetime.fromisoformat(spec["expires_at"]))
    if not timedelta_limit(end):
        raise ValueError("Probe configuration must expire within seven days")
    if type(spec["endpoints"]) is not dict or set(spec["endpoints"]) != set(PROVIDERS):
        raise ValueError("Distinct AWS and GCP registrations required")
    endpoints = {provider: Endpoint(spec["endpoints"][provider]) for provider in PROVIDERS}
    if (len({e.port for e in endpoints.values()}) != 2 or len({e.side for e in endpoints.values()}) != 2
            or any(e.application != scope[1] for e in endpoints.values())):
        raise ValueError("Expected independent endpoints of the registered application")
    stop = Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    with exclusive(state_dir), ThreadPoolExecutor(max_workers=2) as pool:
        path = state_dir / "probe-status.json"
        previous = read_private(path) if path.exists() else None
        while not stop.is_set() and datetime.now(UTC) < end:
            begin = time.monotonic()
            tasks = {provider: pool.submit(endpoint.probe) for provider, endpoint in endpoints.items()}
            checks = {provider: task.result() for provider, task in tasks.items()}
            now = datetime.now(UTC)
            if now >= end or stop.is_set():
                break
            previous = next_status(previous, scope=scope, run_id=run_id, profile_sha256=identity,
                                   interval=interval, now=now, checks=checks)
            atomic_json(path, previous)
            stop.wait(max(0, interval - (time.monotonic() - begin)))


def timedelta_limit(end):
    remaining = (end - datetime.now(UTC)).total_seconds()
    return 0 < remaining <= 7 * 86400


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    observe(args.config.resolve(), args.state_dir.resolve())


if __name__ == "__main__":
    main()
