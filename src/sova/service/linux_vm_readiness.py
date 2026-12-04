"""Measure a VM operator observation and a fresh, private HTTPS response.

The worker turns these observations into ordinary plan evidence. The VM
operator file is a local trust handoff, and cannot authenticate a plan or
replace registry qualification, independent controls, or change approval.
"""

from datetime import UTC, datetime, timedelta
import http.client
from pathlib import Path
import re
import ssl
from urllib.parse import urlsplit

from sova.adapters.kubernetes.https import private_text
from sova.adapters.registration.graph_codec import json_document
from sova.domain.contracts import ContractError, utc
from sova.domain.environments import LINUX_VM_OCI, VM_READINESS
from sova.service.worker import Execution

_FIELDS = {"observation_file", "url", "ca_file", "client_cert_file", "client_key_file"}
_SCOPE = ("tenant_id", "application_id", "environment_id")
_REPORT = {*_SCOPE, "compute_backend", "profile_digest", "image_id",
           "container_state", "health_status", "engine_health", "runtime_healthy", "observed_at",
           "authorizes_execution"}
_MAX_AGE = timedelta(seconds=60)


class LinuxVmReadiness:
    def __init__(self, spec, *, clock=lambda: datetime.now(UTC)):
        if type(spec) is not dict or spec.keys() != _FIELDS:
            raise ContractError("Exact VM readiness configuration required")
        for key in _FIELDS - {"url"}:
            path = spec[key]
            if type(path) is not str or len(path) > 1024 or not Path(path).is_absolute():
                raise ContractError("Absolute VM readiness paths required")
        if type(spec["url"]) is not str or not re.fullmatch(
            r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?/[a-zA-Z0-9_/-]{1,128}", spec["url"]
        ):
            raise ContractError("Fixed private HTTPS health endpoint required")
        parts = urlsplit(spec["url"])
        try:
            self.port = parts.port or 443
        except ValueError as exc:
            raise ContractError("Invalid VM readiness HTTPS port") from exc
        if parts.port == 0:
            raise ContractError("Invalid VM readiness HTTPS port")
        self.hostname, self.path, self.spec, self.clock = parts.hostname, parts.path, dict(spec), clock

    def for_execution(self, factory):
        def build(tenant, application, adapter_id, revision):
            execution = factory(tenant, application, adapter_id, revision)

            def measure(obligation, times):
                if obligation["kind"] != VM_READINESS:
                    return execution.measure(obligation, times)
                return self.measure(tenant, application, obligation)

            return Execution(execution.adapter, measure)
        return build

    def measure(self, tenant, application, obligation):
        result = {"probe": VM_READINESS, "environment_id": obligation["environment_id"]}
        try:
            report = json_document(private_text(self.spec["observation_file"], limit=8192))
            if type(report) is not dict or report.keys() != _REPORT:
                raise ContractError("Invalid operator observation")
            seen = utc(datetime.fromisoformat(report["observed_at"]))
            if (
                tuple(report[key] for key in _SCOPE) != (tenant, application, obligation["environment_id"])
                or report["profile_digest"] != obligation["profile_digest"]
                or report["compute_backend"] != LINUX_VM_OCI
                or report["image_id"] != obligation["image_id"]
                or report["container_state"] != "running"
                or report["engine_health"] not in ("healthy", "not_configured")
                or report["runtime_healthy"] is not True
                or report["authorizes_execution"] is not False
                or type(report["health_status"]) is not int
                or not 200 <= report["health_status"] < 300
                or not seen <= utc(self.clock()) < seen + _MAX_AGE
            ):
                raise ContractError("Operator observation is stale or out of scope")
        except (ContractError, OSError, ValueError, TypeError, KeyError):
            return False, {**result, "reason": "vm_observation_missing_invalid_or_stale"}

        status, identity, image, side = self._probe()
        if (status != 200 or identity != application or image != obligation["image_id"]
                or side != obligation["app_side"]):
            return False, {**result, "reason": "private_edge_unavailable_or_mismatched",
                           "http_status": status}
        if not seen <= utc(self.clock()) < seen + _MAX_AGE:
            return False, {**result, "reason": "vm_observation_expired_during_probe"}
        return True, {**result, "http_status": status, "vm_observed_at": seen.isoformat(),
                      "profile_digest": obligation["profile_digest"], "image_id": image,
                      "app_side": side}

    def _probe(self):
        connection = None
        try:
            private_text(self.spec["client_key_file"], limit=16384)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_verify_locations(self.spec["ca_file"])
            context.load_cert_chain(self.spec["client_cert_file"], self.spec["client_key_file"],
                                    password=lambda: "")
            connection = http.client.HTTPSConnection(
                self.hostname, self.port, timeout=3, context=context
            )
            connection.request("GET", self.path, headers={"Cache-Control": "no-cache", "Connection": "close"})
            response = connection.getresponse()
            body = response.read(4097)
            if response.status != 200 or len(body) > 4096:
                return response.status, None, None, None
            marker = response.headers.get_all("X-Sova-Deployment")
            if marker is None or len(marker) != 1:
                return response.status, None, None, None
            document = json_document(body.decode("utf-8"), 4096)
            if type(document) is not dict:
                return response.status, None, None, None
            return response.status, document.get("application_id"), marker[0], document.get("side")
        except (OSError, http.client.HTTPException, ValueError, UnicodeError):
            return None, None, None, None
        finally:
            if connection is not None:
                connection.close()
