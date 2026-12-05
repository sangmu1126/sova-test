"""Independent, credential-free observation of a registered PostgreSQL TLS peer."""

from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
from ipaddress import ip_address
import re
import socket
import ssl
from uuid import uuid4

from sova.adapters.postgres_handoff_probes import artifact_digest
from sova.domain.contracts import ContractError, ResourceScope, utc
from sova.domain.evidence import EvidenceRecord, VerificationResult
from sova.domain.protection_parity import ProtectionPolicy


VERIFIER = "tls-peer-verification-probe-v1"
REQUIREMENT = "tls-peer-verification"
_WRONG_NAME = "sova-negative-control.invalid"
_HOSTNAME_MISMATCH = 62
_ISSUER_FAILURES = frozenset({18, 19, 20, 21})
_SSL_REQUEST = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"


@dataclass(frozen=True, slots=True)
class PostgresTLSPeer:
    scope: ResourceScope
    address: str
    port: int
    hostname: str
    ca_pem: str

    def __post_init__(self):
        if not isinstance(self.scope, ResourceScope) or not isinstance(self.address, str):
            raise ContractError("Registered PostgreSQL TLS scope and IP literal required")
        try:
            address = ip_address(self.address)
        except (ValueError, TypeError) as exc:
            raise ContractError("Registered PostgreSQL address must be an IP literal") from exc
        if (self.address != str(address) or getattr(address, "scope_id", None) is not None
                or address.is_unspecified or address.is_multicast):
            raise ContractError("A canonical unscoped unicast IP literal is required")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ContractError("Registered PostgreSQL port is invalid")
        if (not isinstance(self.hostname, str) or len(self.hostname) > 253
                or self.hostname == _WRONG_NAME
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                                    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", self.hostname)):
            raise ContractError("A registered fully qualified PostgreSQL peer name is required")
        if (not isinstance(self.ca_pem, str) or not self.ca_pem.isascii()
                or not 1 <= len(self.ca_pem) <= 65536 or "PRIVATE KEY" in self.ca_pem):
            raise ContractError("Bounded public PostgreSQL CA bundle required")

    @property
    def configuration_digest(self):
        return artifact_digest({"protocol": "postgresql-sslrequest-v1", "address": self.address,
                                "port": self.port, "hostname": self.hostname,
                                "ca_sha256": sha256(self.ca_pem.encode("ascii")).hexdigest()})


def _handshake(peer, context, hostname):
    try:
        with socket.create_connection((peer.address, peer.port), timeout=2) as connection:
            connection.sendall(_SSL_REQUEST)
            reply = connection.recv(1)
            if reply == b"N":
                return {"outcome": "tls_refused"}
            if reply != b"S":
                return {"outcome": "unconfirmed_transport"}
            with context.wrap_socket(connection, server_hostname=hostname) as tls:
                return {"outcome": "verified", "peer_sha256": sha256(tls.getpeercert(binary_form=True)).hexdigest(),
                        "tls_version": tls.version()}
    except ssl.SSLCertVerificationError as exc:
        return {"outcome": "certificate_refused", "code": exc.verify_code}
    except OSError:
        return {"outcome": "unconfirmed_transport"}


def observe_postgres_tls(policy, side, peer, clock):
    """Return auditable measurement plus an unsigned, exact-policy evidence record.

    Call from the independent verifier with its registered peer configuration.
    The caller stores the artifact and signs with the separate verifier identity.
    """
    if not isinstance(policy, ProtectionPolicy) or not isinstance(peer, PostgresTLSPeer):
        raise ContractError("Published SQL TLS protection policy and registered peer required")
    req = next((item for item in policy.requirements if item.requirement_id == REQUIREMENT), None)
    if req is None or side not in {"source", "target"}:
        raise ContractError("Registered TLS protection requirement and side required")
    endpoint = getattr(req, side)
    if (endpoint.scope, endpoint.configuration_digest, endpoint.verifier_version) != (
        peer.scope, peer.configuration_digest, VERIFIER,
    ):
        raise ContractError("TLS peer does not match the published policy binding")
    if not policy.issued_at <= utc(clock()) < policy.valid_until:
        raise ContractError("Current TLS protection policy required before inspection")

    trusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for context in (trusted, untrusted):
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.hostname_checks_common_name = False
    try:
        trusted.load_verify_locations(cadata=peer.ca_pem)
    except (ssl.SSLError, ValueError) as exc:
        raise ContractError("Registered PostgreSQL CA bundle cannot be loaded") from exc

    checks = {"positive": _handshake(peer, trusted, peer.hostname)}
    first = checks["positive"]
    if first["outcome"] in {"tls_refused", "certificate_refused"}:
        result = VerificationResult.FAIL
    elif first["outcome"] != "verified":
        result = VerificationResult.UNKNOWN
    else:
        checks["wrong_hostname"] = wrong_name = _handshake(peer, trusted, _WRONG_NAME)
        checks["untrusted_issuer"] = wrong_ca = _handshake(peer, untrusted, peer.hostname)
        checks["positive_readback"] = readback = _handshake(peer, trusted, peer.hostname)
        if any(check["outcome"] == "verified" for check in (wrong_name, wrong_ca)):
            result = VerificationResult.FAIL
        elif (wrong_name == {"outcome": "certificate_refused", "code": _HOSTNAME_MISMATCH}
              and wrong_ca["outcome"] == "certificate_refused" and wrong_ca["code"] in _ISSUER_FAILURES
              and readback == first):
            result = VerificationResult.PASS
        else:
            result = VerificationResult.UNKNOWN

    observed = utc(clock())
    if not policy.issued_at <= observed < policy.valid_until:
        raise ContractError("TLS protection policy expired during inspection")
    measurement = {"schema_version": 1, "verifier": VERIFIER, "side": side, "scope": endpoint.document["scope"],
                   "policy_digest": policy.fingerprint, "configuration_digest": peer.configuration_digest,
                   "result": str(result), "observed_at": observed.isoformat(), "checks": checks}
    proof_digest = artifact_digest(measurement)
    record = EvidenceRecord("tls-peer:" + uuid4().hex, req.obligation(side).obligation_id, peer.scope,
                            endpoint.revisions(policy.fingerprint), VERIFIER, observed,
                            min(policy.valid_until, observed + timedelta(minutes=2)), result,
                            "tls-observation:" + proof_digest, proof_digest)
    return measurement, record
