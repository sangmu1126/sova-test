"""Deployment configuration from the environment and mounted secret files.

Secrets are never values in the environment: each ``*_FILE`` variable names a
file (a mounted Kubernetes Secret) that holds a DSN, a key or credentials.

    SOVA_DATABASE_URL_FILE         runtime role DSN (API, worker, admin)
    SOVA_MIGRATION_DATABASE_URL_FILE  schema owner DSN (migrate job only)
    SOVA_RUNTIME_ROLE              the role migrate grants to
    SOVA_OIDC_ISSUER, SOVA_OIDC_AUDIENCE, SOVA_OIDC_JWKS_URL
    SOVA_TENANT_CLAIM, SOVA_ROLES_CLAIM, SOVA_ROLE_PREFIX   (defaults below)
    SOVA_REGISTRY_VERIFIER_VERSION, SOVA_EVIDENCE_VERIFIER, SOVA_EVIDENCE_ISSUER
    SOVA_PROTECTION_EVIDENCE_ISSUER  independent issuer; requires a policy at dispatch
    SOVA_WITNESS                   file:<path> | s3://<bucket> | ssh-file:<config path>
    SOVA_WITNESS_S3_FILE           endpoint, region and credentials for s3://
    SOVA_TENANTS                   comma-separated tenants a worker serves
    SOVA_EVIDENCE_KEY_FILE         the worker's Ed25519 evidence key (hex, 32 bytes)
    SOVA_EVIDENCE_KEY_ID           its key ID in the verifier registry
    SOVA_EXECUTION_FILE            the worker's adapter catalog (``catalog.py``)
    SOVA_LEASE_SECONDS             execution lease, 10..300 seconds (default 120)
    SOVA_WORKER_STALL_SECONDS      no progress this long fails liveness (default 600)
    SOVA_WORKER_IDENTITY          kubernetes (default) | host
    POD_NAME, POD_UID, POD_NAMESPACE  downward API, kubernetes mode only

The JWKS is fetched over HTTPS. Plain HTTP is accepted only for a loopback
test issuer (``http://127.0.0.1...``), the one exception the authenticator
itself makes.
"""

from dataclasses import dataclass, field
from datetime import timedelta
import json
import os
from pathlib import Path
import secrets
from urllib.parse import urlsplit

from sova.domain.contracts import ContractError
from sova.service.auth import oidc_url


def _secret(name, env=os.environ):
    path = env.get(name)
    if not path:
        raise ContractError(f"{name} must name a mounted secret file")
    text = Path(path).read_text().strip()
    if not text:
        raise ContractError(f"{name} names an empty file")
    return text


def _required(name, env=os.environ):
    value = env.get(name)
    if not value:
        raise ContractError(f"{name} is required")
    return value


def _seconds(name, default, env):
    value = env.get(name, str(default))
    if (type(value) is not str or not 1 <= len(value) <= 10
            or not value.isascii() or not value.isdecimal()):
        raise ContractError(f"{name} must be unsigned decimal seconds")
    return int(value)


@dataclass(frozen=True)
class LedgerConfig:
    """Control ledger credentials shared by workers and the authenticated API.

    Workers do not issue/accept user tokens and need no invented IdP URL.
    Their database and evidence identities are still required.
    """

    database_url: str
    registry_verifier_version: str
    evidence_verifier: str
    evidence_issuer: str
    witness: str
    witness_s3: dict
    protection_evidence_issuer: str | None = field(default=None, kw_only=True)
    recovery_evidence_issuer: str | None = field(default=None, kw_only=True)

    @classmethod
    def from_env(cls, env=os.environ):
        witness = _required("SOVA_WITNESS", env)
        return cls(
            database_url=_secret("SOVA_DATABASE_URL_FILE", env),
            registry_verifier_version=_required("SOVA_REGISTRY_VERIFIER_VERSION", env),
            evidence_verifier=_required("SOVA_EVIDENCE_VERIFIER", env),
            evidence_issuer=_required("SOVA_EVIDENCE_ISSUER", env),
            witness=witness,
            witness_s3=(json.loads(_secret("SOVA_WITNESS_S3_FILE", env))
                        if witness.startswith("s3://") else {}),
            protection_evidence_issuer=env.get("SOVA_PROTECTION_EVIDENCE_ISSUER"),
            recovery_evidence_issuer=env.get("SOVA_RECOVERY_EVIDENCE_ISSUER"))

    def witness_for(self):
        """tenant -> the authority witness every process of this deployment shares."""
        if self.witness.startswith("ssh-file:"):
            from sova.adapters.ssh_authority_witness import SSHAuthorityWitness
            from sova.domain.json_documents import json_document

            path = Path(self.witness[len("ssh-file:"):])
            if not path.is_absolute() or path.is_symlink() or not path.is_file():
                raise ContractError("Regular absolute witness configuration required")
            with path.open("rb") as handle:
                raw = handle.read(65537)
            document = json_document(raw.decode(), 65536)
            if (type(document) is not dict or set(document) != {"tenants"}
                    or type(document["tenants"]) is not dict or not 1 <= len(document["tenants"]) <= 128):
                raise ContractError("Bounded tenant-specific witness endpoints required")
            endpoints = {}
            for tenant, settings in document["tenants"].items():
                if type(settings) is not dict or set(settings) != {"host", "port", "user", "key_file", "known_hosts"}:
                    raise ContractError("Exact witness endpoint settings required")
                endpoints[tenant] = SSHAuthorityWitness(tenant_id=tenant, **settings)

            def for_tenant(tenant):
                if tenant not in endpoints:
                    raise ContractError("No witness endpoint for this tenant")
                return endpoints[tenant]

            return for_tenant
        if self.witness.startswith("file:"):
            from sova.adapters.file_authority_witness import FileAuthorityWitness

            root = Path(self.witness[len("file:"):])
            return lambda tenant: FileAuthorityWitness(root / f"{tenant}.log", tenant_id=tenant)
        if self.witness.startswith("s3://"):
            import boto3
            from botocore.config import Config

            from sova.adapters.s3_authority_witness import S3ObjectLockAuthorityWitness

            s3 = self.witness_s3
            if set(s3) - {"endpoint", "ca_file", "region", "access_key_id", "secret_access_key",
                          "addressing_style", "retention_seconds", "mode"}:
                raise ContractError("Unknown witness store settings")
            endpoint = s3.get("endpoint")
            trust = {}
            if "ca_file" in s3:
                ca_file = s3["ca_file"]
                try:
                    origin = urlsplit(endpoint if type(endpoint) is str else "")
                    is_https_origin = (
                        type(endpoint) is str
                        and all("!" <= char <= "~" and char != "\\" for char in endpoint)
                        and origin.scheme == "https" and origin.hostname and origin.username is None
                        and origin.password is None and origin.path in ("", "/")
                        and not origin.query and not origin.fragment and origin.port != 0
                    )
                except ValueError:
                    is_https_origin = False
                if (not is_https_origin or type(ca_file) is not str
                        or not Path(ca_file).is_absolute() or not Path(ca_file).is_file()):
                    raise ContractError("Witness private CA requires an HTTPS endpoint and an absolute CA file")
                trust["verify"] = ca_file
            # Without keys the pod's own workload identity is used (IRSA, Workload Identity).
            keys = ({"aws_access_key_id": s3["access_key_id"],
                     "aws_secret_access_key": s3["secret_access_key"]}
                    if s3.get("access_key_id") else {})
            client = boto3.client(
                "s3", endpoint_url=endpoint, region_name=s3.get("region", "us-east-1"),
                config=Config(connect_timeout=5, read_timeout=15,
                              retries={"max_attempts": 3, "mode": "standard"},
                              s3={"addressing_style": s3.get("addressing_style", "auto")}),
                **keys, **trust)
            bucket = self.witness[len("s3://"):].strip("/")
            return lambda tenant: S3ObjectLockAuthorityWitness(
                client, bucket, tenant_id=tenant,
                retention=timedelta(seconds=int(s3.get("retention_seconds", 86400))),
                mode=s3.get("mode", "COMPLIANCE"))
        raise ContractError("SOVA_WITNESS is file:<path>, s3://<bucket> or ssh-file:<config path>")


@dataclass(frozen=True)
class ServiceConfig(LedgerConfig):
    issuer: str
    audience: str
    jwks_url: str
    tenant_claim: str
    roles_claim: str
    role_prefix: str

    @classmethod
    def from_env(cls, env=os.environ):
        issuer, jwks = _required("SOVA_OIDC_ISSUER", env), _required("SOVA_OIDC_JWKS_URL", env)
        if not oidc_url(issuer) or not oidc_url(jwks):
            raise ContractError("The JWKS must be fetched over HTTPS")
        ledger = LedgerConfig.from_env(env)
        return cls(**vars(ledger), issuer=issuer,
                   audience=_required("SOVA_OIDC_AUDIENCE", env), jwks_url=jwks,
                   tenant_claim=env.get("SOVA_TENANT_CLAIM", "sova_tenant"),
                   roles_claim=env.get("SOVA_ROLES_CLAIM", "realm_access.roles"),
                   role_prefix=env.get("SOVA_ROLE_PREFIX", "sova:"))


@dataclass(frozen=True)
class WorkerConfig:
    tenants: tuple
    evidence_key: bytes
    evidence_key_id: str
    execution: dict
    lease_seconds: int
    stall_seconds: int
    pod_name: str
    pod_uid: str
    pod_namespace: str
    instance: str  # new at every process start: a restarted container is a new owner
    identity_mode: str = "kubernetes"

    @classmethod
    def from_env(cls, env=os.environ):
        tenants = tuple(t.strip() for t in _required("SOVA_TENANTS", env).split(",") if t.strip())
        if not tenants:
            raise ContractError("SOVA_TENANTS names no tenant")
        key = bytes.fromhex(_secret("SOVA_EVIDENCE_KEY_FILE", env))
        if len(key) != 32:
            raise ContractError("The evidence key is 32 bytes of hex")
        lease = _seconds("SOVA_LEASE_SECONDS", 120, env)
        # The control ledger is PostgreSQL even when the business adapter is
        # another engine. Reuse its actual bound instead of duplicating an
        # upper limit which could let an unexecutable worker start.
        from sova.adapters.postgres_execution import PostgresExecutionOwnership

        try:
            PostgresExecutionOwnership.duration(lease)
        except ContractError:
            raise ContractError("SOVA_LEASE_SECONDS is outside execution ledger bounds") from None
        if lease < 10:
            raise ContractError("SOVA_LEASE_SECONDS must be at least 10 seconds")
        stall = _seconds("SOVA_WORKER_STALL_SECONDS", 600, env)
        if not lease < stall <= 86400:
            raise ContractError("SOVA_WORKER_STALL_SECONDS must exceed the lease")
        mode = env.get("SOVA_WORKER_IDENTITY", "kubernetes")
        if mode not in ("kubernetes", "host"):
            raise ContractError("SOVA_WORKER_IDENTITY is kubernetes or host")
        if mode == "host":
            if any(env.get(name) for name in ("POD_NAME", "POD_UID", "POD_NAMESPACE")):
                raise ContractError("Host workers must not claim a Kubernetes Pod identity")
            name, uid, namespace = "host", str(os.getpid()), ""
        else:
            name, uid, namespace = (_required(name, env) for name in
                                     ("POD_NAME", "POD_UID", "POD_NAMESPACE"))
        return cls(tenants, key, _required("SOVA_EVIDENCE_KEY_ID", env),
                   json.loads(_secret("SOVA_EXECUTION_FILE", env)), lease, stall,
                   name, uid, namespace, secrets.token_hex(6), mode)

    @property
    def owner_id(self):
        return f"{self.pod_name}.{self.pod_uid}.{self.instance}"
