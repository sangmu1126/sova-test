"""Private S3 attachments protected by customer-operated OpenBao Transit."""

import base64
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import ssl
from threading import Lock
from urllib.parse import urlsplit

from .objects import ObjectUnavailable, conditional_write_can_be_reconciled, object_id
from .private_files import private_file, private_text
from .storage import AppError, Conflict

MAX_ATTACHMENT = 1024 * 1024
MAX_CIPHERTEXT = (2 * MAX_ATTACHMENT) + 256
CIPHERTEXT = re.compile(rb"vault:v[1-9][0-9]{0,9}:[A-Za-z0-9+/]+={0,2}")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
SCOPE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}")
PREFIX = re.compile(r"[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*")


def https_origin(value):
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or not parsed.netloc.isascii()
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or parsed.port is not None
        and not 1 <= parsed.port <= 65535
        or any(char.isspace() or ord(char) < 32 for char in value)
    ):
        raise ValueError("Explicit HTTPS origin required")
    return parsed


def private_ca(path):
    # Explicit trust only. A missing CA must not select the OS public CA bundle.
    ca = Path(path)
    if not ca.is_absolute() or not ca.is_file():
        raise ValueError("Absolute private CA bundle required")
    return str(ca)


def encode(value):
    return base64.b64encode(value).decode("ascii")


def _s3_tls_reason(operation, error):
    from urllib3.exceptions import SSLError as WrappedSSLError
    from urllib3.util.ssl_match_hostname import CertificateError as HostnameError

    transport = error.kwargs.get("error")
    if isinstance(transport, WrappedSSLError) and len(transport.args) == 1:
        transport = transport.args[0]
    if isinstance(transport, (ssl.SSLCertVerificationError, HostnameError)):
        return f"s3_{operation}_tls_peer_identity"
    if isinstance(transport, (ssl.SSLEOFError, ssl.SSLZeroReturnError)):
        return f"s3_{operation}_tls_interrupted"
    return f"s3_{operation}_tls"


class TransitCipher:
    def __init__(self, *, endpoint, ca_file, token_file, mount, key, scope, client_pem_file=None):
        if (
            not NAME.fullmatch(mount)
            or not NAME.fullmatch(key)
            or not SCOPE.fullmatch(scope)
        ):
            raise ValueError(
                "Registered Transit mount, key and tenant/app scope required"
            )
        origin = https_origin(endpoint)
        if client_pem_file is not None and not Path(client_pem_file).is_absolute():
            raise ValueError("Absolute Transit client identity file required")
        self._ca_file = private_ca(ca_file)
        self._client_pem_file = client_pem_file
        self._host, self._port = origin.hostname, origin.port
        self._context()
        self._token_file = token_file
        self._mount, self._key, self._scope = mount, key, scope

    def _context(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            context.load_verify_locations(cafile=self._ca_file)
        except (OSError, ValueError):
            raise ObjectUnavailable("transit_ca_unavailable") from None
        if self._client_pem_file is not None:
            # OpenSSL reads the certificate and key separately. Give it two
            # independent offsets. A single atomic replacement can be resolved
            # locally before any TLS connection or Transit request is sent.
            for _ in range(2):
                with (
                    private_file(self._client_pem_file) as certificate,
                    private_file(self._client_pem_file) as key,
                ):
                    if os.path.samestat(os.fstat(certificate.fileno()), os.fstat(key.fileno())):
                        context.load_cert_chain(f"/dev/fd/{certificate.fileno()}", f"/dev/fd/{key.fileno()}", password=b"")
                        return context
            raise ValueError("Transit client identity changed during both opens")
        return context

    def _post(self, operation, data):
        # Read a rotating credential at call time. No redirect, proxy, or
        # provider SDK credential discovery is used for the key service.
        try:
            token = private_text(self._token_file)
        except ValueError:
            raise ObjectUnavailable("transit_credential_invalid") from None
        except OSError:
            raise ObjectUnavailable("transit_credential_unavailable") from None
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,4096}", token):
            raise ObjectUnavailable("transit_credential_invalid")
        try:
            # Trust updates apply to the next connection, including guest
            # deployments that use token authentication without a client cert.
            tls = self._context()
        except (OSError, ValueError):
            raise ObjectUnavailable("transit_client_identity_unavailable") from None
        connection = http.client.HTTPSConnection(
            self._host, self._port, timeout=5, context=tls
        )
        try:
            connection.request(
                "POST",
                f"/v1/{self._mount}/{operation}/{self._key}",
                body=json.dumps(data).encode(),
                headers={"Content-Type": "application/json", "X-Vault-Token": token},
            )
            response = connection.getresponse()
            if response.status != 200:
                reason = "transit_denied" if response.status in (401, 403) else "transit_unavailable"
                raise ObjectUnavailable(reason)
            raw = response.read(MAX_CIPHERTEXT + 1)
            if len(raw) > MAX_CIPHERTEXT:
                raise ObjectUnavailable("transit_invalid_reply")
            result = json.loads(raw)["data"]
            if type(result) is not dict:
                raise ObjectUnavailable("transit_invalid_reply")
            return result
        except TimeoutError:
            raise ObjectUnavailable("transit_timeout") from None
        except ssl.SSLCertVerificationError:
            raise ObjectUnavailable("transit_tls_peer_identity") from None
        except ssl.SSLEOFError:
            raise ObjectUnavailable("transit_tls_interrupted") from None
        except ssl.SSLError as error:
            # Keep only known alert categories. OpenSSL diagnostics may include
            # transport details that should stay out of attachment evidence.
            alert = getattr(error, "reason", None)
            if alert in {
                "SSLV3_ALERT_BAD_CERTIFICATE",
                "SSLV3_ALERT_CERTIFICATE_UNKNOWN",
                "TLSV1_ALERT_UNKNOWN_CA",
                "TLSV13_ALERT_CERTIFICATE_REQUIRED",
            }:
                reason = "transit_tls_client_rejected"
            elif alert == "TLSV1_ALERT_INTERNAL_ERROR":
                reason = "transit_tls_peer_error"
            else:
                reason = "transit_tls"
            raise ObjectUnavailable(reason) from None
        except (OSError, http.client.HTTPException):
            raise ObjectUnavailable("transit_transport") from None
        except (ValueError, TypeError, KeyError):
            raise ObjectUnavailable("transit_invalid_reply") from None
        finally:
            connection.close()

    def _binding(self, key):
        context = encode(
            f"sova-consultation-attachment/v1/{self._scope}/{object_id(key)}".encode()
        )
        return {"context": context, "associated_data": context}

    def encrypt(self, key, content):
        result = self._post(
            "encrypt", {**self._binding(key), "plaintext": encode(content)}
        )
        ciphertext = result.get("ciphertext")
        if type(ciphertext) is not str or not ciphertext.isascii():
            raise ObjectUnavailable("transit_invalid_reply")
        ciphertext = ciphertext.encode("ascii")
        if len(ciphertext) > MAX_CIPHERTEXT or not CIPHERTEXT.fullmatch(ciphertext):
            raise ObjectUnavailable("transit_invalid_reply")
        return ciphertext

    def decrypt(self, key, ciphertext):
        if not CIPHERTEXT.fullmatch(ciphertext):
            raise ObjectUnavailable("attachment_ciphertext_invalid")
        result = self._post(
            "decrypt", {**self._binding(key), "ciphertext": ciphertext.decode("ascii")}
        )
        try:
            plaintext = base64.b64decode(result["plaintext"], validate=True)
        except (ValueError, TypeError, KeyError):
            raise ObjectUnavailable("transit_invalid_reply") from None
        if not 1 <= len(plaintext) <= MAX_ATTACHMENT:
            raise ObjectUnavailable("transit_invalid_reply")
        return plaintext


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate S3 credential fields")
    return fields


@dataclass(slots=True)
class _S3ClientSlot:
    fingerprint: bytes
    client: object
    leases: int = 0


class _RotatingS3Client:
    """One pooled client per observed credential, retired after its last request."""

    def __init__(self, path, factory):
        if not Path(path).is_absolute():
            raise ValueError("Absolute S3 credential file required")
        self._path = path
        self._factory = factory
        self._lock = Lock()
        self._slot = None
        self._closed = False

    def _replace(self, slot):
        prior = self._slot
        self._slot = slot
        if prior is not None and prior.leases == 0:
            prior.client.close()

    @contextmanager
    def borrow(self):
        with self._lock:
            if self._closed:
                raise ObjectUnavailable("s3_credentials_unavailable")
            try:
                raw = private_text(self._path)
                fingerprint = hashlib.sha256(raw.encode()).digest()
                if self._slot is None or self._slot.fingerprint != fingerprint:
                    fields = json.loads(raw, object_pairs_hook=_unique_fields)
                    if (type(fields) is not dict or set(fields) != {"version", "access_key", "secret_key"}
                            or type(fields["version"]) is not int or fields["version"] != 1
                            or not re.fullmatch(r"[A-Za-z0-9_-]{3,128}", fields["access_key"])
                            or not re.fullmatch(r"[!-~]{8,512}", fields["secret_key"])):
                        raise ValueError("Invalid S3 credential fields")
                    client = self._factory(fields["access_key"], fields["secret_key"])
                    self._replace(_S3ClientSlot(fingerprint, client))
            except (OSError, ValueError, TypeError, RecursionError):
                raise ObjectUnavailable("s3_credentials_unavailable") from None
            slot = self._slot
            slot.leases += 1
        try:
            yield slot.client
        finally:
            with self._lock:
                slot.leases -= 1
                if slot is not self._slot and slot.leases == 0:
                    slot.client.close()

    def close(self):
        with self._lock:
            self._closed = True
            self._replace(None)


class OnPremS3Objects:
    def __init__(self, client, *, bucket, prefix, cipher):
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket)
            or ".." in bucket
        ):
            raise ValueError("Registered private bucket required")
        if len(prefix) > 240 or not PREFIX.fullmatch(prefix):
            raise ValueError("Registered fixed object prefix required")
        self._client, self._bucket, self._prefix, self._cipher = (
            client,
            bucket,
            prefix,
            cipher,
        )

    def close(self):
        self._client.close()

    def _borrow_client(self):
        if isinstance(self._client, _RotatingS3Client):
            return self._client.borrow()
        return nullcontext(self._client)

    def _location(self, key):
        return {"Bucket": self._bucket, "Key": self._prefix + "/" + object_id(key)}

    def put(self, key, content):
        from botocore.exceptions import (
            BotoCoreError,
            ClientError,
            ConnectionClosedError,
            ReadTimeoutError,
            SSLError,
        )

        if type(content) is not bytes or not 1 <= len(content) <= MAX_ATTACHMENT:
            raise AppError()
        location = self._location(key)
        try:
            with self._borrow_client() as client:
                ciphertext = self._cipher.encrypt(key, content)
                client.put_object(
                    **location,
                    Body=ciphertext,
                    IfNoneMatch="*",
                    ChecksumSHA256=encode(hashlib.sha256(ciphertext).digest()),
                    ContentType="application/octet-stream",
                    CacheControl="no-store",
                )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if status == 403 or code in {"403", "AccessDenied"}:
                raise ObjectUnavailable("s3_write_denied") from None
            if not conditional_write_can_be_reconciled(exc.response):
                raise ObjectUnavailable("s3_write_unavailable") from None
        except (ConnectionClosedError, ReadTimeoutError):
            pass  # The object server may have committed the PUT before the response was lost.
        except SSLError as error:
            raise ObjectUnavailable(_s3_tls_reason("write", error)) from None
        except BotoCoreError:
            raise ObjectUnavailable("s3_write_transport") from None
        else:
            return

        # The immutable object's authenticated contents settle the request. Never retransmit here.
        try:
            stored = self.get(key)
        except ObjectUnavailable as failure:
            raise ObjectUnavailable("s3_write_unconfirmed") from failure
        if not hmac.compare_digest(stored, content):
            raise Conflict() from None

    def get(self, key):
        from botocore.exceptions import (
            BotoCoreError,
            ChecksumError,
            ClientError,
            ConnectionClosedError,
            ConnectTimeoutError,
            EndpointConnectionError,
            FlexibleChecksumError,
            IncompleteReadError,
            ReadTimeoutError,
            ResponseStreamingError,
            SSLError,
        )

        location = self._location(key)
        try:
            with self._borrow_client() as client:
                result = client.get_object(**location, ChecksumMode="ENABLED")
                with result["Body"] as body:
                    length = result.get("ContentLength")
                    checksum = result.get("ChecksumSHA256")
                    if (
                        type(length) is not int
                        or not 1 <= length <= MAX_CIPHERTEXT
                        or type(checksum) is not str
                    ):
                        raise ObjectUnavailable("s3_read_metadata_invalid")
                    ciphertext = body.read(MAX_CIPHERTEXT + 1)
                    if len(ciphertext) != length or not hmac.compare_digest(
                        encode(hashlib.sha256(ciphertext).digest()), checksum
                    ):
                        raise ObjectUnavailable("s3_read_integrity_failed")
        except ClientError as exc:
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            error = exc.response.get("Error", {}).get("Code")
            if status == 403 or error in {"403", "AccessDenied"}:
                raise ObjectUnavailable("s3_read_denied") from None
            if status == 404 or error in {"404", "NoSuchKey"}:
                raise ObjectUnavailable("s3_read_not_found") from None
            raise ObjectUnavailable("s3_read_unavailable") from None
        except SSLError as error:
            raise ObjectUnavailable(_s3_tls_reason("read", error)) from None
        except (ConnectTimeoutError, EndpointConnectionError):
            raise ObjectUnavailable("s3_read_connection") from None
        except ReadTimeoutError:
            raise ObjectUnavailable("s3_read_timeout") from None
        except (ConnectionClosedError, IncompleteReadError, ResponseStreamingError):
            raise ObjectUnavailable("s3_read_interrupted") from None
        except (ChecksumError, FlexibleChecksumError):
            raise ObjectUnavailable("s3_read_integrity_failed") from None
        except (BotoCoreError, OSError):
            raise ObjectUnavailable("s3_read_transport") from None
        except (ValueError, TypeError, KeyError):
            raise ObjectUnavailable("s3_read_metadata_invalid") from None
        return self._cipher.decrypt(key, ciphertext)


def configured_onprem_objects(env=os.environ):
    import boto3
    from botocore.config import Config

    origin = https_origin(env["CONSULTATION_ONPREM_S3_ENDPOINT"])
    s3_ca = private_ca(env["CONSULTATION_ONPREM_S3_CA_FILE"])
    region = env["CONSULTATION_S3_REGION"]
    cipher = TransitCipher(
        endpoint=env["CONSULTATION_TRANSIT_ENDPOINT"],
        ca_file=env["CONSULTATION_TRANSIT_CA_FILE"],
        token_file=env["CONSULTATION_TRANSIT_TOKEN_FILE"],
        client_pem_file=env.get("CONSULTATION_TRANSIT_CLIENT_PEM_FILE"),
        mount=env["CONSULTATION_TRANSIT_MOUNT"],
        key=env["CONSULTATION_TRANSIT_KEY"],
        scope=env["CONSULTATION_TRANSIT_SCOPE"],
    )
    config = Config(
        s3={"addressing_style": "path"},
        signature_version="s3v4",
        proxies={},
        ignore_configured_endpoint_urls=True,
        connect_timeout=3,
        read_timeout=5,
        retries={"total_max_attempts": 1},
    )

    def create_client(access_key, secret_key):
        # Do not use Boto3's process-wide default session for rotating clients.
        return boto3.Session().client(
            "s3", endpoint_url=f"https://{origin.netloc}", verify=s3_ca,
            region_name=region, config=config,
            aws_access_key_id=access_key, aws_secret_access_key=secret_key,
        )

    legacy_files = ("CONSULTATION_ONPREM_S3_ACCESS_FILE", "CONSULTATION_ONPREM_S3_SECRET_FILE")
    if "CONSULTATION_ONPREM_S3_CREDENTIAL_FILE" in env:
        if any(name in env for name in legacy_files):
            raise ValueError("Choose one S3 credential file mode")
        client = _RotatingS3Client(env["CONSULTATION_ONPREM_S3_CREDENTIAL_FILE"], create_client)
    else:
        client = create_client(*(private_text(env[name]) for name in legacy_files))
    try:
        objects = OnPremS3Objects(
            client,
            cipher=cipher,
            bucket=env["CONSULTATION_S3_BUCKET"],
            prefix=env["CONSULTATION_S3_PREFIX"],
        )
        with objects._borrow_client():
            return objects
    except Exception:
        client.close()
        raise
