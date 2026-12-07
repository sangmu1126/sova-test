"""Private S3 attachments protected by customer-operated OpenBao Transit."""

import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import ssl
from urllib.parse import urlsplit

from .objects import ObjectUnavailable, object_id
from .private_files import private_text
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


class TransitCipher:
    def __init__(self, *, endpoint, ca_file, token_file, mount, key, scope):
        if (
            not NAME.fullmatch(mount)
            or not NAME.fullmatch(key)
            or not SCOPE.fullmatch(scope)
        ):
            raise ValueError(
                "Registered Transit mount, key and tenant/app scope required"
            )
        origin = https_origin(endpoint)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=private_ca(ca_file))
        self._host, self._port, self._tls = origin.hostname, origin.port, context
        self._token_file = token_file
        self._mount, self._key, self._scope = mount, key, scope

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
        connection = http.client.HTTPSConnection(
            self._host, self._port, timeout=5, context=self._tls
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
        except ssl.SSLError:
            raise ObjectUnavailable("transit_tls") from None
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

    def _location(self, key):
        return {"Bucket": self._bucket, "Key": self._prefix + "/" + object_id(key)}

    def put(self, key, content):
        from botocore.exceptions import (
            BotoCoreError,
            ClientError,
            ConnectionClosedError,
            ReadTimeoutError,
        )

        if type(content) is not bytes or not 1 <= len(content) <= MAX_ATTACHMENT:
            raise AppError()
        location = self._location(key)
        ciphertext = self._cipher.encrypt(key, content)
        try:
            self._client.put_object(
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
            if code not in {"PreconditionFailed", "412"} and status not in {500, 502, 503, 504}:
                raise ObjectUnavailable("s3_write_unavailable") from None
        except (ConnectionClosedError, ReadTimeoutError):
            pass  # The object server may have committed the PUT before the response was lost.
        except BotoCoreError:
            raise ObjectUnavailable("s3_write_transport") from None
        else:
            return

        # The immutable object's authenticated contents settle the request. Never retransmit here.
        try:
            stored = self.get(key)
        except ObjectUnavailable:
            raise ObjectUnavailable("s3_write_unconfirmed") from None
        if not hmac.compare_digest(stored, content):
            raise Conflict() from None

    def get(self, key):
        from botocore.exceptions import BotoCoreError, ClientError

        location = self._location(key)
        try:
            result = self._client.get_object(**location, ChecksumMode="ENABLED")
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
    cipher = TransitCipher(
        endpoint=env["CONSULTATION_TRANSIT_ENDPOINT"],
        ca_file=env["CONSULTATION_TRANSIT_CA_FILE"],
        token_file=env["CONSULTATION_TRANSIT_TOKEN_FILE"],
        mount=env["CONSULTATION_TRANSIT_MOUNT"],
        key=env["CONSULTATION_TRANSIT_KEY"],
        scope=env["CONSULTATION_TRANSIT_SCOPE"],
    )
    client = boto3.client(
        "s3",
        endpoint_url=f"https://{origin.netloc}",
        verify=s3_ca,
        region_name=env["CONSULTATION_S3_REGION"],
        aws_access_key_id=private_text(env["CONSULTATION_ONPREM_S3_ACCESS_FILE"]),
        aws_secret_access_key=private_text(env["CONSULTATION_ONPREM_S3_SECRET_FILE"]),
        config=Config(
            s3={"addressing_style": "path"},
            signature_version="s3v4",
            proxies={},
            ignore_configured_endpoint_urls=True,
            connect_timeout=3,
            read_timeout=5,
            retries={"total_max_attempts": 1},
        ),
    )
    try:
        return OnPremS3Objects(
            client,
            cipher=cipher,
            bucket=env["CONSULTATION_S3_BUCKET"],
            prefix=env["CONSULTATION_S3_PREFIX"],
        )
    except Exception:
        client.close()
        raise
