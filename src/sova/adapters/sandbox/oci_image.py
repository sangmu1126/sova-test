"""Verify the manifest identity of a single-platform local OCI image layout."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
import re
import stat

from sova.domain.contracts import ContractError
from sova.domain.json_documents import json_document


_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_CONFIG = "application/vnd.oci.image.config.v1+json"
_LAYERS = frozenset("application/vnd.oci.image.layer.v1.tar" + suffix for suffix in ("", "+gzip", "+zstd"))
_METADATA_BYTES = 1024 * 1024
_IMAGE_BYTES = 512 * 1024 * 1024
_CHUNK = 1024 * 1024


@contextmanager
def _open(directory, name, *, is_dir=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags | (os.O_DIRECTORY if is_dir else 0), dir_fd=directory)
    try:
        info = os.fstat(fd)
        if not is_dir and not stat.S_ISREG(info.st_mode):
            raise ContractError("OCI layout accepts regular files without following symbolic links")
        yield fd, info.st_size
    finally:
        os.close(fd)


def _small_document(directory, name):
    with _open(directory, name) as (fd, size):
        if not 0 < size <= _METADATA_BYTES:
            raise ContractError("OCI metadata exceeds its limit")
        with os.fdopen(os.dup(fd), "rb") as file:
            data = file.read(_METADATA_BYTES + 1)
        return json_document(data.decode(), _METADATA_BYTES)


def _blob(directory, descriptor, media, *, metadata):
    if (type(descriptor) is not dict or descriptor.get("mediaType") not in media
            or "urls" in descriptor or "data" in descriptor or type(descriptor.get("size")) is not int
            or type(descriptor.get("digest")) is not str
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", descriptor["digest"])):
        raise ContractError("OCI descriptor rejected")
    digest = descriptor["digest"].removeprefix("sha256:")
    size = descriptor["size"]
    if not 0 < size <= (_METADATA_BYTES if metadata else _IMAGE_BYTES):
        raise ContractError("OCI blob exceeds its limit")
    with _open(directory, digest) as (fd, actual_size):
        if size != actual_size:
            raise ContractError("OCI blob length differs")
        measured = hashlib.sha256()
        body = bytearray() if metadata else None
        remaining = size
        while remaining > 0:
            chunk = os.read(fd, min(_CHUNK, remaining))
            if not chunk:
                raise ContractError("OCI blob ended early")
            measured.update(chunk)
            if body is not None:
                body.extend(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1) or measured.hexdigest() != digest:
            raise ContractError("OCI blob digest differs")
    return json_document(body.decode(), _METADATA_BYTES) if body is not None else None


def image_identity(path, *, architecture):
    if architecture not in ("amd64", "arm64"):
        raise ContractError("Registered OCI Linux architecture required")
    try:
        with ExitStack() as stack:
            root, _ = stack.enter_context(_open(None, path, is_dir=True))
            layout = _small_document(root, "oci-layout")
            index = _small_document(root, "index.json")
            if not isinstance(index, dict) or index.get("schemaVersion") != 2 or layout != {"imageLayoutVersion": "1.0.0"}:
                raise ContractError("OCI image layout metadata differs")
            manifests = index.get("manifests")
            if type(manifests) is not list or len(manifests) != 1:
                raise ContractError("One platform-specific OCI manifest is required")
            blobs, _ = stack.enter_context(_open(root, "blobs", is_dir=True))
            hashes, _ = stack.enter_context(_open(blobs, "sha256", is_dir=True))
            selected = manifests[0]
            manifest = _blob(hashes, selected, (_MANIFEST,), metadata=True)
            if type(manifest) is not dict or manifest.get("schemaVersion") != 2 or "subject" in manifest:
                raise ContractError("OCI image manifest required")
            platform = selected.get("platform")
            if platform is not None and (type(platform) is not dict
                    or (platform.get("os"), platform.get("architecture")) != ("linux", architecture)):
                raise ContractError("OCI index platform differs")
            config_ref = manifest.get("config")
            config = _blob(hashes, config_ref, (_CONFIG,), metadata=True)
            if type(config) is not dict or (config.get("os"), config.get("architecture")) != ("linux", architecture):
                raise ContractError("OCI image platform differs")
            layers = manifest.get("layers")
            if (type(layers) is not list or not 1 <= len(layers) <= 64
                    or any(type(layer) is not dict or type(layer.get("size")) is not int for layer in layers)
                    or sum(layer["size"] for layer in layers) > _IMAGE_BYTES):
                raise ContractError("OCI image layer bound exceeded")
            for layer in layers:
                _blob(hashes, layer, _LAYERS, metadata=False)
            rootfs = config.get("rootfs")
            diff_ids = None
            if rootfs is not None:
                if (type(rootfs) is not dict or rootfs.get("type") != "layers"
                        or type(rootfs.get("diff_ids")) is not list or len(rootfs["diff_ids"]) != len(layers)
                        or any(type(value) is not str or not re.fullmatch(r"sha256:[a-f0-9]{64}", value)
                               for value in rootfs["diff_ids"])):
                    raise ContractError("OCI uncompressed layer configuration is invalid")
                diff_ids = tuple(rootfs["diff_ids"])
    except (OSError, TypeError, UnicodeError):
        raise ContractError("Invalid or unavailable OCI image layout") from None
    return {"manifest_digest": selected["digest"], "config_digest": config_ref["digest"], "os": "linux",
            "architecture": architecture, "layer_count": len(layers), "diff_ids": diff_ids}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("layout")
    parser.add_argument("--architecture", choices=("amd64", "arm64"), required=True)
    args = parser.parse_args()
    print(json.dumps(image_identity(args.layout, architecture=args.architecture), sort_keys=True))


if __name__ == "__main__":
    main()
