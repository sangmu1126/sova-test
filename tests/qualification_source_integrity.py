"""Bind qualification inputs to the recorded checkout and detect mid-run changes."""

from hashlib import new, sha256
import os
from pathlib import Path
import subprocess


def _read_source(directory, path):
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(directory):
        raise ValueError("Qualification source points outside its recorded checkout")
    pointer = None
    if path.is_symlink():
        link = os.readlink(path)
        if os.path.isabs(link) or Path(os.path.normpath(path.parent / link)) != resolved:
            raise ValueError("Qualification source links must point directly to a file in the checkout")
        pointer = os.fsencode(link)
    elif resolved != path:
        raise ValueError("Qualification source directories must be inside their recorded checkout")
    return resolved, resolved.read_bytes(), pointer


def record_sources(directory, sources, generated=()):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=directory, text=True).strip()
    tree = subprocess.check_output(["git", "ls-tree", "-rz", "--full-tree", head], cwd=directory)
    tracked = {}
    for record in tree.split(b"\0"):
        if record:
            entry, path = record.split(b"\t", 1)
            mode, kind, oid = entry.split(b" ")
            if kind == b"blob":
                tracked[os.fsdecode(path)] = (mode, oid.decode("ascii"))

    fingerprint, source_links, unmatched = {}, {}, []
    algorithm = "sha256" if len(head) == 64 else "sha1"

    def git_blob(data):
        return new(algorithm, f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()

    for path in dict.fromkeys(sources):
        relative = path.relative_to(directory).as_posix()
        resolved, data, pointer = _read_source(directory, path)
        mode, oid = tracked.get(resolved.relative_to(directory).as_posix(), (None, None))
        fingerprint[relative] = sha256(data).hexdigest()
        if pointer is not None:
            source_links[relative] = sha256(pointer).hexdigest()
        if (mode not in (b"100644", b"100755") or oid != git_blob(data)
                or (pointer is not None and tracked.get(relative) != (b"120000", git_blob(pointer)))):
            unmatched.append(relative)

    generated_fingerprints = {}
    for path in generated:
        _, data, pointer = _read_source(directory, path)
        relative = path.relative_to(directory).as_posix()
        generated_fingerprints[relative] = sha256(data).hexdigest()
        if pointer is not None:
            source_links[relative] = sha256(pointer).hexdigest()
    return {"source_commit": head if not unmatched else None, "checkout_head": head,
            "source_checkout_mismatches": sorted(unmatched),
            "sources_sha256": fingerprint | generated_fingerprints,
            "source_links_sha256": source_links,
            "generated_artifacts_sha256": generated_fingerprints}


def changed_sources(directory, fingerprints, source_links=None):
    source_links = source_links or {}
    changed = []
    for relative, expected in fingerprints.items():
        try:
            _, contents, link = _read_source(directory, directory / relative)
            actual = sha256(contents).hexdigest()
            link_fingerprint = sha256(link).hexdigest() if link is not None else None
        except (OSError, RuntimeError, ValueError):
            actual, link_fingerprint = None, None
        if actual != expected or link_fingerprint != source_links.get(relative):
            changed.append(relative)
    return sorted(changed)
