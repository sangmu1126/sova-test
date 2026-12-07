"""Compare the bytes a qualification recorded with the bytes present at its end."""

from hashlib import sha256


def changed_sources(directory, fingerprints):
    changed = []
    for relative, expected in fingerprints.items():
        try:
            actual = sha256((directory / relative).read_bytes()).hexdigest()
        except OSError:
            actual = None
        if actual != expected:
            changed.append(relative)
    return sorted(changed)
