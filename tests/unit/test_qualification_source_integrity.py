from hashlib import sha256
import subprocess

import pytest

from qualification_source_integrity import changed_sources, record_sources


def test_source_integrity_checks_build_input_and_sql_bytes(tmp_path):
    sources = {"app.py": b"READY = True", "schema.sql": b"SELECT 1", "console.js": b"export {}"}
    for name, contents in sources.items():
        (tmp_path / name).write_bytes(contents)
    fingerprints = {name: sha256(contents).hexdigest() for name, contents in sources.items()}

    assert changed_sources(tmp_path, fingerprints) == []
    (tmp_path / "schema.sql").write_bytes(b"SELECT 2")
    (tmp_path / "console.js").unlink()

    assert changed_sources(tmp_path, fingerprints) == ["console.js", "schema.sql"]


def test_a_checkout_commit_requires_the_committed_blob_bytes(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q", "--template=")
    program, generated = tmp_path / "service.py", tmp_path / "console.js"
    alias, second = tmp_path / "sql-alias.py", tmp_path / "second.py"
    program.write_bytes(b"READY = True\n")
    second.write_bytes(program.read_bytes())
    alias.symlink_to(program.name)
    generated.write_bytes(b"export {}\n")
    git("add", "service.py", "sql-alias.py", "second.py")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "-c", "commit.gpgsign=false",
        "commit", "-qm", "fixture")
    head = git("rev-parse", "HEAD")

    exact = record_sources(tmp_path, (program, alias), (generated,))
    assert exact["source_commit"] == exact["checkout_head"] == head
    assert exact["source_checkout_mismatches"] == []
    assert exact["generated_artifacts_sha256"] == {"console.js": exact["sources_sha256"]["console.js"]}
    assert changed_sources(tmp_path, exact["sources_sha256"], exact["source_links_sha256"]) == []
    alias.unlink()
    alias.symlink_to(second.name)
    assert changed_sources(tmp_path, exact["sources_sha256"], exact["source_links_sha256"]) == ["sql-alias.py"]
    assert record_sources(tmp_path, (alias,))["source_commit"] is None
    alias.unlink()
    external = tmp_path.with_name(tmp_path.name + "-outside-checkout")
    external.write_bytes(b"not a source input\n")
    try:
        alias.symlink_to(external)
        with pytest.raises(ValueError, match="outside its recorded checkout"):
            record_sources(tmp_path, (alias,))
    finally:
        external.unlink()
    alias.unlink()
    alias.symlink_to(program.name)

    git("update-index", "--assume-unchanged", "service.py")
    program.write_bytes(b"READY = False\n")
    extra = tmp_path / "added.py"
    extra.write_bytes(b"EXPERIMENTAL = True\n")
    assert git("status", "--porcelain", "--untracked-files=no") == ""
    mixed = record_sources(tmp_path, (program, extra), (generated,))
    assert mixed["source_commit"] is None and mixed["checkout_head"] == head
    assert mixed["source_checkout_mismatches"] == ["added.py", "service.py"]
    assert mixed["sources_sha256"]["service.py"] != exact["sources_sha256"]["service.py"]
