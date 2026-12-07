from hashlib import sha256

from qualification_source_integrity import changed_sources


def test_source_integrity_checks_build_input_and_sql_bytes(tmp_path):
    sources = {"app.py": b"READY = True", "schema.sql": b"SELECT 1", "console.js": b"export {}"}
    for name, contents in sources.items():
        (tmp_path / name).write_bytes(contents)
    fingerprints = {name: sha256(contents).hexdigest() for name, contents in sources.items()}

    assert changed_sources(tmp_path, fingerprints) == []
    (tmp_path / "schema.sql").write_bytes(b"SELECT 2")
    (tmp_path / "console.js").unlink()

    assert changed_sources(tmp_path, fingerprints) == ["console.js", "schema.sql"]
