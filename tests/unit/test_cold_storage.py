"""Destructive recovery boundaries, not a claim of cloud acceptance."""

import base64
import hashlib
import importlib
import io
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def module(monkeypatch):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[2] / "infra/personal-journey")
    )
    return importlib.import_module("cold_storage")


@pytest.mark.parametrize(
    "tamper",
    [
        None,
        "missing_volume",
        "no_user_decision",
        "unknown_group",
        "wrong_hash",
        "false_complete_claim",
    ],
)
def test_retained_groups_allow_primary_recovery_only_with_bound_receipt(
    module, tmp_path, tamper
):
    import json

    tmp_path.chmod(0o700)
    directory = tmp_path / "cleanup"
    directory.mkdir(mode=0o700)
    retained = list(module.RETAINABLE_LEGACY_GROUPS)
    receipt = {
        "archive_id": "archive",
        "completed": True,
        "steps": {k: {"state": "CONFIRMED"} for k in module.PRIMARY_DELETE_STEPS},
        "retained_legacy_security_groups": retained,
        "retention_decision": "user_confirmed_preserve_shared_rules_and_two_groups",
    }
    if tamper == "missing_volume":
        receipt["steps"]["volume"]["state"] = "IN_FLIGHT"
    if tamper == "no_user_decision":
        receipt.pop("retention_decision")
    if tamper == "unknown_group":
        retained.append("sg-unknown")
    path = directory / "original.json"
    path.write_text(json.dumps(receipt))
    path.chmod(0o600)
    archive = object.__new__(module.Archive)
    archive.root = tmp_path
    archive.state = {
        "complete": True,
        "archive_id": "archive",
        "cloud_deleted": False,
        "primary_resources_deleted": True,
        "retained_legacy_security_groups": retained,
        "deletion_receipt_sha256": module.digest(path),
    }
    if tamper == "wrong_hash":
        archive.state["deletion_receipt_sha256"] = "0" * 64
    if tamper == "false_complete_claim":
        archive.state["cloud_deleted"] = True
    if tamper is None:
        assert archive.primary_deleted() is True
    else:
        with pytest.raises(module.Refused):
            archive.primary_deleted()


def test_export_raw_holes_and_block_checksum(module, monkeypatch):
    monkeypatch.setattr(module, "BLOCK", 8)
    data = b"abcdefgh"
    page = {
        "BlockSize": 8,
        "VolumeSize": 1,
        "Blocks": [{"BlockIndex": 1, "BlockToken": "private"}],
    }
    ebs = SimpleNamespace(
        list_snapshot_blocks=lambda **_: page,
        get_snapshot_block=lambda **_: {
            "BlockData": io.BytesIO(data),
            "DataLength": 8,
            "ChecksumAlgorithm": "SHA256",
            "Checksum": base64.b64encode(hashlib.sha256(data).digest()).decode(),
        },
    )
    out = io.BytesIO()
    module.export_snapshot(ebs, "snap-bound", out, 1)
    assert out.getvalue() == bytes(8) + data + bytes(8 * 2046)


@pytest.mark.parametrize(
    "change", [{"Checksum": "wrong"}, {"ChecksumAlgorithm": "SHA1"}, {"DataLength": 7}]
)
def test_export_corrupt_aws_block_is_rejected(module, monkeypatch, change):
    monkeypatch.setattr(module, "BLOCK", 8)
    response = {
        "BlockData": io.BytesIO(b"abcdefgh"),
        "DataLength": 8,
        "ChecksumAlgorithm": "SHA256",
        "Checksum": base64.b64encode(hashlib.sha256(b"abcdefgh").digest()).decode(),
        **change,
    }
    ebs = SimpleNamespace(
        list_snapshot_blocks=lambda **_: {
            "BlockSize": 8,
            "VolumeSize": 1,
            "Blocks": [{"BlockIndex": 0, "BlockToken": "private"}],
        },
        get_snapshot_block=lambda **_: {
            **response,
            "BlockData": io.BytesIO(b"abcdefgh"),
        },
    )
    with pytest.raises(module.Refused):
        module.export_snapshot(ebs, "snap-bound", io.BytesIO(), 1)


@pytest.mark.parametrize("index", [-1, 2048])
def test_export_rejects_out_of_range_blocks(module, monkeypatch, index):
    monkeypatch.setattr(module, "BLOCK", 8)
    ebs = SimpleNamespace(
        list_snapshot_blocks=lambda **_: {
            "BlockSize": 8,
            "VolumeSize": 1,
            "Blocks": [{"BlockIndex": index, "BlockToken": "private"}],
        }
    )
    with pytest.raises(module.Refused):
        module.export_snapshot(ebs, "snap-bound", io.BytesIO(), 1)


@pytest.mark.parametrize("raw", [b"", bytes(8 * 2048 - 1), bytes(8 * 2048 + 1)])
def test_import_truncated_or_extra_data_never_sealed(module, monkeypatch, raw):
    monkeypatch.setattr(module, "BLOCK", 8)
    ebs = SimpleNamespace(
        put_snapshot_block=lambda **_: pytest.fail("zero data should not be written")
    )
    with pytest.raises(module.Refused):
        module.import_snapshot(ebs, "snap-bound", io.BytesIO(raw), 1)


def test_import_binds_order_and_skips_zero_blocks(module, monkeypatch):
    monkeypatch.setattr(module, "BLOCK", 8)
    calls = []

    def put(**kw):
        calls.append(kw)
        return {"Checksum": kw["Checksum"], "ChecksumAlgorithm": "SHA256"}

    raw = b"abcdefgh" + bytes(8 * 2046) + b"ijklmnop"
    result = module.import_snapshot(
        SimpleNamespace(put_snapshot_block=put), "snap-bound", io.BytesIO(raw), 1
    )
    assert [c["BlockIndex"] for c in calls] == [0, 2047]
    expected = hashlib.sha256(
        hashlib.sha256(raw[:8]).digest() + hashlib.sha256(raw[-8:]).digest()
    ).digest()
    assert result == {
        "blocks": 2,
        "aggregate": base64.b64encode(expected).decode(),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def test_wrong_restic_binary_refused_before_any_command(module, tmp_path):
    tmp_path.chmod(0o700)
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/restic").write_bytes(b"imposter")
    with pytest.raises(module.Refused):
        module.Archive(tmp_path)


def test_export_handles_short_stream_reads_without_accepting_truncation(
    module, monkeypatch
):
    monkeypatch.setattr(module, "BLOCK", 8)

    class ShortRead(io.BytesIO):
        def read(self, n=-1):
            return super().read(min(n, 3) if n >= 0 else 3)

    data = b"abcdefgh"
    ebs = SimpleNamespace(
        list_snapshot_blocks=lambda **_: {
            "BlockSize": 8,
            "VolumeSize": 1,
            "Blocks": [{"BlockIndex": 0, "BlockToken": "private"}],
        },
        get_snapshot_block=lambda **_: {
            "BlockData": ShortRead(data),
            "DataLength": 8,
            "ChecksumAlgorithm": "SHA256",
            "Checksum": base64.b64encode(hashlib.sha256(data).digest()).decode(),
        },
    )
    out = io.BytesIO()
    module.export_snapshot(ebs, "snap-bound", out, 1)
    assert out.getvalue() == data + bytes(8 * 2047)


def test_disk_checkpoint_resume_skips_committed_ranges(module, monkeypatch):
    from contextlib import contextmanager

    monkeypatch.setattr(module, "BLOCK", 8)
    requested = []
    blocks = [{"BlockIndex": i, "BlockToken": "private"} for i in (0, 257, 1700)]

    def get(**kw):
        i = kw["BlockIndex"]
        requested.append(i)
        data = bytes([i % 250 + 1]) * 8
        return {
            "BlockData": io.BytesIO(data),
            "DataLength": 8,
            "ChecksumAlgorithm": "SHA256",
            "Checksum": base64.b64encode(hashlib.sha256(data).digest()).decode(),
        }

    ebs = SimpleNamespace(
        list_snapshot_blocks=lambda **_: {
            "BlockSize": 8,
            "VolumeSize": 1,
            "Blocks": blocks,
        },
        get_snapshot_block=get,
    )

    class MemoryArchive:
        def __init__(self):
            self.state = {"entries": {}}
            self.data = {}
            self.fail = True

        def store(self, name, producer):
            if name == "disk-segment/00000512" and self.fail:
                self.fail = False
                raise RuntimeError("one interrupted segment")
            out = io.BytesIO()
            producer(out)
            data = out.getvalue()
            self.data[name] = data
            entry = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            self.state["entries"][name] = entry
            return entry

        @contextmanager
        def stream(self, name):
            yield io.BytesIO(self.data[name])

    archive = MemoryArchive()
    with pytest.raises(RuntimeError):
        module.checkpoint_disk(archive, ebs, "snap-bound", 1)
    assert requested == [0, 257]
    module.checkpoint_disk(archive, ebs, "snap-bound", 1)
    assert requested == [0, 257, 1700]
    expected = bytearray(2048 * 8)
    for i in (0, 257, 1700):
        expected[i * 8 : (i + 1) * 8] = bytes([i % 250 + 1]) * 8
    assert archive.data["source-root.raw"] == expected
    assert (
        archive.state["entries"]["source-root.raw"]["sha256"]
        == hashlib.sha256(expected).hexdigest()
    )


def test_newly_completed_snapshot_read_visibility_is_bounded_and_retried(
    module, monkeypatch
):
    from botocore.exceptions import ClientError

    monkeypatch.setattr(module, "BLOCK", 8)
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    calls = []

    def page(**kw):
        calls.append(kw)
        if len(calls) == 1:
            raise ClientError(
                {"Error": {"Code": "ResourceNotFoundException"}}, "ListSnapshotBlocks"
            )
        return {"BlockSize": 8, "VolumeSize": 1, "Blocks": []}

    result = io.BytesIO()
    module.export_snapshot(
        SimpleNamespace(list_snapshot_blocks=page), "snap-bound", result, 1
    )
    assert len(calls) == 2 and result.getvalue() == bytes(8 * 2048)
