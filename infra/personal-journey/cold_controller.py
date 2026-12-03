"""Operator cold archive/rebuild CLI. Cloud originals require proven restoration."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
DEFAULT = ROOT.parents[1] / "local-dev-records/sova-cold-archive-20261203"


def activate_restored_source(restore):
    from environment_lifecycle import exclusive

    with exclusive(ROOT / ".local-notes/environment/state"):
        return _activate_restored_source_locked(restore)


def _activate_restored_source_locked(restore):
    from environment_lifecycle import atomic_json, read_private

    if restore.state.get("phase") != "READY" or restore.state["mode"] != "recovery":
        raise ValueError("Only proven original-scope recovery can become active")
    private = ROOT / ".local-notes/environment"
    config = read_private(private / "config.json")
    original = config["source_instance"]
    path = Path(config["workspace"]) / "active.json"
    active = read_private(path) if path.exists() else None
    if active and (
        active["state"] != "DOWN"
        or active["instance"] not in (original, restore.state["instance"])
    ):
        raise ValueError("Active lifecycle changed; binding needs manual inspection")
    config["source_instance"] = restore.state["instance"]
    atomic_json(
        private / "source-binding.json",
        {
            "version": 1,
            "account": "265233844540",
            "run_id": "b0be270e62",
            "source_instance": restore.state["instance"],
            "vpc_id": restore.result("vpc"),
            "archive_id": restore.state["archive_id"],
            "restore_journal": str(restore.path),
            "restore_journal_sha256": hashlib.sha256(
                restore.path.read_bytes()
            ).hexdigest(),
        },
    )
    atomic_json(private / "config.json", config)
    path = Path(config["workspace"]) / "active.json"
    if path.exists():
        active = read_private(path)
        if active["state"] != "DOWN" or active["instance"] not in (
            original,
            restore.state["instance"],
        ):
            raise ValueError(
                "Active lifecycle changed; binding needs manual inspection"
            )
        if original != restore.state["instance"]:
            atomic_json(private / "pre-cold-active.json", active)
        active.update(
            instance=restore.state["instance"],
            restored_from_archive=restore.state["archive_id"],
        )
        atomic_json(path, active)
    atomic_json(
        private / "cold-state.json",
        {
            "state": "RESTORED_STOPPED",
            "archive": str(restore.archive.root),
            "source_instance": restore.state["instance"],
            "cloud_data_recovered": True,
            "product_migration_complete": False,
        },
    )


def finalize_disposed_recovery(cleanup):
    """Keep completed recovery evidence and release the next recovery slot."""
    from environment_lifecycle import atomic_json, exclusive, private_directory, read_private
    from personal_source import ORIGINAL_INSTANCE

    private = ROOT / ".local-notes/environment"
    with exclusive(private / "state"):
        scope = cleanup.recovery_scope()
        if not cleanup.state.get("completed") or any(cleanup.recovery_inventory(*scope).values()):
            raise ValueError("Independent empty recovery inventory required")
        journal = read_private(cleanup.archive.root / "recovery/journal.json")
        config_path = private / "config.json"
        config = read_private(config_path)
        active_path = Path(config["workspace"]) / "active.json"
        if active_path != private / "state/active.json":
            raise ValueError("Control workspace changed")
        active = read_private(active_path)
        if active["state"] != "DOWN" or active["instance"] not in (ORIGINAL_INSTANCE, journal.get("instance")):
            raise ValueError("Local maintenance still needs reconciliation")
        if config["source_instance"] not in (ORIGINAL_INSTANCE, journal.get("instance")):
            raise ValueError("Configured source differs from the disposed recovery")
        destination = private_directory(cleanup.archive.root / "retired-recoveries") / scope[0]
        if destination.exists():
            raise ValueError("Retired recovery evidence already exists")
        binding_path = private / "source-binding.json"
        binding = read_private(binding_path) if binding_path.exists() else None
        if binding is not None and (
            binding["source_instance"] != journal.get("instance")
            or binding["archive_id"] != journal["archive_id"]
            or Path(binding["restore_journal"]) != cleanup.archive.root / "recovery/journal.json"
        ):
            raise ValueError("A different source binding cannot be retired")
        if binding is not None:
            atomic_json(cleanup.archive.root / "recovery/retired-source-binding.json", binding)
        atomic_json(config_path, {**config, "source_instance": ORIGINAL_INSTANCE})
        atomic_json(active_path, {**active, "instance": ORIGINAL_INSTANCE})
        if binding is not None:
            binding_path.unlink()
        atomic_json(private / "cold-state.json", {
            "state": "AWS_DELETED" if cleanup.archive.state.get("cloud_deleted") else "PRIMARY_AWS_DELETED_LEGACY_RETAINED",
            "archive": str(cleanup.archive.root), "local_VM_preserved": True,
            "retained_legacy_security_groups": cleanup.archive.state.get("retained_legacy_security_groups", []),
        })
        (cleanup.archive.root / "recovery").rename(destination)
    print(json.dumps({"recovery_retired": True, "next_recovery_slot_available": True}))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "operation",
        choices=[
            "plan",
            "status",
            "backup",
            "verify",
            "trial",
            "cleanup-trial",
            "cleanup-recovery",
            "finalize-recovery",
            "delete",
            "restore",
            "up",
        ],
        nargs="?",
        default="plan",
    )
    p.add_argument("--archive", type=Path, default=DEFAULT)
    p.add_argument("--hours", type=int, default=2)
    p.add_argument("--application-only", action="store_true")
    p.add_argument(
        "--retain-legacy-groups",
        action="store_true",
        help="Explicitly retain the two retired groups and shared rules; only for delete",
    )
    a = p.parse_args()
    if a.retain_legacy_groups and a.operation != "delete":
        raise ValueError("Retention decision is only valid with delete")
    if a.application_only and a.operation not in ("restore", "up"):
        raise ValueError("Application-only scope is only valid with restore or up")
    if a.operation == "up" and not 1 <= a.hours <= 8:
        raise ValueError("One to eight hours required before any cloud restoration")
    config = json.loads((ROOT / ".local-notes/environment/config.json").read_text())
    if Path(sys.executable).absolute() != Path(config["python"]).absolute():
        os.execv(
            config["python"],
            [config["python"], str(Path(__file__).resolve()), *sys.argv[1:]],
        )
    if a.operation == "plan":
        print(
            json.dumps(
                {
                    "scope": "personal Sova AWS only",
                    "archive": str(a.archive),
                    "flow": [
                        "encrypted backup",
                        "independent isolated cloud restore",
                        "compare all data",
                        "delete original AWS resources",
                    ],
                    "local_VM_Git_and_backup_preserved": True,
                    "secrets_recovery_window_days": 30,
                    "second_offsite_copy_created": False,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    from cold_storage import Archive

    archive = Archive(a.archive)
    archive.initialize()
    if a.operation == "status":
        from environment_lifecycle import read_private

        latest_path = ROOT / ".local-notes/environment/cold-state.json"
        latest = read_private(latest_path) if latest_path.exists() else None
        print(
            json.dumps(
                {
                    "last_local_environment_record": latest,
                    "live_AWS_inventory_checked": False,
                },
                ensure_ascii=False,
            )
        )
        print(
            json.dumps(
                {
                    k: archive.state.get(k)
                    for k in (
                        "archive_id",
                        "complete",
                        "verified_entries",
                        "completed_at",
                        "earlier_resources_verified",
                        "cloud_deleted",
                        "primary_resources_deleted",
                        "retained_legacy_security_groups",
                    )
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    elif a.operation == "backup":
        from cold_backup import backup
        from cold_extras import backup_extras

        if not archive.state.get("complete"):
            backup(a.archive)
        archive.initialize()
        if not archive.state.get("earlier_resources_verified"):
            backup_extras(a.archive)
    elif a.operation == "verify":
        archive.verify()
        print(
            json.dumps(
                {
                    "encrypted_archive_bytes_verified": True,
                    "entries": len(archive.state["entries"]),
                }
            )
        )
    elif a.operation == "trial":
        from cold_restore import Restore

        Restore(a.archive, "trial").launch()
    elif a.operation in ("cleanup-trial", "cleanup-recovery", "finalize-recovery", "delete"):
        if a.operation == "delete":
            from personal_source import ORIGINAL_INSTANCE

            if config["source_instance"] != ORIGINAL_INSTANCE:
                raise ValueError(
                    "Recreated source needs a fresh archive and cleanup scope; original deletion receipt cannot cover it"
                )
            recovery_path = a.archive / "recovery/journal.json"
            if recovery_path.exists():
                from environment_lifecycle import read_private

                recovery = read_private(recovery_path)
                if recovery.get("steps"):
                    raise ValueError(
                        "Recovery resources need their own cleanup scope; original receipt cannot cover a partial recovery"
                    )
        from cold_cleanup import Cleanup

        cleanup = Cleanup(a.archive, {
            "cleanup-trial": "trial", "cleanup-recovery": "recovery", "finalize-recovery": "recovery", "delete": "original",
        }[a.operation])
        if a.operation == "finalize-recovery":
            finalize_disposed_recovery(cleanup)
            return 0
        cleanup.run(retain_legacy_groups=a.retain_legacy_groups)
        if a.operation == "delete":
            from environment_lifecycle import atomic_json

            atomic_json(
                ROOT / ".local-notes/environment/cold-state.json",
                {
                    "state": "AWS_DELETED"
                    if cleanup.archive.state.get("cloud_deleted")
                    else "PRIMARY_AWS_DELETED_LEGACY_RETAINED",
                    "archive": str(a.archive),
                    "local_VM_preserved": True,
                    "retained_legacy_security_groups": cleanup.archive.state.get(
                        "retained_legacy_security_groups", []
                    ),
                },
            )
    elif a.operation in ("restore", "up"):
        if not archive.primary_deleted():
            raise ValueError("Primary AWS deletion has not been proven")
        from cold_restore import Restore

        restore = Restore(a.archive, "recovery")
        if restore.state.get("application_only", a.application_only) != a.application_only:
            raise ValueError("Recovery is already bound to another scope")
        if restore.state["phase"] != "READY":
            restore.launch(application_only=a.application_only)
        activate_restored_source(restore)
        if a.operation == "up":
            return subprocess.run(
                [str(ROOT / "bin/sova-env"), "up", "--hours", str(a.hours)], check=False
            ).returncode
        print(
            json.dumps(
                {"restored_stopped": True, "next_start": "bin/sova-env up --hours 2"}
            )
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_type": type(error).__name__,
                    "message": "Cold operation stopped; originals or remaining resources must be inspected.",
                }
            ),
            file=sys.stderr,
        )
        raise SystemExit(1) from None
