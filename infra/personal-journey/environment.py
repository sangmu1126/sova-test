"""One-command personal data-plane recovery. Defaults to a non-mutating plan."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from environment_lifecycle import Lifecycle, Refused, load_config, plan, read_private

ROOT = Path(__file__).resolve().parents[2]
DEFAULT = ROOT / ".local-notes/environment/config.json"


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("plan", "status", "up", "down", "reconcile-source-failure", "reconcile-entry-failure"), nargs="?", default="plan")
    parser.add_argument("--config", type=Path, default=DEFAULT)
    parser.add_argument("--hours", type=int, default=2)
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        if args.operation == "plan":
            result = plan(config, args.hours)
        else:
            # The system Python need not have boto3/cryptography installed.
            # Reuse the explicitly configured locked environment, never pip
            # install into the user's system interpreter or resolve latest.
            if Path(sys.executable).absolute() != Path(config["python"]).absolute():
                os.execv(config["python"], [config["python"], str(Path(__file__).resolve()), *sys.argv[1:]])
            sys.path[:0] = [str(ROOT / "src"), config["security_source"]]
            cold_path = ROOT / ".local-notes/environment/cold-state.json"
            cold = read_private(cold_path) if cold_path.exists() else None
            if cold and cold.get("state") in ("AWS_DELETED", "PRIMARY_AWS_DELETED_LEGACY_RETAINED") and args.operation in ("up", "status"):
                command = [config["python"], str(Path(__file__).with_name("cold_controller.py")),
                           "up" if args.operation == "up" else "status", "--archive", cold["archive"]]
                if args.operation == "up":
                    command += ["--hours", str(args.hours)]
                return subprocess.run(command, check=False).returncode
            if args.operation == "up":
                producer = subprocess.run(["git", "-C", config["security_source"], "rev-parse", "HEAD"], capture_output=True, timeout=5)
                changed = subprocess.run(["git", "-C", config["security_source"], "status", "--porcelain"], capture_output=True, timeout=5)
                if producer.returncode or changed.returncode or changed.stdout.strip() or producer.stdout.decode().strip() != "27e6e85514a7cbb3e43d216464b72d9bd78f3fcf":
                    raise Refused("Exact clean security producer required")
            from environment_backend import Backend, refresh_proxy

            if args.operation == "up":
                # Local scanning only; this cannot start cloud compute. A
                # failed or stale scan is never replaced with the old PASS.
                plan(config, args.hours)
                config = refresh_proxy(config)
            lifecycle = Lifecycle(config, Backend(config))
            result = {"status": lifecycle.status, "up": lambda: lifecycle.up(args.hours), "down": lifecycle.down,
                      "reconcile-source-failure": lifecycle.reconcile_source_failure,
                      "reconcile-entry-failure": lifecycle.reconcile_entry_failure}[args.operation]()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except Exception as error:
        # Exception strings may contain connection URLs or tool output.
        print(json.dumps({"ok": False, "error_type": type(error).__name__,
                          "message": "요청을 완료하지 못했습니다. 비공개 실행 기록을 확인하세요. 우회·자동 재실행은 하지 않습니다."}, ensure_ascii=False), file=sys.stderr)
        if isinstance(error, Refused):
            return 2
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
