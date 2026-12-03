"""Personal, data-preserving environment lifecycle; never Terraform destroy.

The journal is an operator maintenance record, not a product approval or a
migration qualification. An interrupted effect is never automatically replayed.
"""
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from personal_source import INSTANCE

RUN = "b0be270e62"
ACCOUNT = "265233844540"
VM = "sova-rke2-target"
MACHINE = "a789f623bca040989f282881d9a21654"
CLUSTER = "9de35591-57a3-4759-bd73-6340e2de0b61"
NAMESPACE = "sj-b0be270e62"
NS_UID = "565b91c4-4f6e-4d06-94c6-9f8803afa6c9"
SERVICE_UID = "c5565701-1035-4140-aaf1-e6442a89b2d9"
INFRA = Path(__file__).resolve().parent


class Refused(RuntimeError):
    pass


def utcnow():
    return datetime.now(UTC)


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def private_directory(path):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        if part.is_symlink():
            raise Refused("Symlink in private storage path")
    if not path.exists():
        path.mkdir(mode=0o700, parents=True)
    mode = path.stat()
    if mode.st_uid != os.getuid() or stat.S_IMODE(mode.st_mode) & 0o077:
        raise Refused("Private storage must belong to this user with mode 0700")
    return path


def read_private(path):
    path = Path(path)
    for part in (path, *path.absolute().parents):
        if part.is_symlink():
            raise Refused("Symlink in private input path")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Refused("Private input must be a user-owned regular mode-0600 file")
    if info.st_size > 1_048_576:
        raise Refused("Private JSON exceeds its bound")
    return json.loads(path.read_text())


def atomic_json(path, value):
    path = Path(path)
    private_directory(path.parent)
    if path.is_symlink():
        raise Refused("Refuse a symlink output")
    fd, temporary = tempfile.mkstemp(prefix=".journal-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


@contextmanager
def exclusive(root):
    root = private_directory(root)
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
    fd = os.open(root / ".lock", flags, 0o600)
    try:
        metadata = os.fstat(fd)
        if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise Refused("Lifecycle lock ownership or mode changed")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Refused("Another environment operation holds this lock") from exc
        yield
    finally:
        os.close(fd)


def load_config(path):
    config = read_private(path)
    fields = {"version", "run_id", "account", "source_instance", "vm", "python",
              "inputs", "proxy_image", "proxy_scan", "workspace", "trivy", "trivy_sha256", "security_source"}
    if set(config) != fields or config["version"] != 1 or (
        config["run_id"], config["account"], config["source_instance"], config["vm"]
    ) != (RUN, ACCOUNT, INSTANCE, VM):
        raise Refused("Exact personal scope and configuration fields required")
    for field in ("python", "inputs", "proxy_image", "proxy_scan", "workspace", "trivy", "security_source"):
        if type(config[field]) is not str or not Path(config[field]).is_absolute():
            raise Refused("Absolute local configuration paths required")
    return config


def expiry(hours, now):
    if type(hours) is not int or not 1 <= hours <= 8:
        raise Refused("Explicit integer trial duration between one and eight hours required")
    return (now + timedelta(hours=hours)).isoformat()


def plan(config, hours):
    expiry(hours, utcnow())
    return {
        "run_id": RUN, "account": ACCOUNT, "source_instance": INSTANCE, "vm": VM,
        "duration_hours": hours, "cloud_mutations_performed": False,
        "up": ["verify_scope_and_idle_state", "verify_proxy_scan_and_OCI_hash",
               "renew_local_PKI", "unlock_existing_volume_if_needed", "renew_owned_source",
               "renew_owned_target", "prepare_and_review_exact_WireGuard_peer",
               "apply_bounded_data_connection", "verify_four_TLS_paths",
               "renew_entry_TLS", "verify_actual_entry_and_record_processes"],
        "down": ["verify_personal_scope", "remove_only_recorded_WireGuard_ingress",
                 "stop_owned_source", "verify_stopped", "stop_only_owned_local_bridges"],
        "storage_deleted": False, "storage_costs_remain": True,
        "cold_restore_supported": False, "product_migration_executed": False,
        "platform_API_IdP_worker_started": False,
        "limitations": ["Restore scope is the existing AWS/VM application data plane.",
                        "Product plans, approval, C3 qualification and cloud storage deletion remain separate.",
                        "Existing admitted work, changed resource identity or stale proxy scan blocks up."]}


class Lifecycle:
    def __init__(self, config, backend):
        self.config, self.backend = config, backend
        self.root = Path(config["workspace"])
        self.active = self.root / "active.json"

    def validate_journal(self, state):
        if (state["run_id"], state["account"], state["instance"]) != (RUN, ACCOUNT, INSTANCE) or Path(state["directory"]).parent != self.root:
            raise Refused("Lifecycle journal scope changed")

    def status(self):
        state = read_private(self.active) if self.active.exists() else None
        return {"scope": RUN, "journal": state, "observed": self.backend.inspect(),
                "migration_complete": False, "storage_costs_remain": True}

    def up(self, hours):
        until = expiry(hours, utcnow())
        with exclusive(self.root):
            prior = read_private(self.active) if self.active.exists() else None
            if prior:
                self.validate_journal(prior)
            if prior and prior["state"] != "DOWN":
                raise Refused("Existing active or unresolved run requires down/readback, never replay")
            old_inputs = Path(prior["inputs"] if prior else self.config["inputs"])
            before = self.backend.preflight(old_inputs, self.config)
            if before["source_state"] != "stopped":
                raise Refused("Source is not stopped; do not interfere with another session")
            generation = before["input_generation"]
            entry_generation = before["entry_generation"]
            if type(generation) is not int or not 1 <= generation < 32:
                raise Refused("Consecutive supported input generation required")
            if type(entry_generation) is not int or not 1 <= entry_generation < 32:
                raise Refused("Consecutive supported entry generation required")
            directory = self.root / ("run-" + utcnow().strftime("%Y%m%dT%H%M%S") + "-" + os.urandom(4).hex())
            private_directory(directory)
            journal = {"version": 1, "run_id": RUN, "account": ACCOUNT, "instance": INSTANCE,
                       "state": "STARTING", "expires_at": until, "directory": str(directory),
                       "inputs": str(old_inputs), "generation": generation, "entry_generation": entry_generation, "steps": [],
                       "compute_start_attempted": False, "storage_deleted": False,
                       "migration_complete": False, "scope": "existing_application_data_plane"}
            atomic_json(self.active, journal)

            def step(name, operation):
                journal["steps"].append({"name": name, "status": "RUNNING", "at": utcnow().isoformat()})
                atomic_json(self.active, journal)
                result = operation()
                journal["steps"][-1]["status"] = "CONFIRMED"
                atomic_json(self.active, journal)
                return result

            try:
                new_inputs = directory / "inputs"
                step("renew_local_PKI", lambda: self.backend.renew_inputs(old_inputs, new_inputs, until))
                step("unlock_existing_volume", lambda: self.backend.unlock_volume(old_inputs))
                # Persist BEFORE any request that may start compute. A lost
                # response must still lead to a stop/readback attempt.
                journal["compute_start_attempted"] = True
                atomic_json(self.active, journal)
                step("renew_owned_source", lambda: self.backend.renew_source(new_inputs, directory / "source"))
                step("renew_owned_target", lambda: self.backend.renew_target(new_inputs, directory / "target", generation))
                journal.update(inputs=str(new_inputs), generation=generation + 1)
                atomic_json(self.active, journal)
                network = directory / "network"
                for mode in ("prepare", "review", "apply"):
                    step("network_" + mode, lambda mode=mode: self.backend.network(mode, new_inputs, network, self.config))
                links = step("verify_four_TLS_paths", lambda: self.backend.connect(new_inputs, network, directory / "connections"))
                entry = step("renew_entry_TLS", lambda: self.backend.renew_entry(new_inputs, directory / "entry", entry_generation))
                journal["entry_generation"] = entry_generation + 1
                observation = step("verify_actual_entry", lambda: self.backend.verify_entry(new_inputs, links, entry, directory / "entry-connection"))
                if observation.get("verified") is not True:
                    raise Refused("Actual entry verification did not confirm recovery")
                journal.update(state="READY", ready_at=utcnow().isoformat(),
                               verified_actual_entry=True, platform_services_started=False)
                atomic_json(self.active, journal)
            except BaseException as exc:
                journal.update(state="NEEDS_RECONCILIATION", error_type=type(exc).__name__)
                # Never persist exception text, subprocess stdout, environment,
                # passwords or token-bearing request documents in the journal.
                atomic_json(self.active, journal)
                if journal["compute_start_attempted"]:
                    try:
                        self.backend.stop_source()
                        journal["source_stopped_after_failure"] = True
                    except Exception as cleanup:
                        journal["stop_readback_error_type"] = type(cleanup).__name__
                for phase, cleanup_operation in (
                    ("network", lambda: self.backend.remove_ingress(directory / "network")),
                    ("bridges", lambda: self.backend.stop_bridges(directory)),
                ):
                    try:
                        cleanup_operation()
                    except Exception as cleanup:
                        journal.setdefault("cleanup_errors", []).append({"phase": phase, "error_type": type(cleanup).__name__})
                atomic_json(self.active, journal)
                raise
            return journal

    def down(self):
        with exclusive(self.root):
            state = read_private(self.active) if self.active.exists() else None
            # Stopping is always guarded by a new account/RunId observation.
            self.backend.verify_source()
            self.backend.assert_idle()
            errors = []
            if state:
                self.validate_journal(state)
                directory = Path(state["directory"])
                if directory.parent != self.root or state["run_id"] != RUN or state["instance"] != INSTANCE:
                    raise Refused("Lifecycle journal scope changed")
                try:
                    self.backend.remove_ingress(directory / "network")
                except Exception as exc:
                    errors.append({"phase": "ingress_cleanup", "error_type": type(exc).__name__})
            # An ingress cleanup refusal must not keep this owned compute on.
            self.backend.stop_source()
            if state:
                try:
                    self.backend.stop_bridges(Path(state["directory"]))
                except Exception as exc:
                    errors.append({"phase": "local_bridge_cleanup", "error_type": type(exc).__name__})
                # Removed inputs/target/network effects are not silently retried.
                complete = state["state"] in ("READY", "DOWN") and not errors
                state.update(state="DOWN" if complete else "NEEDS_RECONCILIATION",
                             source_stopped=True, cleanup_errors=errors, stopped_at=utcnow().isoformat())
                atomic_json(self.active, state)
                if errors:
                    raise Refused("Source stopped; scoped cleanup still requires reconciliation")
                return state
            return {"state": "DOWN", "source_stopped": True, "storage_deleted": False,
                    "existing_untracked_local_processes_untouched": True}

    def reconcile_source_failure(self):
        """Close one stopped source-only attempt, with new independent reads.

        Never covers a target rollout, network effect or a running source.
        The failed attempt remains in its immutable per-run close receipt.
        """
        with exclusive(self.root):
            state = read_private(self.active)
            self.validate_journal(state)
            if state["state"] != "NEEDS_RECONCILIATION" or [x["name"] for x in state["steps"]] != [
                "renew_local_PKI", "unlock_existing_volume", "renew_owned_source"
            ] or [x["status"] for x in state["steps"]] != ["CONFIRMED", "CONFIRMED", "RUNNING"]:
                raise Refused("Only the source-only failure has an automated reconciliation contract")
            observation = self.backend.reconcile_source_failure(state)
            if observation.get("source_stopped") is not True or observation.get("target_generation_unchanged") is not True:
                raise Refused("Independent stopped-source/unchanged-target observations required")
            closed = {**state, "final_outcome": "FAILED_CLOSED", "reconciliation": observation}
            path = Path(state["directory"]) / "failed-closed.json"
            if path.exists():
                raise Refused("Never replace an existing failed-attempt receipt")
            atomic_json(path, closed)
            state.update(state="DOWN", failed_attempt_closed=True, reconciliation=observation)
            atomic_json(self.active, state)
            return state

    def reconcile_entry_failure(self):
        with exclusive(self.root):
            state = read_private(self.active)
            self.validate_journal(state)
            names = [x["name"] for x in state["steps"]]
            if (state["state"] != "NEEDS_RECONCILIATION" or names != ["renew_local_PKI", "unlock_existing_volume",
                    "renew_owned_source", "renew_owned_target", "network_prepare", "network_review", "network_apply",
                    "verify_four_TLS_paths", "renew_entry_TLS"] or any(x["status"] != "CONFIRMED" for x in state["steps"][:-1])
                    or state["steps"][-1]["status"] != "RUNNING"):
                raise Refused("Only the fully cleaned, unchanged-entry failure is supported")
            observation = self.backend.reconcile_entry_failure(state)
            if not all(observation.get(k) is True for k in ("source_stopped", "target_generation_confirmed", "entry_unchanged", "network_removed", "bridges_gone")):
                raise Refused("Incomplete independent entry-failure settlement")
            path = Path(state["directory"]) / "failed-closed.json"
            if path.exists():
                raise Refused("Never replace a failed-attempt receipt")
            atomic_json(path, {**state, "final_outcome": "FAILED_CLOSED", "reconciliation": observation})
            state.update(state="DOWN", failed_attempt_closed=True, reconciliation=observation)
            atomic_json(self.active, state)
            return state
