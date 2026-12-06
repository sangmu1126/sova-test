"""Bounded, disposable personal EC2 source for the independent Linux VM trial."""

import argparse
from contextlib import contextmanager
from datetime import UTC, datetime
import fcntl
import json
import os
from pathlib import Path
import signal
import stat
import tempfile
from uuid import uuid4

import psycopg
from psycopg import sql

from aws_direct_trial import ACCOUNT, REGION, AWSPeer
from gcp_rke2_canary import TENANT, TrialConfig, reserve
from gcp_trial_source import save

from sova.qualification.order_schema import SCHEMA

SCOPE = "aws-native-linux-vm"
TRIAL_ROLE = "orders_user"


@contextmanager
def aws_trial_role_lock():
    """Avoid concurrent ownership of the account-wide service-linked role on this host."""
    path = Path(tempfile.gettempdir()) / f"sova-native-aws-eice-{os.geteuid()}-{ACCOUNT}.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as owner:
        info = os.fstat(owner.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise RuntimeError("Expected a private AWS trial lock")
        try:
            fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another local AWS trial owns the shared EC2 access role") from None
        yield


def _reconcile(peer, record):
    remaining = peer.cleanup()
    if any(remaining.values()):
        raise RuntimeError("AWS scoped inventory remains after cleanup")
    if record["temporary_role"]:
        peer.remove_temporary_role(record.get("temporary_role_id"))
        if peer.get_eice_role() is not None:
            raise RuntimeError("AWS temporary trial role cleanup is unconfirmed")
    record["aws_cleanup_verified"] = True


def _interrupted(signum, _frame):
    raise KeyboardInterrupt(f"Trial interrupted by signal {signum}")


@contextmanager
def aws_order_source(directory, *, run, tenant, token, allow_temporary_role=False,
                     replication_trial=False):
    with aws_trial_role_lock(), _aws_order_source(directory, run=run, tenant=tenant, token=token,
            allow_temporary_role=allow_temporary_role, replication_trial=replication_trial) as trial:
        yield trial


@contextmanager
def _aws_order_source(directory, *, run, tenant, token, allow_temporary_role, replication_trial):
    if tenant != TENANT:
        raise ValueError("Personal AWS fixture requires its own registered tenant")
    directory = Path(directory).absolute()
    directory.mkdir(mode=0o700, exist_ok=False)
    record_file = directory / "result.json"
    peer = AWSPeer(directory, uuid4().hex[:12], "default")
    record = {"scope": SCOPE, "run_id": peer.run_id, "aws_account": ACCOUNT, "aws_region": REGION,
              "provisioning_started": False, "temporary_role": False, "aws_cleanup_verified": False,
              "started_at": datetime.now(UTC).isoformat()}
    save(record_file, record)
    image = peer.preflight()
    existing_role = peer.get_eice_role()
    if not existing_role and not allow_temporary_role:
        raise RuntimeError("Temporary AWS access role was not enabled for this run")
    if any(peer.inventory().values()):
        raise RuntimeError("Fresh AWS trial inventory must be empty")
    config = TrialConfig(directory, peer.run_id, scope=SCOPE)
    config.replication_trial = replication_trial
    config.name, config.application, config.token = run, "orders", token
    config.app = TRIAL_ROLE
    config.roles = {TRIAL_ROLE: config.roles[next(iter(config.roles))]}
    config.names["src"] = "source_orders"
    local_port, = reserve(1)
    previous = {sig: signal.signal(sig, _interrupted) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        record.update(provisioning_started=True, temporary_role=existing_role is None)
        save(record_file, record)
        if existing_role is None:
            record["temporary_role_id"] = peer.prepare_temporary_role()
            save(record_file, record)
        print("AWS: run-owned network and EC2 source provisioning", flush=True)
        instance, endpoint = peer.provision(image)
        record["instance"] = instance
        save(record_file, record)
        with peer.workload(config, "source", instance, endpoint, local_port):
            with psycopg.connect(config.cli_dsn("source", "postgres"), autocommit=True) as admin:
                admin.execute(
                    sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            "NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD {}").format(
                        sql.Identifier(TRIAL_ROLE), sql.Literal(config.roles[TRIAL_ROLE])
                    )
                )
                admin.execute("SET statement_timeout TO '45s'")
                admin.execute("CREATE DATABASE source_orders TEMPLATE template0")
                admin.execute("REVOKE CONNECT ON DATABASE source_orders FROM PUBLIC")
                admin.execute("GRANT CONNECT ON DATABASE source_orders TO orders_user")
            with psycopg.connect(config.cli_dsn("source", "source_orders")) as admin:
                admin.execute(SCHEMA)
                admin.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO orders_user")
                admin.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO orders_user")
            record["aws_source_ready"] = True
            save(record_file, record)
            print("AWS: private TLS app and database available", flush=True)
            yield config, record
            save(record_file, record)
    finally:
        if record["provisioning_started"]:
            for sig in previous:
                signal.signal(sig, signal.SIG_IGN)
            try:
                _reconcile(peer, record)
            finally:
                record["completed_at"] = datetime.now(UTC).isoformat()
                save(record_file, record)
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
        print(f"AWS: scoped cleanup verified={record['aws_cleanup_verified']}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cleanup-only", type=Path, required=True)
    directory = Path(os.path.abspath(parser.parse_args().cleanup_only))
    info = directory.stat()
    if (directory.resolve(strict=True) != directory or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("AWS cleanup requires the run owner's private directory")
    path = directory / "result.json"
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_size > 65536:
            raise ValueError("AWS cleanup requires a bounded run-owned receipt")
        record = json.loads(source.read(65537))
    os.umask(0o077)
    if (record.get("scope"), record.get("aws_account"), record.get("aws_region"),
            record.get("provisioning_started")) != (SCOPE, ACCOUNT, REGION, True):
        raise ValueError("Exact private AWS source receipt required")
    with aws_trial_role_lock():
        _reconcile(AWSPeer(path.parent, record["run_id"], "default"), record)
        save(path, record)
    print(json.dumps({"aws_cleanup_verified": True}))


if __name__ == "__main__":
    main()
