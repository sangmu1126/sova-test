"""Durable admission for the opt-in idempotent order workload."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from uuid import UUID, uuid4

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict
from psycopg.types.json import Jsonb

from sova.adapters.kubernetes.https import private_text
from sova.adapters.sql_resources import migration_sql
from sova.domain.contracts import ContractError, utc
from sova.qualification.requests import OrderIntent, identifier, receipt_matches


class IntakeBusy(ContractError):
    """The registered run reached its record limit."""


class IntakeConflict(ContractError):
    """This customer and key already bind a different order."""


class IntakeLeaseLost(ContractError):
    """A stale dispatcher may not publish a result."""


_MAX_ATTEMPTS = 16
MAX_STATUS_IDS = 32
_FIELDS = "acceptance_id,customer,idempotency_key,amount,state,receipt,served_by,expires_at,attempts,lease_until"


def open_intake(config, *, tenant, run):
    if (type(config) is not dict or set(config) - {"pool_connections", "status_pool_connections"}
            != {"dsn_file", "capacity", "window_seconds"}):
        raise ContractError("Private intake database configuration required")
    pool_size, status_size = (config.get(field, 0) for field in ("pool_connections", "status_pool_connections"))
    if any(type(size) is not int or not 0 <= size <= 8 for size in (pool_size, status_size)):
        raise ContractError("Bounded intake connection pool required")
    parameters = conninfo_to_dict(private_text(config["dsn_file"], limit=8192).strip())
    required = {"dbname", "host", "port", "user", "sslmode", "sslrootcert"}
    client_certificate = {"sslcert", "sslkey"}
    optional = client_certificate | {"password", "hostaddr"}
    if (not required <= set(parameters) <= required | optional or parameters["sslmode"] != "verify-full"
            or client_certificate.intersection(parameters) not in (set(), client_certificate)
            or ("password" not in parameters and not client_certificate <= set(parameters))
            or parameters["host"].startswith("/") or "," in parameters["host"]):
        raise ContractError("One explicitly configured hostname-verified intake database required")

    parameters.update(connect_timeout=3, gssencmode="disable", options="-c search_path=pg_catalog")

    def require_tls(conn):
        if not conn.pgconn.ssl_in_use:
            conn.close()
            raise ContractError("Intake database connection must use TLS")

    def connect():
        conn = psycopg.connect(**parameters)
        require_tls(conn)
        return conn

    store = PostgresOrderIntake(connect, tenant=tenant, run=run, capacity=config["capacity"],
                                window_seconds=config["window_seconds"])
    if pool_size or status_size:
        try:
            from psycopg_pool import ConnectionPool
        except ImportError as error:
            raise ContractError("Install the pinned intake-pool extra for pooled intake") from error

        def configure(conn):
            require_tls(conn)
            conn.prepare_threshold = None

        def reset(conn):
            conn.autocommit = True
            try:
                conn.execute("DISCARD ALL")
            finally:
                conn.autocommit = False

        def make_pool(size):
            pool = ConnectionPool(kwargs=parameters, min_size=size, max_size=size, open=False,
                                  timeout=.75, max_waiting=8, max_lifetime=45, reconnect_timeout=5,
                                  num_workers=min(size, 2), configure=configure, reset=reset)
            try:
                pool.open()
            except BaseException:
                pool.close()
                raise
            return pool

        try:
            if pool_size:
                store.pool = make_pool(pool_size)
                store.connect = store.pool.connection
            if status_size:
                store.status_pool = make_pool(status_size)
        except BaseException:
            store.close()
            raise
    return store


_LOCK_INTAKE_REGISTRATION = "SELECT pg_advisory_xact_lock(hashtextextended('sova_order_intake.schema_roles',0))"


def install_order_intake(conn):
    with conn.transaction():
        conn.execute(_LOCK_INTAKE_REGISTRATION)
        conn.execute(migration_sql("postgres_order_intake_v1.sql"))
        conn.execute(migration_sql("postgres_order_intake_v2.sql"))


def bind_order_intake_role(conn, role, *, tenant, run, dispatch):
    """Use existing dedicated login roles, separately for ingestion and dispatch."""
    who = sql.Identifier(identifier(role))
    binding = identifier(tenant), identifier(run), dispatch
    if len(role.encode()) > 63 or type(dispatch) is not bool:
        raise ContractError("Dedicated intake login and explicit permission required")
    with conn.transaction():
        conn.execute(_LOCK_INTAKE_REGISTRATION)
        valid = conn.execute("""SELECT oid, rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
            AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication
            AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
            AND NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='sova_order_intake' AND nspowner=pg_roles.oid)
            AND NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                            WHERE n.nspname='sova_order_intake' AND c.relowner=pg_roles.oid)
            FROM pg_roles WHERE rolname=%s""", (role,)).fetchone()
        if not valid or not valid[1]:
            raise ContractError("Dedicated, non-owner intake login required")
        conn.execute("""INSERT INTO sova_order_intake.run_roles VALUES (%s,%s,%s,%s,%s)
            ON CONFLICT DO NOTHING""", (role, valid[0], *binding))
        current = conn.execute("""SELECT role_oid,tenant_id,run_id,can_dispatch FROM sova_order_intake.run_roles
            WHERE role_name=%s""", (role,)).fetchone()
        if current != (valid[0], *binding):
            raise ContractError("Intake login already belongs to another scope or duty")
        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA sova_order_intake TO {}").format(who))
        conn.execute(sql.SQL("GRANT EXECUTE ON FUNCTION sova_order_intake.run_allowed(text,text,boolean) TO {}").format(who))
        conn.execute(sql.SQL("GRANT EXECUTE ON FUNCTION sova_order_intake.admitted_scope(boolean) TO {}").format(who))
        conn.execute(sql.SQL("GRANT SELECT ON sova_order_intake.orders TO {}").format(who))
        if dispatch:
            conn.execute(sql.SQL("GRANT UPDATE (state,attempts,lease_token,lease_until,ready_at,receipt,served_by) "
                                 "ON sova_order_intake.orders TO {}").format(who))
        else:
            conn.execute(sql.SQL("GRANT INSERT (tenant_id,run_id,customer,idempotency_key,amount,expires_at) "
                                 "ON sova_order_intake.orders TO {}").format(who))


@dataclass(frozen=True, slots=True)
class IntakeLease:
    acceptance_id: UUID
    token: UUID
    intent: OrderIntent
    expires_at: datetime
    attempt: int


class PostgresOrderIntake:
    def __init__(self, connect, *, tenant, run, capacity=1024, window_seconds=300):
        if not callable(connect) or (type(capacity) is not int or not 1 <= capacity <= 4096
                or type(window_seconds) is not int or not 1 <= window_seconds <= 3600):
            raise ContractError("Bounded intake database, run capacity and completion window required")
        self.connect, self.scope = connect, (identifier(tenant), identifier(run))
        self.capacity, self.window = capacity, timedelta(seconds=window_seconds)
        self.pool = None
        self.status_pool = None

    def close(self):
        try:
            if self.pool is not None:
                self.pool.close()
        finally:
            if self.status_pool is not None:
                self.status_pool.close()

    def wait_ready(self):
        for pool in (self.pool, self.status_pool):
            if pool is not None:
                pool.wait(5)

    @staticmethod
    def _configure_transaction(conn, *, read_only):
        if read_only:
            conn.execute("""SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY;
                SET LOCAL statement_timeout='2000ms'; SET LOCAL TIME ZONE 'UTC'""")
        else:
            conn.execute("""SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE;
                SET LOCAL statement_timeout='2000ms'; SET LOCAL TIME ZONE 'UTC'; SET LOCAL synchronous_commit=on""")

    @staticmethod
    def _snapshot(row, now):
        receipt_id, customer, key, _amount, state, receipt, side, expires_at, attempts, lease_until = row
        if state in ("pending", "leased"):
            exhausted = attempts >= _MAX_ATTEMPTS and (lease_until is None or lease_until <= now)
            state = "review" if expires_at <= now or exhausted else "accepted"
        response = {"acceptance_id": receipt_id.hex, "customer": customer, "idempotency_key": key,
                    "state": state, "expires_at": expires_at.isoformat()}
        if state == "confirmed":
            response.update(receipt=receipt, served_by=side)
        return response

    def accept(self, intent):
        if not isinstance(intent, OrderIntent):
            raise ContractError("Validated idempotent order required")
        with self.connect() as conn:
            self._configure_transaction(conn, read_only=False)
            # Take the same lock as the storage trigger in a separate statement.
            # The subsequent read gets a new snapshot after any earlier insert commits.
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s),hashtext(%s))", self.scope)
            identity = (*self.scope, intent.customer, intent.idempotency_key)
            row = conn.execute("SELECT " + _FIELDS + ",clock_timestamp() FROM sova_order_intake.orders "
                "WHERE (tenant_id,run_id,customer,idempotency_key)=(%s,%s,%s,%s)", identity).fetchone()
            if row is not None:
                if row[3] != Decimal(intent.amount):
                    raise IntakeConflict("Existing acceptance has a different amount")
            else:
                row = conn.execute("""INSERT INTO sova_order_intake.orders
                    (tenant_id,run_id,customer,idempotency_key,amount,expires_at)
                    SELECT %s,%s,%s,%s,%s,clock_timestamp()+%s
                    WHERE (SELECT count(*) FROM sova_order_intake.orders WHERE tenant_id=%s AND run_id=%s)<%s
                    RETURNING """ + _FIELDS + ",clock_timestamp()",
                    (*identity, Decimal(intent.amount), self.window, *self.scope, self.capacity)).fetchone()
                if row is None:
                    raise IntakeBusy("Intake capacity reached")
            result = self._snapshot(row[:-1], utc(row[-1]))
        return result  # Only after the PostgreSQL fsync commitment returns.

    def status(self, acceptance_id, customer):
        rows = self.statuses((acceptance_id,), customer)
        return rows[0] if rows else None

    def statuses(self, acceptance_ids, customer):
        if (type(acceptance_ids) not in (tuple, list) or not 1 <= len(acceptance_ids) <= MAX_STATUS_IDS
                or any(not isinstance(value, UUID) for value in acceptance_ids)
                or len(set(acceptance_ids)) != len(acceptance_ids)):
            raise ContractError("A bounded set of distinct acceptance IDs is required")
        customer = identifier(customer)
        connect = self.status_pool.connection if self.status_pool is not None else self.connect
        with connect() as conn:
            self._configure_transaction(conn, read_only=True)
            rows = conn.execute("SELECT " + _FIELDS + ",statement_timestamp() FROM sova_order_intake.orders "
                "WHERE tenant_id=%s AND run_id=%s AND acceptance_id=ANY(%s::uuid[]) AND customer=%s",
                (*self.scope, list(acceptance_ids), customer)).fetchall()
        found = {row[0]: self._snapshot(row[:-1], utc(row[-1])) for row in rows}
        return [found[value] for value in acceptance_ids if value in found]

    def claim(self, *, lease_seconds=20):
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 60:
            raise ContractError("Bounded intake dispatch lease required")
        token = uuid4()
        with self.connect() as conn:
            self._configure_transaction(conn, read_only=False)
            row = conn.execute("""WITH candidate AS (
                   SELECT tenant_id,run_id,acceptance_id FROM sova_order_intake.orders
                   WHERE tenant_id=%s AND run_id=%s AND expires_at>clock_timestamp()
                     AND ready_at<=clock_timestamp() AND attempts<%s
                     AND (state='pending' OR (state='leased' AND lease_until<=clock_timestamp()))
                   ORDER BY ready_at,accepted_at,acceptance_id LIMIT 1 FOR UPDATE SKIP LOCKED
                ) UPDATE sova_order_intake.orders o
                   SET state='leased', attempts=o.attempts+1, lease_token=%s,
                       lease_until=least(o.expires_at,clock_timestamp()+%s)
                FROM candidate c WHERE (o.tenant_id,o.run_id,o.acceptance_id)=(c.tenant_id,c.run_id,c.acceptance_id)
                RETURNING o.acceptance_id,o.customer,o.idempotency_key,o.amount,o.lease_until,o.attempts""",
                (*self.scope, _MAX_ATTEMPTS, token, timedelta(seconds=lease_seconds))).fetchone()
            if row is None:
                return None
            acceptance_id, customer, key, amount, deadline, attempt = row
            return IntakeLease(acceptance_id, token, OrderIntent(acceptance_id.hex, customer, key, str(amount)), deadline, attempt)

    def allows_submission(self, lease, *, reserve_seconds=3):
        if not isinstance(lease, IntakeLease) or type(reserve_seconds) is not int or not 1 <= reserve_seconds <= 5:
            raise ContractError("Current intake lease and bounded submission time required")
        with self.connect() as conn:
            self._configure_transaction(conn, read_only=True)
            return conn.execute("""SELECT EXISTS(SELECT 1 FROM sova_order_intake.orders
                WHERE tenant_id=%s AND run_id=%s AND acceptance_id=%s AND lease_token=%s
                  AND state='leased' AND lease_until>clock_timestamp()+%s)""",
                (*self.scope, lease.acceptance_id, lease.token, timedelta(seconds=reserve_seconds))).fetchone()[0]

    def settle(self, lease, *, receipt=None, served_by=None, retry_seconds=1, review_required=False):
        if not isinstance(lease, IntakeLease) or type(retry_seconds) is not int or not 1 <= retry_seconds <= 10:
            raise ContractError("Current intake lease and bounded retry delay required")
        request = {"customer": lease.intent.customer, "idempotency_key": lease.intent.idempotency_key,
                   "amount": lease.intent.amount}
        if (type(review_required) is not bool or (receipt is None) != (served_by is None)
                or (receipt is not None and (review_required or served_by not in ("source", "target")
                                             or not receipt_matches(receipt, request)))):
            raise ContractError("Authenticated result does not match the accepted order")
        target = "review" if review_required else ("pending" if receipt is None else "confirmed")
        with self.connect() as conn:
            self._configure_transaction(conn, read_only=False)
            changed = conn.execute("""UPDATE sova_order_intake.orders
                SET state=CASE WHEN %s='pending' AND (attempts>=%s OR expires_at<=clock_timestamp()+%s)
                               THEN 'review' ELSE %s END,
                    receipt=%s, served_by=%s, lease_token=NULL, lease_until=NULL,
                    ready_at=clock_timestamp()+%s
                WHERE tenant_id=%s AND run_id=%s AND acceptance_id=%s AND lease_token=%s
                  AND state='leased' AND lease_until>clock_timestamp()
                RETURNING acceptance_id""", (target, _MAX_ATTEMPTS, timedelta(seconds=retry_seconds), target,
                    Jsonb(receipt) if receipt is not None else None, served_by, timedelta(seconds=retry_seconds),
                    *self.scope, lease.acceptance_id, lease.token)).fetchone()
            if changed is None:
                raise IntakeLeaseLost("Intake dispatch lease is expired or no longer current")
