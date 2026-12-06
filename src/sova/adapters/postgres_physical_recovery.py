"""Physical PostgreSQL recovery effects for a fixed, approved recovery plan."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import re

from psycopg.pq import TransactionStatus

from sova.adapters.postgres_recovery_barrier import promotion_key, try_barrier
from sova.domain.contracts import ContractError, EffectObservation, EffectStatus, ResourceScope, canonical_json
from sova.domain.evidence import Gate, VerificationObligation
from sova.domain.plans import PlanPurpose, PlanStep
from sova.ports.effects import EffectConflict


ADAPTER = "postgres-physical-recovery"
PROMOTE = "promote-standby"
ROUTE = "route-after-promotion"


def _lsn(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9A-F]{1,8}/[0-9A-F]{1,8}", value):
        raise ContractError("A canonical PostgreSQL WAL position is required")
    high, low = (int(piece, 16) for piece in value.split("/"))
    return (high << 32) + low


@dataclass(frozen=True, slots=True)
class PhysicalRecoveryBinding:
    standby: ResourceScope
    route: ResourceScope
    source_account: str
    source_region: str
    source_instance: str
    system_identifier: str
    source_timeline: int
    required_lsn: str

    def __post_init__(self):
        if not all(isinstance(scope, ResourceScope) for scope in (self.standby, self.route)):
            raise ContractError("Registered standby and route scopes are required")
        if ((self.standby.tenant_id, self.standby.application_id) !=
                (self.route.tenant_id, self.route.application_id) or self.standby == self.route):
            raise ContractError("Recovery resources must be distinct and belong to the same application")
        for value, pattern in ((self.source_account, r"[0-9]{12}"),
                               (self.source_region, r"[a-z]{2}(?:-[a-z]+)+-[0-9]+"),
                               (self.source_instance, r"i-[0-9a-f]{17}"),
                               (self.system_identifier, r"[1-9][0-9]{0,19}")):
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                raise ContractError("Registered physical recovery identity is invalid")
        if type(self.source_timeline) is not int or not 1 <= self.source_timeline < 0xffffffff:
            raise ContractError("Registered PostgreSQL timeline is invalid")
        if not _lsn(self.required_lsn):
            raise ContractError("A nonzero confirmed PostgreSQL WAL position is required")

    @property
    def steps(self):
        revision = sha256(canonical_json(asdict(self)).encode()).hexdigest()
        parameters = canonical_json({"recovery_binding_sha256": revision})
        return (PlanStep(PROMOTE, self.standby, ADAPTER, PROMOTE, parameters, revision),
                PlanStep(ROUTE, self.route, ADAPTER, ROUTE, parameters, revision, (PROMOTE,)))

    @property
    def obligation(self):
        return VerificationObligation("fenced-source-and-durable-wal", self.standby, Gate.PREFLIGHT,
                                      "postgres-recovery-readback-v1")

    def check_standby(self, state, *, in_recovery):
        if (not isinstance(state, PostgresRecoveryState) or state.system_identifier != self.system_identifier
                or state.in_recovery is not in_recovery
                or state.timeline != self.source_timeline + (0 if in_recovery else 1)
                or _lsn(state.durable_lsn) < _lsn(self.required_lsn)):
            raise ContractError("Standby identity, timeline or durable WAL boundary differs from recovery plan")
        return state


@dataclass(frozen=True, slots=True)
class PostgresRecoveryState:
    system_identifier: str
    in_recovery: bool
    timeline: int
    durable_lsn: str

    def __post_init__(self):
        if (not isinstance(self.system_identifier, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", self.system_identifier)
                or type(self.in_recovery) is not bool or type(self.timeline) is not int
                or not 1 <= self.timeline <= 0xffffffff):
            raise ContractError("Invalid PostgreSQL recovery readback")
        _lsn(self.durable_lsn)


def ec2_is_terminated(ec2, binding):
    """The authorized, read-only AWS adapter never issues a stop or termination."""
    from botocore.exceptions import BotoCoreError, ClientError

    if ec2.meta.region_name != binding.source_region:
        raise ContractError("AWS source readback region differs from the recovery binding")
    try:
        response = ec2.describe_instances(InstanceIds=[binding.source_instance])
    except (BotoCoreError, ClientError):
        return False
    reservations = response.get("Reservations", [])
    if response.get("NextToken") or len(reservations) != 1:
        return False
    reservation, = reservations
    instances = reservation.get("Instances", [])
    if reservation.get("OwnerId") != binding.source_account or len(instances) != 1:
        return False
    instance, = instances
    return (instance.get("InstanceId") == binding.source_instance
            and instance.get("State", {}).get("Name") == "terminated")


def read_standby_state(connection):
    row = connection.execute("""
        SELECT system_identifier::text, pg_catalog.pg_is_in_recovery(),
            CASE WHEN pg_catalog.pg_is_in_recovery() THEN (pg_catalog.pg_control_checkpoint()).timeline_id::text
                 ELSE pg_catalog.left(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn()), 8) END,
            CASE WHEN pg_catalog.pg_is_in_recovery() THEN pg_catalog.pg_last_wal_replay_lsn()::text
                 ELSE pg_catalog.pg_current_wal_flush_lsn()::text END
        FROM pg_catalog.pg_control_system()
    """).fetchone()
    if not row or row[3] is None:
        raise ContractError("PostgreSQL recovery state is unavailable")
    return PostgresRecoveryState(row[0], row[1], int(row[2], 10 if row[1] else 16), row[3])


def promote_registered_standby(connection, binding, *, database, role, guarded=False):
    """Recheck the pinned standby on the same authenticated session that promotes it."""
    if (not connection.autocommit or connection.info.transaction_status != TransactionStatus.IDLE
            or not connection.pgconn.ssl_in_use
            or connection.info.get_parameters().get("sslmode") != "verify-full"):
        raise ContractError("Standby promotion requires a fresh verified TLS session")
    identity = connection.execute("""
        SELECT pg_catalog.current_database(), current_user, session_user,
               EXISTS(SELECT 1 FROM pg_catalog.pg_roles r
                      WHERE (r.rolname=current_user OR pg_catalog.pg_has_role(current_user,r.oid,'MEMBER'))
                        AND (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls))
    """).fetchone()
    if identity != (database, role, role, False):
        raise ContractError("PostgreSQL recovery actor or database differs from registration")
    if guarded and not try_barrier(connection, promotion_key(binding), transaction=False):
        raise ContractError("Physical promotion barrier is busy")
    binding.check_standby(read_standby_state(connection), in_recovery=True)
    connection.execute("SET statement_timeout='16s'")
    return connection.execute("SELECT pg_catalog.pg_promote(wait => true, wait_seconds => 12)").fetchone() == (True,)


class PostgresPhysicalRecovery:
    """Use with an authorized EffectExecutor and its existing effect journal."""

    adapter_id = ADAPTER

    def __init__(self, binding, plan, journal, *, source_terminal, standby_state, promote, route, target_ready):
        if (plan.purpose != PlanPurpose.RECOVERY or plan.steps != binding.steps
                or binding.obligation not in plan.obligations):
            raise ContractError("Approved physical recovery plan does not match its resource binding")
        self.binding, self.plan, self.journal = binding, plan, journal
        self.source_terminal, self.standby_state = source_terminal, standby_state
        self.promote, self.route, self.target_ready = promote, route, target_ready

    def validate(self, command):
        expected = self.plan.command(command.step_id, operation_id=command.operation_id, epoch=command.fencing_epoch)
        if expected.fingerprint != command.fingerprint:
            raise ContractError("Command differs from the bound physical recovery plan")

    def _require_state(self, *, in_recovery):
        if self.source_terminal() is not True:
            raise ContractError("Source instance does not have a confirmed terminal fence")
        return self.binding.check_standby(self.standby_state(), in_recovery=in_recovery)

    def require_dispatch(self, command):
        self.validate(command)
        if command.step_id == PROMOTE:
            self._require_state(in_recovery=True)
        else:
            previous = self.plan.command(PROMOTE, operation_id=command.operation_id, epoch=command.fencing_epoch)
            try:
                receipt = self.journal.get(previous)
            except EffectConflict as exc:
                raise ContractError("Routing requires a confirmed promotion effect") from exc
            if receipt.status != EffectStatus.APPLIED:
                raise ContractError("Routing requires a confirmed promotion effect")
            self._require_state(in_recovery=False)
            if self.target_ready() is not True:
                raise ContractError("Application role cannot reach the promoted writer")

    def apply(self, command):
        self.require_dispatch(command)
        if command.step_id == PROMOTE:
            if self.promote() is not True:
                raise ContractError("PostgreSQL did not acknowledge promotion")
        else:
            self.route.set("target")

    def readback(self, command, now):
        self.validate(command)
        try:
            if command.step_id == ROUTE:
                self.require_dispatch(command)
                if self.route.get() != "target":
                    raise ContractError("Promoted writer route is not observed")
            state = self._require_state(in_recovery=False)
            result, facts = EffectStatus.APPLIED, {"action": command.step_id, "timeline": state.timeline,
                                                  "durable_lsn": state.durable_lsn}
        except ContractError:
            result, facts = EffectStatus.UNKNOWN, {"action": command.step_id, "status": "unconfirmed"}
        return EffectObservation(command.scope, command.fingerprint, result, now, canonical_json(facts))
