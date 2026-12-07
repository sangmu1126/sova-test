"""Bounded read models for a user-driven workspace; no alternate executor."""

import json
from datetime import UTC, datetime, timedelta

from sova.adapters.postgres_governance import PostgresSecurityHolds
from sova.adapters.postgres_registrations import PostgresRegistrations
from sova.adapters.postgres_compiled_plans import PostgresCompiledPlans
from sova.adapters.registration import registry_codec as codecs
from sova.domain.contracts import ContractError, identifier

PAGE_SIZE = 20


def registrations(connect, tenant, kind, after=""):
    if kind not in codecs.KINDS:
        raise ContractError("Unknown registry kind")
    if after:
        identifier(after, "registry cursor")
    registry = PostgresRegistrations(connect, tenant_id=tenant)
    with registry.transaction() as conn:
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout='2s'")
        rows = conn.execute(
            """SELECT h.subject_id,h.digest,r.revision,r.digest,r.canonical,
                r.registered_by,r.registered_at
            FROM sova_control.registration_heads h LEFT JOIN sova_control.registrations r
                USING(tenant_id,kind,subject_id,revision)
            WHERE h.tenant_id=%s AND h.kind=%s AND h.subject_id>%s
            ORDER BY h.subject_id LIMIT %s""",
            (tenant, kind, after, PAGE_SIZE + 1),
        ).fetchall()
        values = []
        for row in rows[:PAGE_SIZE]:
            if row[2] is None:
                raise ContractError("Registry head names a missing revision")
            record = registry._load(row[2:], kind, row[0])
            if record.digest != row[1]:
                raise ContractError("Registry head differs from immutable revision")
            values.append(
                {
                    "kind": kind,
                    "subject_id": record.subject_id,
                    "revision": record.revision,
                    "digest": record.digest,
                    "registered_by": record.registered_by,
                    "registered_at": record.registered_at.isoformat(),
                }
            )
        return {
            "items": values,
            "next_after": values[-1]["subject_id"] if len(rows) > PAGE_SIZE else None,
        }


def plans(lifecycle, application, after=""):
    identifier(application, "application_id")
    if after:
        identifier(after, "plan cursor")
    with lifecycle.transaction() as conn:
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout='2s'")
        rows = conn.execute(
            """SELECT plan_id FROM sova_control.plans
            WHERE tenant_id=%s AND application_id=%s AND plan_id>%s
            ORDER BY plan_id LIMIT %s""",
            (lifecycle.tenant_id, application, after, PAGE_SIZE + 1),
        ).fetchall()
        values = []
        for (plan_id,) in rows[:PAGE_SIZE]:
            plan = lifecycle._get_plan(conn, application, plan_id)
            values.append(
                {
                    "plan_id": plan.plan_id,
                    "plan_digest": plan.fingerprint,
                    "created_by": plan.created_by,
                    "purpose": str(plan.purpose),
                    "valid_until": plan.valid_until.isoformat(),
                }
            )
        return {
            "items": values,
            "next_after": values[-1]["plan_id"] if len(rows) > PAGE_SIZE else None,
        }


def plan_detail(connect, lifecycle, application, plan_id):
    plan = lifecycle.get_plan(application, plan_id)
    compiled = PostgresCompiledPlans(connect, tenant_id=lifecycle.tenant_id).for_plan(
        plan
    )
    document = json.loads(compiled.canonical)
    if document["service_id"] != application:
        raise ContractError("Compiled plan belongs to another application")
    with lifecycle.transaction() as conn:
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout='2s'")
        rows = conn.execute(
            """SELECT approval_id FROM sova_control.approvals
            WHERE tenant_id=%s AND application_id=%s AND plan_id=%s
            ORDER BY created_at DESC,approval_id LIMIT 21""",
            (lifecycle.tenant_id, application, plan_id),
        ).fetchall()
        approvals = []
        for (approval_id,) in rows[:20]:
            approved = lifecycle._get_approval(conn, application, approval_id)
            approvals.append(
                {
                    "approval_id": approved.approval_id,
                    "revision": approved.revision,
                    "revoked": approved.revoked,
                    "approved_by": approved.approval.approved_by,
                    "expires_at": approved.approval.valid_until.isoformat(),
                }
            )
    return {
        "plan_id": plan.plan_id,
        "plan_digest": plan.fingerprint,
        "compiled_digest": compiled.digest,
        "plan": plan.document,
        "compiled": document,
        "unit_digest": document["unit"]["unit_digest"],
        "approvals": approvals,
        "more_approvals": len(rows) > 20,
        "authorizes_execution": False,
    }


def plan_topology(lifecycle, application, plan_id, health_for):
    """Project the plan's pinned graph and actual matching resource observations."""
    tenant = lifecycle.tenant_id
    registry = PostgresRegistrations(lifecycle.connect, tenant_id=tenant)
    compiled = PostgresCompiledPlans(lifecycle.connect, tenant_id=tenant)
    with lifecycle.transaction() as conn:
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout='2s'")
        plan = lifecycle._get_plan(conn, application, plan_id)
        result = {"plan_id": plan_id, "plan_digest": plan.fingerprint, "authorizes_execution": False}
        if plan.origin_plan_digest is None:
            return result | {"state": "unavailable"}
        document = json.loads(compiled._load(conn, plan.origin_plan_digest).canonical)
        if document["service_id"] != application:
            raise ContractError("Topology belongs to another application")
        inputs = document["inputs"]
        pinned = conn.execute("""SELECT r.revision,r.digest,r.canonical,r.registered_by,r.registered_at,h.digest
            FROM sova_control.registrations r JOIN sova_control.registration_heads h
            USING (tenant_id,kind,subject_id)
            WHERE r.tenant_id=%s AND r.kind='dependency_snapshot' AND r.subject_id=%s AND r.digest=%s
            ORDER BY r.revision DESC LIMIT 1""",
                              (tenant, inputs["snapshot_id"], inputs["snapshot_digest"])).fetchone()
        if pinned is None:
            return result | {"state": "unavailable"}
        snapshot = registry._load(pinned[:5], "dependency_snapshot", inputs["snapshot_id"]).value
        graph = snapshot.graph
        if ((graph.tenant_id, graph.application_id) != (tenant, application)
                or snapshot.contract_digest != inputs["contract_digest"]):
            raise ContractError("Topology differs from the frozen plan inputs")
        observed_at = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        holds = PostgresSecurityHolds(lifecycle.connect, tenant_id=tenant)
        hold_scopes = {event.hold.scope for event in holds._active(conn, application)}
    current = pinned[1] == pinned[5] and graph.observed_at <= observed_at < graph.valid_until
    health = health_for(observed_at) if current else {}
    reports = {(row["environment_id"], row["resource_id"], row["deployment_digest"]): row
               for row in health.get("workloads", ()) if row["status"] == "observed" and not row["truncated"]}
    resources = []
    members = set(document["unit"]["members"])
    for resource in graph.resources:
        scope = resource.scope
        event = None
        row = reports.get((scope.environment_id, scope.resource_id, resource.resource_revision))
        if row and row["events"] and observed_at < datetime.fromisoformat(row["valid_until"]):
            latest = max(row["events"], key=lambda item: int(item["timestamp_ns"]))
            seconds, nanos = divmod(int(latest["timestamp_ns"]), 1_000_000_000)
            event_time = datetime.fromtimestamp(seconds, UTC).replace(microsecond=nanos // 1000)
            cutoff = min(graph.valid_until, datetime.fromisoformat(row["valid_until"]), event_time + timedelta(seconds=30))
            if latest["correlation"] == "matched" and event_time <= observed_at < cutoff:
                event = {"kind": latest["event"], "observed_at": event_time.isoformat(), "valid_until": cutoff.isoformat()}
        resources.append({
            "id": resource.node_id, "name": resource.name, "kind": str(resource.kind), "backend": resource.backend,
            "environment_id": scope.environment_id, "resource_id": scope.resource_id,
            "selected": resource.node_id in members, "security_hold": current and scope in hold_scopes, "health": event,
        })
    return result | {
        "state": "current" if current else "historical",
        "source_environment_id": document["environments"]["source"],
        "target_environment_id": document["environments"]["target"],
        "snapshot_sha256": snapshot.fingerprint, "snapshot_origin": graph.origin,
        "observed_at": observed_at.isoformat(),
        "valid_until": min(graph.valid_until, observed_at + timedelta(seconds=10)).isoformat(),
        "nodes": resources, "relations": [edge.document for edge in graph.relations],
    }
