"""Project namespace-scoped Kubernetes metadata without exposing workload specs."""

from datetime import datetime
from hashlib import sha256

from sova.domain.contracts import ContractError, canonical_json, identifier, utc


MAX_SNAPSHOT_BYTES = 1_048_576


def _fields(value, expected):
    if type(value) is not dict or value.keys() != set(expected.split()):
        raise ContractError("Kubernetes readiness input fields do not match schema")


def _object(value):
    if type(value) is not dict:
        raise ContractError("Kubernetes object required")
    return value


def _integer(value):
    if type(value) is not int or not 0 <= value <= 2**53 - 1:
        raise ContractError("Kubernetes status counters require nonnegative integers")
    return value


def _metadata(obj, *, kind, namespace):
    value = _object(obj)
    meta = _object(value.get("metadata"))
    if value.get("kind") != kind or meta.get("namespace") != namespace:
        raise ContractError("Object kind or namespace differs from the binding")
    identifier(meta.get("name"), "object name", limit=253)
    identifier(meta.get("uid"), "object UID", limit=256)
    return meta


def _deployments(items, bindings, namespace):
    if not isinstance(items, list) or len(items) > len(bindings):
        raise ContractError("Unexpected deployment inventory count")
    captured = {}
    for item in items:
        meta = _metadata(item, kind="Deployment", namespace=namespace)
        name = meta["name"]
        if bindings.get(name) != meta["uid"] or name in captured:
            raise ContractError("Deployment UID differs from the binding")
        status = _object(item.get("status", {}))
        spec = _object(item.get("spec"))
        generation = _integer(meta.get("generation"))
        seen = _integer(status.get("observedGeneration", 0))
        desired = _integer(spec.get("replicas", 1))
        ready = _integer(status.get("readyReplicas", 0))
        current = generation > 0 and seen == generation
        # Old ready replicas can remain during a rolling update. The controller
        # must report an updated and available replica for every desired slot.
        updated = _integer(status.get("updatedReplicas", 0))
        available = _integer(status.get("availableReplicas", 0))
        live_replicas = _integer(status.get("replicas", 0))
        ready_current = (
            current and desired > 0 and desired == live_replicas == updated
            and min(ready, available) >= desired
        )
        captured[name] = {
            "deployment": name,
            "state": "CONTROLLER_READY" if ready_current else "CONTROLLER_NOT_READY",
            "generation_current": current,
            "desired_replicas": desired,
            "current_replicas": live_replicas,
            "ready_replicas": ready,
            "updated_replicas": updated,
            "available_replicas": available,
        }
    return [
        captured.get(name, {"deployment": name, "state": "MISSING"}) for name in sorted(bindings)
    ]


def _slice_readiness(items, *, namespace, service, service_uid):
    if not isinstance(items, list) or len(items) > 32:
        raise ContractError("Bounded EndpointSlice collection required")
    seen = set()
    total = ready = unknown = 0
    for obj in items:
        meta = _metadata(obj, kind="EndpointSlice", namespace=namespace)
        labels = _object(meta.get("labels", {}))
        owners = meta.get("ownerReferences")
        if (
            labels.get("kubernetes.io/service-name") != service
            or not isinstance(owners, list)
            or not any(
                type(owner) is dict and owner.get("kind") == "Service"
                and owner.get("name") == service and owner.get("uid") == service_uid
                for owner in owners
            )
            or meta["uid"] in seen
        ):
            raise ContractError("EndpointSlice does not bind the observed service UID")
        seen.add(meta["uid"])
        endpoints = obj.get("endpoints")
        if not isinstance(endpoints, list) or len(endpoints) > 128:
            raise ContractError("Bounded EndpointSlice endpoints required")
        for endpoint in endpoints:
            conditions = _object(_object(endpoint).get("conditions", {}))
            healthy = conditions.get("ready")
            ending = conditions.get("terminating")
            if any(flag is not None and type(flag) is not bool for flag in (healthy, ending)):
                raise ContractError("Endpoint conditions must be booleans")
            total += 1
            ready += healthy is True and ending is not True
            unknown += healthy is None and ending is not True
    return {"total": total, "ready": ready, "readiness_unknown": unknown}


def inspect_readiness(binding, snapshot, *, now, max_age_seconds):
    _fields(binding, "version cluster_uid namespace namespace_uid service deployments")
    _fields(
        snapshot,
        "version cluster_uid namespace namespace_uid observed_at service service_revision_after deployments endpoint_slices",
    )
    if any(type(item["version"]) is not int or item["version"] != 1 for item in (binding, snapshot)):
        raise ContractError("Unsupported Kubernetes readiness format")
    for part in ("cluster_uid", "namespace", "namespace_uid"):
        identifier(binding[part], part, limit=256)
        if binding[part] != snapshot[part]:
            raise ContractError("Snapshot is outside the cluster and namespace binding")
    if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 3600:
        raise ContractError("Snapshot age must be between 1 and 3600 seconds")
    if not isinstance(snapshot["observed_at"], str):
        raise ContractError("Snapshot requires an observation time")
    at = utc(datetime.fromisoformat(snapshot["observed_at"]))
    if not 0 <= (utc(now) - at).total_seconds() <= max_age_seconds:
        raise ContractError("Kubernetes snapshot is outside the observation window")
    namespace = binding["namespace"]
    service = binding["service"]
    _fields(service, "name uid selector")
    selector = _object(service["selector"])
    if not selector or len(selector) > 16:
        raise ContractError("A bounded expected service selector is required")
    for key, value in selector.items():
        identifier(key, "selector key", limit=128)
        identifier(value, "selector value", limit=128)
    meta = _metadata(snapshot["service"], kind="Service", namespace=namespace)
    if (service["name"], service["uid"]) != (meta["name"], meta["uid"]):
        raise ContractError("Snapshot service UID differs from the binding")
    revision = identifier(meta.get("resourceVersion"), "service resource version")
    if snapshot["service_revision_after"] != revision:
        raise ContractError("Service was replaced or changed while observing endpoints")
    service_spec = _object(snapshot["service"].get("spec"))
    route_matched = service_spec.get("selector") == selector
    unready_published = service_spec.get("publishNotReadyAddresses", False)
    if type(unready_published) is not bool:
        raise ContractError("publishNotReadyAddresses must be a boolean")
    bindings = _object(binding["deployments"])
    if not 1 <= len(bindings) <= 16:
        raise ContractError("Deployment registry must contain 1 to 16 resources")
    if len({identifier(uid, "deployment UID", limit=256) for uid in bindings.values()}) != len(bindings):
        raise ContractError("Each deployment requires a distinct UID")
    for name in bindings:
        identifier(name, "deployment name", limit=253)
    deployments = _deployments(snapshot["deployments"], bindings, namespace)
    endpoints = _slice_readiness(
        snapshot["endpoint_slices"], namespace=namespace, service=meta["name"], service_uid=meta["uid"],
    )
    state = (
        "ROUTE_SELECTOR_DRIFT" if not route_matched
        else "ENDPOINT_READINESS_OVERRIDDEN" if unready_published
        else "CONTROLLER_READBACK_INCOMPLETE" if any(row["state"] != "CONTROLLER_READY" for row in deployments)
        else "NO_READY_ENDPOINT" if not endpoints["ready"]
        else "CONTROLLER_READY_REPORTED"
    )
    return {
        "schema_version": 1,
        "mode": "unverified_kubernetes_controller_readback",
        "observed_at": at.isoformat(),
        "binding_digest": sha256(canonical_json(binding, limit=MAX_SNAPSHOT_BYTES).encode()).hexdigest(),
        "snapshot_digest": sha256(canonical_json(snapshot, limit=MAX_SNAPSHOT_BYTES).encode()).hexdigest(),
        "namespace": namespace, "service": meta["name"], "selector_matches": route_matched,
        "status": state, "deployments": deployments, "endpoints": endpoints,
        "publish_not_ready_addresses": unready_published,
        "live_verified": False,
        "authorizes_execution": False,
    }
