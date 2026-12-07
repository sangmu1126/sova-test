"""Source compute on AWS ECS: stop it and read back that it stopped (§20.1).

A handoff is not independent of its source while the source application can
still run: its tasks may hold connections, drain queues or write elsewhere.
``EcsServiceCompute`` stops one registered ECS service and reads its state
back from ECS itself:

* ``stop_source_compute`` sets the service's desired count to zero
  (idempotent) and waits, bounded, until no task of the service is left in any
  state but STOPPED;
* the readback holds only if the service wants zero tasks, ECS counts none
  running or pending, and no task of the service is still on its way down.

``endpoints()`` gives the public addresses of the running tasks, so a probe
can later try the old address and confirm nothing answers there. Deleting the
service, its task definitions and images is retirement, a separate approved
step.
"""

import re
import time

from sova.adapters.evidence_bounds import bounded
from sova.domain.contracts import ContractError, EffectObservation, EffectStatus, canonical_json

ACTIONS = frozenset({"stop_source_compute"})
_NAME = re.compile(r"[A-Za-z0-9_-]{1,255}")
_MAX_TASKS = 2000


class IncompleteTaskInventory(ContractError):
    """A listed task did not have a matching and current ECS description."""


def _zero_tasks(service):
    return (service.get("schedulingStrategy", "REPLICA") == "REPLICA"
            and all(type(service.get(key)) is int and service[key] == 0
                    for key in ("desiredCount", "runningCount", "pendingCount")))


class EcsServiceCompute:
    def __init__(self, adapter_id, *, ecs, ec2, cluster, service, stop_wait_seconds=180.0):
        if not callable(getattr(ecs, "describe_services", None)) or not callable(
                getattr(ec2, "describe_network_interfaces", None)):
            raise ContractError("ECS and EC2 clients required")
        for value in (cluster, service):
            if type(value) is not str or not _NAME.fullmatch(value):
                raise ContractError("Registered ECS cluster and service names required")
        self.adapter_id, self.ecs, self.ec2 = adapter_id, ecs, ec2
        self.cluster, self.service = cluster, service
        self.stop_wait_seconds = stop_wait_seconds

    # -- reading ECS -----------------------------------------------------------
    def _service(self):
        found = self.ecs.describe_services(cluster=self.cluster, services=[self.service])
        services = [s for s in found.get("services", ()) if s.get("serviceName") == self.service]
        if len(services) != 1 or found.get("failures"):
            raise ContractError("Registered ECS service not found")
        return services[0]

    def _tasks(self):
        """Every task of the service ECS still knows, with its last status."""
        arns = set()
        for desired in ("RUNNING", "STOPPED"):
            pages = self.ecs.get_paginator("list_tasks").paginate(
                cluster=self.cluster, serviceName=self.service, desiredStatus=desired)
            count = 0
            for count, page in enumerate(pages, start=1):
                listed = page.get("taskArns") if type(page) is dict else None
                if (count > 20 or type(listed) is not list or len(listed) > 100
                        or any(type(arn) is not str or not arn or len(arn) > 512 for arn in listed)):
                    raise IncompleteTaskInventory("Bounded ECS task listing required")
                arns.update(listed)
                if len(arns) > _MAX_TASKS:
                    raise IncompleteTaskInventory("ECS task inventory exceeds its verification limit")
            if count == 0:
                raise IncompleteTaskInventory("ECS did not return a task listing")
        tasks = []
        ordered = sorted(arns)
        for i in range(0, len(ordered), 100):
            batch = ordered[i:i + 100]
            response = self.ecs.describe_tasks(cluster=self.cluster, tasks=batch)
            described = response.get("tasks") if type(response) is dict else None
            if (type(described) is not list or response.get("failures") or len(described) != len(batch)
                    or any(type(task) is not dict or type(task.get("lastStatus")) is not str
                           or not task["lastStatus"] or type(task.get("taskArn")) is not str
                           or task.get("group", "service:" + self.service) != "service:" + self.service
                           for task in described)
                    or {task["taskArn"] for task in described} != set(batch)):
                raise IncompleteTaskInventory("ECS returned missing or mismatched task descriptions")
            tasks.extend(described)
        return tasks

    def observe(self):
        service = self._service()
        try:
            alive = sorted(t["taskArn"].rsplit("/", 1)[-1] for t in self._tasks() if t["lastStatus"] != "STOPPED")
        except IncompleteTaskInventory:
            alive = None
        stopped = False
        if alive == [] and _zero_tasks(service):
            current = self._service()
            stopped = _zero_tasks(current) and current.get("serviceArn") == service.get("serviceArn")
            service = current
        return stopped, {"service": self.service, "status": service.get("status"),
                         "desired": service.get("desiredCount"),
                         "running": service.get("runningCount"),
                         "pending": service.get("pendingCount"), "task_inventory_complete": alive is not None,
                         "tasks_not_stopped": alive[:20] if alive is not None else None}

    def endpoints(self):
        """Public IPv4 addresses of the service's running tasks."""
        interfaces = [d["value"] for t in self._tasks() if t.get("lastStatus") == "RUNNING"
                      for a in t.get("attachments", ()) for d in a.get("details", ())
                      if d.get("name") == "networkInterfaceId"]
        if not interfaces:
            return []
        found = self.ec2.describe_network_interfaces(NetworkInterfaceIds=interfaces)
        return sorted(i["Association"]["PublicIp"] for i in found["NetworkInterfaces"]
                      if i.get("Association", {}).get("PublicIp"))

    # -- EffectAdapter -------------------------------------------------------
    def validate(self, command):
        if command.adapter_id != self.adapter_id or command.action not in ACTIONS:
            raise ContractError("Unsupported compute action for this adapter")

    def apply(self, command):
        self.validate(command)
        service = self._service()
        if service.get("schedulingStrategy", "REPLICA") != "REPLICA":
            raise ContractError("Only a registered ECS replica service can be stopped using desired count")
        desired = service.get("desiredCount")
        if type(desired) is not int or desired < 0:
            raise ContractError("ECS service desired count is unconfirmed")
        if desired != 0:
            self.ecs.update_service(cluster=self.cluster, service=self.service, desiredCount=0)
        deadline = time.monotonic() + self.stop_wait_seconds
        while not self.observe()[0] and time.monotonic() < deadline:
            time.sleep(5)

    def readback(self, command, now):
        self.validate(command)
        stopped, detail = self.observe()
        return EffectObservation(
            command.scope, command.fingerprint,
            EffectStatus.APPLIED if stopped else EffectStatus.UNKNOWN, now,
            canonical_json({"action": command.action, **bounded(detail)}, limit=8192))
