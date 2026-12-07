"""Compile workload-scoped Prometheus alerts from a private operator registration."""

import argparse
from datetime import UTC, datetime, timedelta
import json
import os

from sova.adapters.kubernetes.https import private_text
from sova.domain.contracts import ContractError, ResourceScope, digest, identifier, utc
from sova.domain.json_documents import json_document
from sova.service.prometheus_samples import (
    ALERT_EVALUATION_METRIC, ATTACHMENT_ALERT, ATTACHMENT_ROUTE, HEALTH_ALERTS, SAMPLED_HEALTH_METRIC, label_matchers, sampled_health_labels,
)


def alert_rules(registration, *, now):
    now = utc(now)
    if (type(registration) is not dict or set(registration) != {"version", "tenant_id", "bindings"}
            or type(registration["version"]) is not int or registration["version"] != 1):
        raise ContractError("Exact tenant alert registration version 1 required")
    tenant = identifier(registration["tenant_id"])
    bindings = registration["bindings"]
    if type(bindings) is not list or not 1 <= len(bindings) <= 64:
        raise ContractError("One to 64 registered health workloads required")
    rules, seen = [], set()
    required = {"application_id", "environment_id", "resource_id", "deployment_digest", "valid_until"}
    for binding in bindings:
        if (type(binding) is not dict or set(binding) - {"attachment_errors"} != required
                or type(binding.get("attachment_errors", False)) is not bool):
            raise ContractError("Exact health workload, deployment and expiry required")
        scope = ResourceScope(tenant, binding["application_id"], binding["environment_id"], binding["resource_id"])
        if scope in seen:
            raise ContractError("One current deployment registration per health workload required")
        seen.add(scope)
        revision = digest(binding["deployment_digest"])
        try:
            expires = utc(datetime.fromisoformat(binding["valid_until"]))
        except (TypeError, ValueError):
            raise ContractError("A timezone-aware health alert expiration is required") from None
        if not now < expires <= now + timedelta(days=30):
            raise ContractError("Health alert registration exceeds its validity window")
        labels = sampled_health_labels(scope, revision)
        selector = label_matchers(labels)
        valid = f" and on() (vector(time()) < {expires.timestamp():.3f})"
        error = SAMPLED_HEALTH_METRIC + "{" + selector + ',http_response_status_code=~"5.."}'
        signal = SAMPLED_HEALTH_METRIC + "{" + selector + "}"
        rule_labels = labels | {"severity": "warning"}
        rules.extend((
            {"record": ALERT_EVALUATION_METRIC, "expr": "vector(1)" + valid, "labels": labels},
            {"alert": HEALTH_ALERTS[0], "expr": f"(sum(increase({error}[2m])) > 0){valid}",
             "for": "15s", "labels": rule_labels,
             "annotations": {"summary": "Registered health samples observed new HTTP 5xx responses"}},
            {"alert": HEALTH_ALERTS[1], "expr": f"absent_over_time({signal}[2m]){valid}",
             "for": "30s", "labels": rule_labels,
             "annotations": {"summary": "No recent samples from the registered health telemetry stream"}},
        ))
        if binding.get("attachment_errors"):
            attachment = rule_labels | {"http_route": ATTACHMENT_ROUTE}
            selected = SAMPLED_HEALTH_METRIC + "{" + label_matchers(labels | {"http_route": ATTACHMENT_ROUTE})
            error = selected + ',http_response_status_code=~"5.."}'
            rules.append({"alert": ATTACHMENT_ALERT, "expr": f"(sum(increase({error}[2m])) > 0){valid}",
                          "for": "15s", "labels": attachment,
                          "annotations": {"summary": "Registered attachment requests returned new HTTP 5xx responses"}})
    return {"groups": [{"name": "sova-health", "interval": "5s", "rules": rules}]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registration", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    rules = alert_rules(json_document(private_text(args.registration), 65536), now=datetime.now(UTC))
    with os.fdopen(os.open(args.output, os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as target:
        json.dump(rules, target, indent=2)
        target.write("\n")


if __name__ == "__main__":
    main()
