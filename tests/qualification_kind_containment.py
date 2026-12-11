"""Measure selective ingress and egress containment in one disposable kind cluster."""

import argparse
import json
from ipaddress import ip_address
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit
from uuid import uuid4

from demo.onprem_response.expanded_fixture import expanded_manifests
from demo.onprem_response.manifests import names, scoped_isolation


_PROBE = """import http.client, json, socket, sys
destination, nonce = sys.argv[1:]
connection = http.client.HTTPConnection(destination, 8080, timeout=1.5)
reply = {"connected": False, "status": None}
try:
    connection.connect()
    reply["connected"] = True
    connection.request("GET", "/health", headers={"X-Request-ID": nonce})
    response = connection.getresponse()
    data = json.loads(response.read(8192))
    reply.update(status=response.status, nonce=data.get("request_id"), uid=data.get("pod_uid"))
except (socket.timeout, OSError, ValueError, http.client.HTTPException) as error:
    reply["timeout"] = isinstance(error, TimeoutError)
finally:
    connection.close()
print(json.dumps(reply))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--kubeconfig", required=True, type=Path)
    parser.add_argument("--cluster-uid", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    bound = re.fullmatch(r"kind-(sova-containment-[a-f0-9]{12})", args.context)
    if not bound or not args.kubeconfig.resolve(strict=True).is_file() or args.output.exists():
        parser.error("Use the explicit run-owned kind configuration and a fresh output")
    os.umask(0o077)
    owner = subprocess.check_output([
        "docker", "--context", "desktop-linux", "inspect", "--format",
        '{{index .Config.Labels "io.x-k8s.kind.cluster"}}', bound[1] + "-control-plane",
    ], text=True, timeout=15).strip()
    if owner != bound[1]:
        raise RuntimeError("Disposable kind node ownership differs")

    def kube(*commands, document=None, timeout=20):
        return subprocess.run(
            ["kubectl", "--kubeconfig", str(args.kubeconfig), "--context", args.context, *commands],
            input=json.dumps(document) if document is not None else None, text=True, capture_output=True,
            check=True, timeout=timeout,
        ).stdout

    cluster = json.loads(kube("config", "view", "--minify", "-o", "json"))["clusters"][0]["cluster"]
    endpoint = urlsplit(cluster["server"])
    if ((endpoint.scheme, endpoint.hostname) != ("https", "127.0.0.1")
            or cluster.get("insecure-skip-tls-verify") or not endpoint.port):
        raise RuntimeError("Pinned loopback Kubernetes TLS required")
    uid = kube("get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}")
    if uid != args.cluster_uid:
        raise RuntimeError("Kubernetes cluster identity differs")
    run_id = bound[1].rsplit("-", 1)[1][:8]
    ns = names(run_id)
    app = "sova-wr-" + run_id
    components = {"api": ns["blue"], "worker": ns["blue"], "neighbor": ns["blue"], "probe": ns["probe"]}
    for item in expanded_manifests(run_id, args.image):
        if item["metadata"].get("namespace", item["metadata"]["name"]) == ns["green"]:
            continue
        if item["kind"] == "Deployment":
            for container in item["spec"]["template"]["spec"]["containers"]:
                container["imagePullPolicy"] = "Never"
        kube("create", "-f", "-", document=item)
    for component, namespace in components.items():
        kube("-n", namespace, "rollout", "status", "deployment/" + component, "--timeout=120s", timeout=125)

    def pods():
        result = {}
        for component, namespace in components.items():
            selector = f"app.kubernetes.io/part-of={app},app.kubernetes.io/name={component}"
            pod, = json.loads(kube("-n", namespace, "get", "pods", "-l", selector, "-o", "json"))["items"]
            metadata, status = pod["metadata"], pod["status"]
            image, = status["containerStatuses"]
            if metadata.get("deletionTimestamp") or not any(
                    row["type"] == "Ready" and row["status"] == "True" for row in status["conditions"]
            ) or not image["imageID"].endswith(args.image.split("@")[-1]):
                raise RuntimeError("A registered participant is unavailable")
            result[component] = (metadata["name"], metadata["uid"], str(ip_address(status["podIP"])))
        return result

    participants = pods()
    edges = (("probe", "api"), ("probe", "worker"), ("api", "neighbor"),
             ("worker", "neighbor"), ("probe", "neighbor"))

    def observe():
        observed = {}
        for actor, peer in edges:
            nonce = uuid4().hex
            pod, _, _ = participants[actor]
            _, target_uid, target_ip = participants[peer]
            reply = json.loads(kube("-n", components[actor], "exec", pod, "--", "python", "-c", _PROBE, target_ip, nonce))
            if reply["status"] == 200 and reply.get("uid") == target_uid and reply.get("nonce") == nonce:
                state = "served"
            elif reply["connected"] is False and reply.get("timeout") is True:
                state = "new_connection_timed_out"
            else:
                state = "unverified"
            observed[actor + "→" + peer] = state
        if pods() != participants:
            raise RuntimeError("A participant changed during the measured interval")
        return observed

    def verify(expected):
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            if observe() == expected:
                repeated = observe()
                if repeated == expected:
                    return repeated
            time.sleep(1)
        raise RuntimeError("Observed connection states did not converge to the expected policy")

    healthy = {actor + "→" + peer: "served" for actor, peer in edges}
    assert observe() == healthy
    isolated = dict(healthy)
    results = {}
    for component in ("api", "worker"):
        source = json.loads(kube("-n", ns["blue"], "get", "deployment", component, "-o", "json"))["metadata"]
        policy = scoped_isolation(ns["blue"], run_id, app, component, source["uid"])
        registered = json.loads(kube("create", "-f", "-", "-o", "json", document=policy))
        live = json.loads(kube("-n", ns["blue"], "get", "networkpolicy", policy["metadata"]["name"], "-o", "json"))
        if (live["metadata"]["uid"] != registered["metadata"]["uid"]
                or live["metadata"]["annotations"] != policy["metadata"]["annotations"]
                or live["spec"]["podSelector"] != policy["spec"]["podSelector"]
                or set(live["spec"]["policyTypes"]) != {"Ingress", "Egress"}
                or live["spec"].get("ingress") or live["spec"].get("egress")):
            raise RuntimeError("Applied policy identity or workload scope differs")
        isolated["probe→" + component] = isolated[component + "→neighbor"] = "new_connection_timed_out"
        results["isolated_" + component] = verify(isolated)
    for component in ("worker", "api"):
        kube("-n", ns["blue"], "delete", "networkpolicy", "isolate-" + component)
    measured = verify(healthy)
    with args.output.open("x") as result:
        json.dump({"baseline": healthy, "measured": results, "returned": measured, "participant_uids_unchanged": True,
                   "scope": "fresh TCP and HTTP requests in a run-owned kind cluster",
                   "production_qualification_issued": False}, result, indent=2)
        result.write("\n")


if __name__ == "__main__":
    main()
