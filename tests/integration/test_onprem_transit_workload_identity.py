"""Verify TokenReview-backed OpenBao login and the scoped Transit operations."""

import base64
import json
import os
import time
from uuid import uuid4

import pytest

from examples.consultation.objects import ObjectUnavailable
from kind_support import cluster_identity, kubectl
from test_onprem_object_encryption import (
    KEY,
    MOUNT,
    gateway_call,
    protected_store as protected_store_fixture,
    replace_token,
    transit as transit_fixture,
)

pytestmark = [pytest.mark.kubernetes, pytest.mark.s3]
transit = transit_fixture
protected_store = protected_store_fixture
AUDIENCE = "sova-attachment-transit"


@pytest.fixture
def workload_identities():
    if os.environ.get("SOVA_TEST_ONPREM_KUBE_AUTH") != "1":
        pytest.skip("Explicit opt-in required for private kind TokenReview probe")
    context = os.environ.get("SOVA_TEST_KUBE_CONTEXT", "")
    if not context.startswith("kind-") or not os.environ.get("SOVA_TEST_KUBECONFIG"):
        pytest.fail("Explicit private kind kubeconfig required")
    server = kubectl(
        context,
        "config",
        "view",
        "--minify",
        "-o",
        "jsonpath={.clusters[0].cluster.server}",
    ).strip()
    cluster_identity(context, server)
    ca = base64.b64decode(
        kubectl(
            context,
            "config",
            "view",
            "--raw",
            "--minify",
            "-o",
            "jsonpath={.clusters[0].cluster.certificate-authority-data}",
        ).strip(),
        validate=True,
    ).decode("ascii")
    namespace = "sova-transit-auth-" + uuid4().hex[:10]
    kubectl(context, "create", "namespace", namespace)
    try:
        for account in ("reviewer", "attachment-app", "neighbor"):
            kubectl(context, "-n", namespace, "create", "serviceaccount", account)
        kubectl(
            context,
            "create",
            "clusterrole",
            namespace,
            "--verb=create",
            "--resource=tokenreviews.authentication.k8s.io",
        )
        kubectl(
            context,
            "create",
            "clusterrolebinding",
            namespace,
            f"--clusterrole={namespace}",
            f"--serviceaccount={namespace}:reviewer",
        )

        def token(account, audience=None):
            args = ["--audience", audience] if audience else []
            return kubectl(
                context,
                "-n",
                namespace,
                "create",
                "token",
                account,
                "--duration=600s",
                *args,
            ).strip()

        def remove_app():
            kubectl(
                context,
                "-n",
                namespace,
                "delete",
                "serviceaccount",
                "attachment-app",
                "--wait=true",
            )

        def reviewed(proof):
            document = {
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenReview",
                "spec": {"token": proof, "audiences": [AUDIENCE]},
            }
            response = kubectl(
                context,
                "--request-timeout=8s",
                "create",
                "--raw",
                "/apis/authentication.k8s.io/v1/tokenreviews",
                "-f",
                "-",
                stdin=json.dumps(document),
            )
            return json.loads(response)["status"].get("authenticated") is True

        yield server, ca, namespace, token, remove_app, reviewed
    finally:
        kubectl(
            context, "delete", "clusterrolebinding", namespace, "--ignore-not-found"
        )
        kubectl(context, "delete", "clusterrole", namespace, "--ignore-not-found")
        kubectl(
            context,
            "delete",
            "namespace",
            namespace,
            "--ignore-not-found",
            "--timeout=45s",
        )


def test_only_registered_issuer_audience_and_live_service_account_can_open_attachment(
    protected_store, transit, workload_identities
):
    objects, _, _ = protected_store
    endpoint, tls, _, _, token_file, _, admin, _ = transit
    server, ca, namespace, token, remove_app, reviewed = workload_identities
    auth = "trial-kube"
    assert admin(f"sys/auth/{auth}", {"type": "kubernetes"})[0] == 204
    assert admin(
        f"auth/{auth}/config",
        {
            "kubernetes_host": server,
            "kubernetes_ca_cert": ca,
            "token_reviewer_jwt": token("reviewer"),
            "disable_local_ca_jwt": True,
        },
    )[0] in {200, 204}
    role_path = f"auth/{auth}/role/attachments"
    binding = {
        "bound_service_account_names": ["attachment-app"],
        "bound_service_account_namespaces": [namespace],
        "audience": AUDIENCE,
        "token_policies": ["attachment-app"],
        "token_no_default_policy": True,
        "token_ttl": "2m",
        "token_max_ttl": "2m",
    }
    assert admin(role_path, binding)[0] in {200, 204}

    def login(proof):
        return gateway_call(
            endpoint, tls, f"auth/{auth}/login", {"role": "attachments", "jwt": proof}
        )

    assert login(token("neighbor", AUDIENCE))[0] in {400, 403}
    assert login(token("attachment-app", "wrong-test-audience"))[0] in {400, 403}
    workload_jwt = token("attachment-app", AUDIENCE)
    assert reviewed(workload_jwt)
    status, result = login(workload_jwt)
    assert status == 200
    issued = result["auth"]
    assert (
        issued["policies"] == ["attachment-app"] and 0 < issued["lease_duration"] <= 120
    )
    credential = issued["client_token"]
    replace_token(token_file, credential)
    attachment = str(uuid4())
    objects.put(attachment, b"synthetic workload-bound attachment")
    assert objects.get(attachment) == b"synthetic workload-bound attachment"
    assert (
        gateway_call(endpoint, tls, f"{MOUNT}/keys/{KEY}", token=credential)[0] == 403
    )

    # Retire the OpenBao binding and issued token without waiting for
    # Kubernetes' deletion/cache propagation.
    assert admin(role_path, method="DELETE")[0] == 204
    assert login(workload_jwt)[0] in {400, 403}
    assert admin("auth/token/revoke", {"token": credential})[0] == 204
    with pytest.raises(ObjectUnavailable):
        objects.get(attachment)

    # Measure Kubernetes propagation separately while issuance remains closed.
    remove_app()
    deadline = time.monotonic() + 75
    while time.monotonic() < deadline:
        if not reviewed(workload_jwt):
            break
        time.sleep(3)
    else:
        pytest.fail(
            "Deleted service account remained usable past the propagation bound"
        )
