"""Sova operator CLI for registration, portability and scoped runtime tasks."""

import argparse
from datetime import datetime, timezone, timedelta
import json
import sys
import os
import time
from pathlib import Path

from sova.adapters.registration.graph_codec import decode_graph, read_document
from sova.application.portability import assess_portability
from sova.domain.contracts import ContractError
from sova.adapters.kubernetes.inventory import snapshot_graph
from sova.application.examples import example_graph
from sova.adapters.kubernetes.https import KubernetesHTTPS, private_text
from sova.adapters.kubernetes.registration import decode_registration
from sova.adapters.registration.graph_codec import json_document
from sova.application.kubernetes_discovery import KubernetesDiscovery
from sova.adapters.kubernetes.posture import posture_projection


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sova",
        description="Sova independent system registration and portability assessment",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    from sova.interfaces.security_program import add_commands
    add_commands(commands)
    from sova.interfaces.security_intake import add_commands as add_intake_commands
    add_intake_commands(commands)
    from sova.interfaces.security_image_scan import add_command as add_scan_command
    add_scan_command(commands)
    commands.add_parser(
        "service-contract-example",
        help="Print synthetic service requirements; no registration or live resources",
    )
    contract_inspect = commands.add_parser(
        "service-contract-inspect",
        help="Normalize a local service contract; no registration, qualification or approval",
    )
    contract_inspect.add_argument("contract")
    contract_inspect.add_argument("--tenant", required=True)
    explain = commands.add_parser(
        "plan-explain",
        help="Verify and explain a frozen compiled plan for review; authorizes nothing",
    )
    explain.add_argument("plan", help="File with the plan's exact canonical text")
    explain.add_argument("--expect-digest", help="Digest the approver was asked to approve")
    commands.add_parser("dependency-example", help="Print a synthetic shared-write snapshot; coverage stays unverified")
    boundary = commands.add_parser("boundary-analyze", help="Analyze an unsigned local dependency snapshot; never registers or authorizes a unit")
    boundary.add_argument("contract")
    boundary.add_argument("snapshot")
    boundary.add_argument("--tenant", required=True)
    boundary.add_argument("--node", action="append", required=True)
    commands.add_parser(
        "example",
        help="Print a synthetic registration valid for one hour; no live resources",
    )
    inspect = commands.add_parser(
        "inspect", help="Validate a registered graph; no live inspection"
    )
    inspect.add_argument("registration")
    assess = commands.add_parser(
        "assess", help="Produce a non-executable portability proposal"
    )
    assess.add_argument("registration")
    assess.add_argument("--target-environment", required=True)
    assess.add_argument("--target-backend", required=True)
    inventory = commands.add_parser(
        "import-kubernetes",
        help="Normalize a scoped local export; no cluster connection",
    )
    inventory.add_argument("snapshot")
    for option in ("tenant", "application", "environment", "namespace", "location"):
        inventory.add_argument("--" + option, required=True)
    discover = commands.add_parser(
        "discover-kubernetes",
        help="Operator-only bounded HTTPS reads using a private registration; no kubeconfig execution",
    )
    for option in ("registration", "ca-file", "token-file"):
        discover.add_argument("--" + option, required=True)
    discover.add_argument(
        "--posture",
        action="store_true",
        help="Include sanitized pod-template security configuration findings; not runtime qualification",
    )
    rds = commands.add_parser(
        "discover-rds-security",
        help="Owner-only fixed RDS configuration reads; no SQL, Secret access or modifications",
    )
    rds.add_argument("--registration", required=True)
    rds.add_argument(
        "--aws-profile",
        help="Existing operator AWS profile; credentials are never accepted in registration JSON",
    )
    azure = commands.add_parser("discover-azure-arm", help="Read one pinned Azure ARM resource's declared settings")
    for option in ("registration", "registration-sha256", "access-token-file"):
        azure.add_argument("--" + option, required=True)
    tls_probe = commands.add_parser(
        "observe-postgres-tls", help="Measure a registered PostgreSQL TLS peer for an independent verifier",
    )
    for option in ("policy", "policy-digest", "peer", "ca-file"):
        tls_probe.add_argument("--" + option, required=True)
    tls_probe.add_argument("--side", choices=("source", "target"), required=True)
    for command, action in (("onprem-vm-inspect", "Inspect"),
                            ("onprem-vm-prepare", "Prepare and inspect")):
        vm = commands.add_parser(
            command, help=f"{action} one registered app on the VM-local OCI runtime"
        )
        vm.add_argument("--registration", required=True, help="Private VM registration JSON")
        vm.add_argument("--profile", required=True, help="Registered environment profile JSON")
    args = parser.parse_args(argv)
    try:
        now = datetime.now(timezone.utc)
        if args.command == "discover-azure-arm":
            from sova.interfaces.azure_inventory import collect_registered_azure

            print(json.dumps(collect_registered_azure(args.registration, args.registration_sha256, args.access_token_file),
                             ensure_ascii=False, indent=2))
            return 0
        if args.command == "observe-postgres-tls":
            from sova.adapters.protection_codec import decode_protection_policy
            from sova.adapters.tls_protection_probe import observe_postgres_tls, PostgresTLSPeer, REQUIREMENT
            from sova.domain.signed_evidence import evidence_document

            policy = decode_protection_policy(json_document(private_text(args.policy, limit=131072), 131072))
            if policy.fingerprint != args.policy_digest:
                raise ContractError("TLS observation policy digest differs from operator pin")
            candidates = [req for req in policy.requirements if req.requirement_id == REQUIREMENT]
            if len(candidates) != 1:
                raise ContractError("Missing TLS protection requirement")
            config = json_document(private_text(args.peer, limit=4096))
            if type(config) is not dict or set(config) != {"address", "port", "hostname"}:
                raise ContractError("Exact registered TLS peer configuration required")
            endpoint = getattr(candidates[0], args.side)
            peer = PostgresTLSPeer(endpoint.scope, ca_pem=private_text(args.ca_file), **config)
            artifact, evidence = observe_postgres_tls(policy, args.side, peer, lambda: datetime.now(timezone.utc))
            print(json.dumps({"observation": artifact, "unsigned_evidence": evidence_document(evidence)}, indent=2))
            return 0 if str(evidence.result) == "pass" else 1
        if args.command in {"onprem-vm-inspect", "onprem-vm-prepare"}:
            from sova.adapters.linux_vm_runtime import LinuxVmOciRuntime
            from sova.adapters.registration.registry_codec import decode

            vm = LinuxVmOciRuntime(
                json_document(private_text(args.registration)),
                decode("environment_profile", read_document(args.profile, limit=65536)),
                clock=lambda: datetime.now(timezone.utc),
            )
            result = vm.prepare() if args.command == "onprem-vm-prepare" else vm.inspect()
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["runtime_healthy"] else 1
        if args.command == "plan-explain":
            from sova.application.plan_explanation import (
                MAX_PLAN_BYTES,
                explain_plan,
                load_canonical_plan,
            )
            path = Path(args.plan)
            if path.is_symlink() or not path.is_file():
                raise ContractError("A regular local plan file is required")
            raw = path.read_bytes()
            if len(raw) > MAX_PLAN_BYTES + 1:
                raise ContractError("Plan size limit exceeded")
            revision = load_canonical_plan(raw.decode("utf-8"),
                                           expect_digest=args.expect_digest)
            print(json.dumps(explain_plan(revision), ensure_ascii=False, indent=2))
            return 0
        if args.command == "dependency-example":
            from sova.application.boundary_examples import example_dependency_snapshot
            print(json.dumps(example_dependency_snapshot(now).document, ensure_ascii=False, indent=2))
            return 0
        if args.command == "boundary-analyze":
            from sova.adapters.registration.dependency_codec import decode_dependency_snapshot
            from sova.domain.migration_units import MAX_SNAPSHOT_BYTES, analyze_boundary
            from sova.domain.service_contracts import MAX_CONTRACT_BYTES, ServiceContract
            contract = ServiceContract.from_document(read_document(args.contract, limit=MAX_CONTRACT_BYTES))
            snapshot = decode_dependency_snapshot(read_document(args.snapshot, limit=MAX_SNAPSHOT_BYTES))
            result = analyze_boundary(contract, snapshot, requested_nodes=tuple(args.node), expected_tenant=args.tenant, authenticate=None, clock=lambda: datetime.now(timezone.utc))
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "service-contract-example":
            from sova.application.service_contracts import example_service_contract
            print(json.dumps(example_service_contract().document, ensure_ascii=False, indent=2))
            return 0
        if args.command == "service-contract-inspect":
            from sova.domain.service_contracts import MAX_CONTRACT_BYTES, ServiceContract
            contract = ServiceContract.from_document(read_document(args.contract, limit=MAX_CONTRACT_BYTES))
            print(json.dumps(contract.inspect(expected_tenant=args.tenant), ensure_ascii=False, indent=2))
            return 0
        if args.command == "security-intake-plan":
            from sova.interfaces.security_intake import run as run_intake
            return run_intake(args, now)
        if args.command == "security-project-debian-python-scan":
            from sova.interfaces.security_image_scan import run as run_image_scan
            return run_image_scan(args, now)
        if args.command.startswith("security-program-"):
            from sova.interfaces.security_program import run
            return run(args, now)
        if args.command == "discover-rds-security":
            from sova.adapters.aws_security_codec import decode_rds_registration
            from sova.adapters.aws_rds_security import (
                RdsSecurityCollector,
                fixed_clients,
            )

            registration = decode_rds_registration(
                json_document(private_text(args.registration))
            )
            actor = "local-uid:" + str(os.geteuid())

            def authorize_rds(current_actor, current_registration, action):
                fresh = decode_rds_registration(
                    json_document(private_text(args.registration))
                )
                if (
                    current_actor != actor
                    or action != "security:rds-metadata-read"
                    or fresh != current_registration
                ):
                    raise ContractError("Local RDS operator registration changed")

            authorize_rds(actor, registration, "security:rds-metadata-read")
            registration.require_current(now)
            try:
                import boto3
            except ImportError as exc:
                raise ContractError(
                    "RDS discovery requires the AWS optional dependency"
                ) from exc

            def clients(reg):
                try:
                    return fixed_clients(
                        boto3.Session(profile_name=args.aws_profile), reg
                    )
                except Exception as exc:
                    raise ContractError(
                        "AWS operator reader could not be initialized"
                    ) from exc

            snapshot = RdsSecurityCollector(
                registration,
                clients=clients,
                authorize=authorize_rds,
                clock=lambda: datetime.now(timezone.utc),
                monotonic=time.monotonic,
            ).collect(actor=actor)
            print(json.dumps(snapshot.document, ensure_ascii=False, indent=2))
            return 0
        if args.command == "discover-kubernetes":
            registration = decode_registration(
                json_document(private_text(args.registration))
            )
            actor = "local-uid:" + str(os.geteuid())

            def authorize(current_actor, scope, action):
                current = decode_registration(
                    json_document(private_text(args.registration))
                )
                if (
                    current_actor != actor
                    or action != "inventory:read"
                    or current.fingerprint != scope.fingerprint
                ):
                    raise ContractError("Local operator registration changed")

            # No network or credential access before local authorization.
            authorize(actor, registration, "inventory:read")
            with Path(args.ca_file).open("rb") as ca_file:
                ca = ca_file.read(65537)
            if len(ca) > 65536:
                raise ContractError("CA file size limit exceeded")
            transport = KubernetesHTTPS(
                registration,
                ca_pem=ca,
                token_provider=lambda: private_text(
                    args.token_file, limit=16384
                ).strip(),
            )
            service = KubernetesDiscovery(
                registration,
                transport,
                authorize=authorize,
                clock=lambda: datetime.now(timezone.utc),
                projection=posture_projection if args.posture else None,
            )
            print(
                json.dumps(service.inspect(actor=actor), ensure_ascii=False, indent=2)
            )
            return 0
        if args.command == "example":
            print(json.dumps(example_graph(now).document, ensure_ascii=False, indent=2))
            return 0
        if args.command == "import-kubernetes":
            graph = snapshot_graph(
                read_document(args.snapshot),
                tenant_id=args.tenant,
                application_id=args.application,
                environment_id=args.environment,
                namespace=args.namespace,
                location=args.location,
                observed_at=now,
                valid_until=now + timedelta(hours=1),
            )
            print(json.dumps(graph.document, ensure_ascii=False, indent=2))
            return 0
        graph = decode_graph(read_document(args.registration))
        if args.command == "inspect":
            result = {
                "status": "valid-registration",
                "live_verified": False,
                "graph_digest": graph.fingerprint,
                "application_id": graph.application_id,
                "resources": len(graph.resources),
                "relations": len(graph.relations),
                "valid_until": graph.valid_until.isoformat(),
                "review_units": [list(g) for g in graph.movement_groups()],
            }
        else:
            result = assess_portability(
                graph,
                target_environment=args.target_environment,
                target_backend=args.target_backend,
                now=datetime.now(timezone.utc),
            )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (ContractError, OSError, ValueError):
        print(
            "Sova: invalid, expired or unreadable registration/assessment input",
            file=sys.stderr,
        )
        return 2
