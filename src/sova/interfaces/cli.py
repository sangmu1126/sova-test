"""Independent read-only graph/portability CLI. No sibling imports or keys."""

import argparse
from datetime import datetime, timezone, timedelta
import json
import sys
import os
import time
from pathlib import Path

from sova.adapters.registration.graph_codec import decode_graph, read_document
from sova.application.portability import assess_portability
from sova.application.plan_rehearsal import SCENARIOS, rehearse_plan
from sova.domain.contracts import ContractError
from sova.adapters.kubernetes.inventory import snapshot_graph
from sova.application.examples import example_graph
from sova.adapters.kubernetes.https import KubernetesHTTPS, private_text
from sova.adapters.kubernetes.registration import decode_registration
from sova.adapters.registration.graph_codec import json_document
from sova.application.kubernetes_discovery import KubernetesDiscovery
from sova.adapters.kubernetes.posture import posture_projection


def _local_image_index(path):
    from sova.application.platform_artifact_fit import MAX_INDEX_BYTES

    index_path = Path(path)
    if index_path.is_symlink() or not index_path.is_file():
        raise ContractError("A regular local image index file is required")
    with index_path.open("rb") as index:
        return index.read(MAX_INDEX_BYTES + 1)


def _add_workspace_reviews(parser):
    parser.add_argument("--replication", help="Attach CDC and write-pause assumptions")
    parser.add_argument("--replication-contract", help="Apply the service contract to the estimate")
    parser.add_argument("--replication-tenant", help="Expected tenant of the service contract")
    parser.add_argument("--image-binding", help="Attach a placement-specific OCI platform binding")
    parser.add_argument("--image-index", help="Exact raw OCI index or Docker manifest list")


def _workspace_attachments(args, limit):
    from sova.domain.service_contracts import MAX_CONTRACT_BYTES

    attachments = {
        name: read_document(path, limit=limit)
        for name in ("observation", "quotation", "intake", "capacity", "replication", "image_binding")
        if (path := getattr(args, name))
    }
    if args.replication_contract:
        attachments["replication_contract"] = read_document(args.replication_contract, limit=MAX_CONTRACT_BYTES)
    if args.replication_tenant:
        attachments["replication_tenant"] = args.replication_tenant
    if args.image_index:
        attachments["image_index"] = _local_image_index(args.image_index)
    return attachments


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
    rehearsal = commands.add_parser(
        "plan-rehearse", help="Replay a frozen plan and hypothetical outcomes locally",
    )
    rehearsal.add_argument("plan", help="File with the plan's exact canonical text")
    rehearsal.add_argument("--expect-digest", required=True)
    rehearsal.add_argument("--scenario", choices=SCENARIOS, default="success")
    forecast = commands.add_parser(
        "platform-forecast",
        help="Compare expected resource placements and dependency paths from a local scenario",
    )
    forecast.add_argument("scenario")
    forecast.add_argument("--format", choices=("json", "html"), default="json")
    review = commands.add_parser(
        "platform-review", help="Compare a forecast with a supplied local resource snapshot",
    )
    review.add_argument("scenario")
    review.add_argument("readback")
    review.add_argument("--candidate", required=True)
    review.add_argument("--expect-digest", required=True)
    review.add_argument("--format", choices=("json", "html"), default="json")
    workspace = commands.add_parser(
        "platform-workspace", help="Export an offline placement and handoff workspace for the console",
    )
    workspace.add_argument("scenario")
    workspace.add_argument("--readback")
    workspace.add_argument("--observation")
    workspace.add_argument("--quotation")
    workspace.add_argument("--intake")
    workspace.add_argument("--capacity")
    _add_workspace_reviews(workspace)
    workspace.add_argument("--as-of", help="Explicit evaluation time for archival or synthetic evidence")
    capture = commands.add_parser(
        "platform-capture", help="Bind local environment exports and assemble a readback",
    )
    capture.add_argument("scenario")
    capture.add_argument("fragments", nargs="+")
    capture.add_argument("--candidate", required=True)
    capture.add_argument("--expect-digest", required=True)
    capture.add_argument("--as-of", help="Explicit evaluation time for archival or synthetic inputs")
    capture.add_argument("--max-age-seconds", type=int, default=300)
    capture.add_argument("--format", choices=("report", "readback", "workspace"), default="report")
    capture.add_argument("--observation", help="Attach an HTTP observation comparison to workspace output")
    capture.add_argument("--quotation", help="Attach priced estimates to workspace output")
    capture.add_argument("--intake", help="Attach scoped acceptance requirements to workspace output")
    capture.add_argument("--capacity", help="Attach source and target overlap capacity assumptions")
    _add_workspace_reviews(capture)
    search = commands.add_parser(
        "platform-search", help="Search bounded placement choices using a local path catalog",
    )
    search.add_argument("scenario")
    search.add_argument("search")
    search.add_argument("--expect-digest", required=True)
    search.add_argument("--budget", type=int, default=128)
    search.add_argument("--keep", type=int, default=12)
    search.add_argument("--select", help="Export a forecast with one explicitly selected result")
    telemetry = commands.add_parser(
        "platform-observe", help="Compare local HTTP samples from a selected placement's environments",
    )
    telemetry.add_argument("scenario")
    telemetry.add_argument("observation")
    telemetry.add_argument("--expect-digest", required=True)
    telemetry.add_argument("--as-of", help="Explicit evaluation time for archival or synthetic inputs")
    pricing = commands.add_parser(
        "platform-price", help="Evaluate local source-backed cost ranges for comparable placements",
    )
    pricing.add_argument("scenario")
    pricing.add_argument("quotation")
    pricing.add_argument("--expect-digest", required=True)
    pricing.add_argument("--as-of", help="Explicit evaluation time for archival or synthetic inputs")
    capacity = commands.add_parser(
        "platform-capacity", help="Estimate capacity for parallel source and target operation and recovery",
    )
    capacity.add_argument("scenario")
    capacity.add_argument("assumptions")
    capacity.add_argument("--expect-digest", required=True)
    replication = commands.add_parser(
        "platform-replication-budget", help="Estimate CDC catch-up and bounded write pause from a fixed local placement",
    )
    replication.add_argument("scenario")
    replication.add_argument("assumptions")
    replication.add_argument("--expect-digest", required=True)
    replication.add_argument("--service-contract", help="Apply the fixed application's write-pause limit")
    replication.add_argument("--tenant", help="Expected tenant of the service contract")
    images = commands.add_parser(
        "platform-image-fit", help="Match digest-pinned OCI image descriptors against a placement's runtime requirements",
    )
    images.add_argument("scenario")
    images.add_argument("binding")
    images.add_argument("index")
    images.add_argument("--expect-digest", required=True)
    intake = commands.add_parser(
        "platform-intake", help="Prepare six-area evidence requirements for bound workload units",
    )
    intake.add_argument("scenario")
    intake.add_argument("binding")
    intake.add_argument("--expect-digest", required=True)
    intake.add_argument("--as-of", help="Explicit evaluation time for archival or synthetic inputs")
    kube_readiness = commands.add_parser(
        "platform-k8s-readiness", help="Inspect a bounded Kubernetes controller snapshot without cluster access",
    )
    kube_readiness.add_argument("binding")
    kube_readiness.add_argument("snapshot")
    kube_readiness.add_argument("--as-of", help="Explicit evaluation time for archival or synthetic inputs")
    kube_readiness.add_argument("--max-age-seconds", type=int, default=300)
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
    args = parser.parse_args(argv)
    try:
        now = datetime.now(timezone.utc)
        if args.command == "platform-k8s-readiness":
            from sova.adapters.kubernetes.readiness_snapshot import MAX_SNAPSHOT_BYTES, inspect_readiness

            result = inspect_readiness(
                read_document(args.binding, limit=MAX_SNAPSHOT_BYTES),
                read_document(args.snapshot, limit=MAX_SNAPSHOT_BYTES),
                now=datetime.fromisoformat(args.as_of) if args.as_of else now,
                max_age_seconds=args.max_age_seconds,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "platform-intake":
            from sova.application.platform_forecast import MAX_FORECAST_BYTES
            from sova.application.platform_intake import build_placement_intake

            result = build_placement_intake(
                read_document(args.scenario, limit=MAX_FORECAST_BYTES),
                read_document(args.binding, limit=MAX_FORECAST_BYTES),
                expect_digest=args.expect_digest,
                now=datetime.fromisoformat(args.as_of) if args.as_of else now,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "platform-image-fit":
            from sova.application.platform_artifact_fit import assess_image_fit
            from sova.application.platform_forecast import MAX_FORECAST_BYTES

            result = assess_image_fit(
                read_document(args.scenario, limit=MAX_FORECAST_BYTES),
                read_document(args.binding, limit=MAX_FORECAST_BYTES),
                _local_image_index(args.index),
                expect_digest=args.expect_digest,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "platform-replication-budget":
            from sova.application.platform_forecast import MAX_FORECAST_BYTES
            from sova.application.platform_replication_budget import compare_replication_budget
            from sova.domain.service_contracts import MAX_CONTRACT_BYTES

            result = compare_replication_budget(
                read_document(args.scenario, limit=MAX_FORECAST_BYTES),
                read_document(args.assumptions, limit=MAX_FORECAST_BYTES),
                expect_digest=args.expect_digest,
                contract_document=read_document(args.service_contract, limit=MAX_CONTRACT_BYTES)
                if args.service_contract else None,
                expected_tenant=args.tenant,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "platform-capacity":
            from sova.application.platform_capacity import compare_transition_capacity
            from sova.application.platform_forecast import MAX_FORECAST_BYTES

            result = compare_transition_capacity(
                read_document(args.scenario, limit=MAX_FORECAST_BYTES),
                read_document(args.assumptions, limit=MAX_FORECAST_BYTES),
                expect_digest=args.expect_digest,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "platform-price":
            from sova.application.platform_forecast import MAX_FORECAST_BYTES
            from sova.application.platform_pricing import compare_placement_prices

            result = compare_placement_prices(
                read_document(args.scenario, limit=MAX_FORECAST_BYTES),
                read_document(args.quotation, limit=MAX_FORECAST_BYTES),
                expect_digest=args.expect_digest,
                now=datetime.fromisoformat(args.as_of) if args.as_of else now,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "platform-observe":
            from sova.application.platform_forecast import MAX_FORECAST_BYTES
            from sova.application.platform_observability import compare_placement_observations

            result = compare_placement_observations(
                read_document(args.scenario, limit=MAX_FORECAST_BYTES),
                read_document(args.observation, limit=MAX_FORECAST_BYTES),
                expect_digest=args.expect_digest,
                now=datetime.fromisoformat(args.as_of) if args.as_of else now,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "platform-search":
            from sova.application.platform_forecast import MAX_FORECAST_BYTES
            from sova.application.platform_search import add_search_candidate, search_placements

            scenario = read_document(args.scenario, limit=MAX_FORECAST_BYTES)
            result = search_placements(
                scenario,
                read_document(args.search, limit=MAX_FORECAST_BYTES),
                expect_digest=args.expect_digest, budget=args.budget, keep=args.keep,
            )
            if args.select:
                result = add_search_candidate(scenario, result, args.select)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "platform-capture":
            from sova.application.platform_capture import assemble_capture
            from sova.application.platform_forecast import MAX_FORECAST_BYTES

            if len(args.fragments) > 16:
                raise ContractError("Too many capture fragments")
            if args.format != "workspace" and any((
                args.observation, args.quotation, args.intake, args.capacity, args.replication,
                args.replication_contract, args.replication_tenant, args.image_binding, args.image_index,
            )):
                raise ContractError("Attached evidence requires workspace output")
            scenario = read_document(args.scenario, limit=MAX_FORECAST_BYTES)
            observed_now = datetime.fromisoformat(args.as_of) if args.as_of else now
            result = assemble_capture(
                scenario,
                [read_document(path, limit=MAX_FORECAST_BYTES) for path in args.fragments],
                candidate_id=args.candidate, expect_digest=args.expect_digest,
                reviewed_at=observed_now,
                max_age_seconds=args.max_age_seconds,
            )
            if args.format == "readback":
                result = result["readback"]
            elif args.format == "workspace":
                from sova.application.platform_workspace import build_workspace

                workspace = build_workspace(
                    scenario, readback=result["readback"], observed_now=observed_now,
                    **_workspace_attachments(args, MAX_FORECAST_BYTES),
                )
                workspace["capture"] = {
                    "candidate_id": args.candidate,
                    "readback_digest": result["review"]["readback_digest"],
                    **{
                        key: result[key] for key in (
                            "reviewed_at", "max_age_seconds", "missing_environments", "captures",
                        )
                    },
                }
                result = workspace
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "platform-workspace":
            from sova.application.platform_forecast import MAX_FORECAST_BYTES
            from sova.application.platform_workspace import build_workspace

            scenario = read_document(args.scenario, limit=MAX_FORECAST_BYTES)
            readback = (
                read_document(args.readback, limit=MAX_FORECAST_BYTES) if args.readback else None
            )
            observed_now = datetime.fromisoformat(args.as_of) if args.as_of else now
            print(json.dumps(build_workspace(
                scenario, readback=readback, observed_now=observed_now,
                **_workspace_attachments(args, MAX_FORECAST_BYTES),
            ),
                             ensure_ascii=False, separators=(",", ":")))
            return 0
        if args.command in ("platform-forecast", "platform-review"):
            from sova.application.platform_forecast import MAX_FORECAST_BYTES, forecast_platform

            scenario = read_document(args.scenario, limit=MAX_FORECAST_BYTES)
            if args.command == "platform-review":
                from sova.application.platform_forecast_review import review_forecast

                result = review_forecast(
                    scenario,
                    read_document(args.readback, limit=MAX_FORECAST_BYTES),
                    candidate_id=args.candidate,
                    expect_digest=args.expect_digest,
                )
            else:
                result = forecast_platform(scenario)
            if args.format == "html":
                from sova.interfaces.platform_report import render_forecast, render_review

                formatter = render_review if args.command == "platform-review" else render_forecast
                print(formatter(result))
            else:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command in ("plan-explain", "plan-rehearse"):
            from sova.application.plan_explanation import (
                MAX_PLAN_BYTES,
                explain_plan,
                load_canonical_plan,
            )
            path = Path(args.plan)
            if path.is_symlink() or not path.is_file():
                raise ContractError("A regular local plan file is required")
            with path.open("rb") as stream:
                raw = stream.read(MAX_PLAN_BYTES + 2)
            if len(raw) > MAX_PLAN_BYTES + 1:
                raise ContractError("Plan size limit exceeded")
            revision = load_canonical_plan(raw.decode("utf-8"),
                                           expect_digest=args.expect_digest)
            try:
                if args.command == "plan-rehearse":
                    result = rehearse_plan(revision, scenario=args.scenario)
                else:
                    result = explain_plan(revision)
            except (KeyError, TypeError, IndexError) as exc:
                raise ContractError("Invalid compiled plan structure") from exc
            print(json.dumps(result, ensure_ascii=False, indent=2))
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
