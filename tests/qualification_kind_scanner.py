"""Offline scanner-backed remediation in the existing run-owned kind fixture."""

from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import subprocess
import time

from qualification_kind_harbor import LiveHarborDeployment
from sova.adapters.sandbox.trivy_image import project_go_scan, verify_scratch_go_scan
from sova.domain.contracts import ContractError
from sova_security.domain.assessment import Component, ScannerProfile, Severity
from sova_security.domain.patch_reassessment import reassess_patch


def _sha(path):
    with path.open("rb") as value:
        return file_digest(value, "sha256").hexdigest()


class LiveScannedDeployment(LiveHarborDeployment):
    source_files = (*LiveHarborDeployment.source_files, "go.toolchain")

    def __init__(self, *, scanner, **options):
        self.scanner = Path(scanner).resolve(strict=True)
        super().__init__(harbor_assets=None, **options)

    def _require_clean_images(self):
        self.scan_root = self.assets / "trivy-current"
        self.pins = json.loads((self.scan_root / "pins.json").read_text())
        self.database = self.scan_root / "cache/db/trivy.db"
        if _sha(self.scanner) != self.pins["scanner"] or _sha(self.database) != self.pins["database_content"]:
            raise ContractError("The offline scanner or vulnerability database differs from its pinned bytes")
        self.versions = {}
        for side in ("current", "candidate"):
            folder = self.assets / side
            version = (folder / "go.toolchain").read_text().strip()
            info = (folder / "buildinfo.txt").read_text().splitlines()[0]
            if info.split()[-1] != "go" + version.removeprefix("v"):
                raise ContractError("The built binary differs from the declared toolchain")
            self.versions[side] = version
        self.reports = {side: self.scan_root / f"{side}.json" for side in ("current", "candidate")}
        for side, report in self.reports.items():
            if _sha(report) != self.pins[side]:
                raise ContractError("The rehearsal scan differs from its pin")
        reviews = {side: verify_scratch_go_scan(**self.scan_arguments(side, report))
                   for side, report in self.reports.items()}
        if (reviews["current"]["counts"]["HIGH"] < 1 or reviews["candidate"]["result"] != "pass"
                or reviews["current"]["scanner_version"] != reviews["candidate"]["scanner_version"]):
            raise ContractError("Expected an isolated baseline finding and a clean candidate")
        self.profile = ScannerProfile("local-offline-trivy", reviews["current"]["scanner_version"],
                                      self.pins["database_content"], True, False, False, tuple(Severity))
        return reviews

    def scan_arguments(self, side, report):
        return dict(image_layout=self.assets / (side + "-layout"), architecture="arm64",
                    manifest_digest="sha256:" + (self.old_digest if side == "current" else self.new_digest),
                    report=report.read_bytes(), report_digest=_sha(report),
                    database_metadata=(self.scan_root / "db-metadata.json").read_bytes(),
                    database_digest=self.pins["database"], binary="server", go_version=self.versions[side],
                    now=self.clock() + timedelta(seconds=1))

    def load_rehearsal(self, _unused):
        if _sha(self.assets / "current/status-label.txt") != _sha(self.assets / "candidate/status-label.txt"):
            raise ContractError("The security update must preserve the HTTP fixture")
        self.changed_path = "go.toolchain"
        self.before_patch_bytes = (self.assets / "current/go.toolchain").read_bytes()
        self.patch_bytes = (self.assets / "candidate/go.toolchain").read_bytes()
        self.tests_digest = sha256(Path(__file__).read_bytes()).hexdigest()
        self.egress_digest = sha256(b"offline scan, local image and loopback test only").hexdigest()
        self.runner_digest = self.verifier_digest = self.pins["scanner"]
        self.proof_digests = {phase: self.pins[side] for phase, side in (("before", "current"), ("after", "candidate"))}

    def scanner_input(self, inventory, side, report, earliest):
        arguments = self.scan_arguments(side, report)
        body = json.loads(arguments["report"])
        at = datetime.fromisoformat(body["CreatedAt"])
        if at < earliest:
            raise ContractError("The scanner evidence predates qualification")
        inventory = replace(
            inventory,
            observed_at=at,
            sbom_digest=sha256((self.assets / side / "buildinfo.txt").read_bytes()).hexdigest(),
            collector_id="local-go-buildinfo",
            components=(Component("go-stdlib", "stdlib", self.versions[side], "go"),),
        )
        scan = project_go_scan(inventory=inventory, profile=self.profile,
                               database_content_sha256=_sha(self.database), **arguments)
        return inventory, scan

    def baseline(self, inputs, at):
        inventory, _, exposure, policy = inputs
        inventory, scan = self.scanner_input(inventory, "current", self.reports["current"], at - timedelta(minutes=10))
        exposure = replace(exposure, inventory_digest=inventory.fingerprint)
        return inventory, scan, exposure, replace(policy, accepted_scanner_profiles=(self.profile.fingerprint,))

    def refresh(self, side, name):
        report = self.scan_root / (name + ".json")
        invocation = subprocess.run(
            [str(self.scanner), "image", "--cache-dir", str(self.scan_root / "cache"), "--offline-scan",
             "--skip-db-update", "--skip-java-db-update", "--skip-version-check", "--disable-telemetry",
             "--scanners", "vuln", "--list-all-pkgs", "--ignorefile", "/dev/null",
             "--ignore-unfixed=false", "--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
             "--format", "json", "--input", str(self.assets / (side + "-layout")), "--output", str(report)],
            cwd=self.scan_root, env={key: value for key, value in os.environ.items() if not key.startswith("TRIVY_")},
            capture_output=True, timeout=45, check=False,
        )
        if invocation.returncode or _sha(self.database) != self.pins["database_content"]:
            raise ContractError("The fresh offline scan did not use the pinned database")
        return report

    def review_previous_image(self):
        return verify_scratch_go_scan(**self.scan_arguments("current", self.refresh("current", "restore-attempt")))

    def reassess(self, inputs, baseline, proposal, artifact, *, at, resource_revision):
        report = self.refresh("candidate", "after-rollout")
        inventory = replace(inputs[0], source_digest=artifact.source_digest, image_digest=artifact.image_digest,
                            configuration_digest=artifact.configuration_digest, resource_revision=resource_revision)
        inventory, scan = self.scanner_input(inventory, "candidate", report, at)
        exposure = replace(inputs[2], inventory_digest=inventory.fingerprint, resource_revision=resource_revision,
                           observed_at=inventory.observed_at)
        after = inventory, scan, exposure, inputs[3]
        pause = max(0, (scan.observed_at - self.clock()).total_seconds())
        time.sleep(pause)
        result, assessment = reassess_patch(proposal, artifact, baseline, before_inputs=inputs, after_inputs=after,
                                             expected_policy_digest=inputs[3].fingerprint, not_before=at, now=self.clock())
        return result, assessment, after
