import { expect, it } from "vitest";
import { readiness } from "./readiness";

const now = Date.now();
const ids = [
  "migration",
  "governance",
  "destination",
  "ai_residency",
  "sandbox",
  "cost_observability",
];
function fixture() {
  const catalog = ids.map((id) => ({
    id,
    title: id,
    requirements: [
      { id: id + ":test", objective: "test contract", due_gate: 7 },
    ],
  }));
  return {
    status: "connected",
    catalog,
    observed_at: new Date(now).toISOString(),
    expires_at: new Date(now + 8000).toISOString(),
    report: {
      status: "assessment-only",
      program_digest: "a".repeat(64),
      execution_authorized: false,
      all_areas_verified: false,
      gate_accepted: false,
      gate: 7,
      carry_forward: [],
      areas: catalog.map((a) => ({
        ...a,
        fully_verified: false,
        requirements: a.requirements.map((r) => ({
          ...r,
          result: "unknown",
          evidence_id: null as string | null,
        })),
      })),
    },
  };
}
it("shows unavailable definitions without creating a verified report", () => {
  expect(
    readiness(
      { status: "unavailable", catalog: fixture().catalog, report: null },
      now,
    ).report,
  ).toBeNull();
});
it("accepts bound unknown obligations but never grants execution", () => {
  expect(readiness(fixture(), now).report?.execution_authorized).toBe(false);
});
it("expires the display when the underlying short-lived evidence expires", () => {
  expect(() => readiness(fixture(), now + 9000)).toThrow();
});
it("rejects missing areas and omitted report obligations", () => {
  const f = fixture();
  f.catalog.pop();
  expect(() => readiness(f, now)).toThrow();
  const omitted = fixture();
  omitted.report.areas[0].requirements = [];
  expect(() => readiness(omitted, now)).toThrow();
});
it("does not accept a pass without an evidence reference", () => {
  const f = fixture();
  f.report.areas[0].requirements[0].result = "pass";
  expect(() => readiness(f, now)).toThrow();
});
it("requires a current artifact digest from the registered verifier for native passes", () => {
  const f = {
    ...fixture(),
    evidence_boundary: "registered_program_signed_observations",
  };
  const req = f.report.areas[0].requirements[0];
  f.report.areas[0].fully_verified = true;
  Object.assign(f.catalog[0].requirements[0], { verifier: "http-readback-v1" });
  Object.assign(req, { result: "pass", evidence_id: "observation" });
  expect(() => readiness(f, now)).toThrow();
  const proof = {
    artifact_digest: "b".repeat(64),
    verifier: "http-readback-v1",
    observed_at: new Date(now - 1000).toISOString(),
    valid_until: new Date(now + 9000).toISOString(),
  };
  Object.assign(req, { proof });
  expect(() => readiness(f, now)).not.toThrow();
  Object.assign(req, { proof: { ...proof, verifier: "unknown-verifier" } });
  expect(() => readiness(f, now)).toThrow();
  Object.assign(req, {
    proof: { ...proof, valid_until: new Date(now + 5000).toISOString() },
  });
  expect(() => readiness(f, now)).toThrow();
});
it("rejects a changed gate or execution authority claim", () => {
  const f = fixture();
  f.report.areas[0].requirements[0].due_gate = 8;
  expect(() => readiness(f, now)).toThrow();
  expect(() =>
    readiness(
      {
        ...fixture(),
        report: { ...fixture().report, execution_authorized: true },
      },
      now,
    ),
  ).toThrow();
});
it("rejects an all-verified claim with missing evidence in an area", () => {
  const f = fixture();
  f.report.all_areas_verified = true;
  expect(() => readiness(f, now)).toThrow();
  f.report.all_areas_verified = false;
  f.report.areas[0].fully_verified = true;
  expect(() => readiness(f, now)).toThrow();
});

it("checks the due decision and keeps every later obligation for re-evaluation", () => {
  const f = fixture();
  f.report.gate_accepted = true;
  expect(() => readiness(f, now)).toThrow();
  f.report.gate = 6;
  expect(() => readiness(f, now)).toThrow();
  Object.assign(f.report, { carry_forward: ids.map((id) => id + ":test") });
  expect(readiness(f, now).report?.gate_accepted).toBe(true);
});

it("does not accept a native claim that an exemption already passed", () => {
  const f = {
    ...fixture(),
    evidence_boundary: "registered_program_signed_observations",
  };
  const row = f.report.areas[0];
  row.fully_verified = true;
  Object.assign(row.requirements[0], {
    result: "not_applicable",
    evidence_id: "named",
  });
  expect(() => readiness(f, now)).toThrow();
});

it("accepts a concentrated registered catalog and enforces the total bound", () => {
  const f = fixture();
  const checks = Array.from({ length: 251 }, (_, index) => ({
    id: "migration:test" + index,
    objective: "test contract",
    due_gate: 7,
  }));
  f.catalog[0].requirements = checks;
  f.report.areas[0].requirements = checks.map((req) => ({
    ...req,
    result: "unknown",
    evidence_id: null,
  }));
  expect(readiness(f, now).catalog[0].requirements).toHaveLength(251);
  f.catalog[0].requirements.push({
    id: "migration:overflow",
    objective: "over capacity",
    due_gate: 7,
  });
  expect(() => readiness(f, now)).toThrow();
});

it("shows only current measured client completions within the registered budgets", () => {
  const f = {
    ...fixture(),
    evidence_boundary: "registered_program_signed_observations",
  };
  const verifier = "resource-client-completion-budget-v1";
  const req = f.report.areas[0].requirements[0];
  f.report.areas[0].fully_verified = true;
  Object.assign(f.catalog[0].requirements[0], { verifier });
  const proof = {
    artifact_digest: "b".repeat(64),
    verifier,
    observed_at: new Date(now - 1000).toISOString(),
    valid_until: new Date(now + 9000).toISOString(),
  };
  Object.assign(req, { result: "pass", evidence_id: "client-receipts", proof });
  expect(() => readiness(f, now)).toThrow();
  const client_completion = {
    requests: 120,
    maximum_completion_ms: 8900,
    completion_budget_ms: 15000,
    write_admission_pause_ms: 3100,
    write_pause_budget_ms: 5000,
  };
  Object.assign(req, { proof: { ...proof, client_completion } });
  expect(() => readiness(f, now)).not.toThrow();
  Object.assign(req, {
    proof: {
      ...proof,
      client_completion: {
        ...client_completion,
        write_admission_pause_ms: 5001,
      },
    },
  });
  expect(() => readiness(f, now)).toThrow();
});

it("accepts a same-run result only with all evidence and both phase receipts", () => {
  const f = {
    ...fixture(),
    evidence_boundary: "registered_program_signed_observations",
  };
  const run = {
    run_id: "run-one",
    status: "verified",
    reason: null,
    phase_receipts: { cutover: "c".repeat(64), postcheck: "d".repeat(64) },
  };
  f.report.gate = 8;
  Object.assign(f.report, { run_verification: run });
  expect(() => readiness(f, now)).toThrow();
  Object.assign(f.report, {
    run_verification: {
      ...run,
      status: "incomplete",
      reason: "evidence_missing",
      phase_receipts: null,
    },
  });
  expect(readiness(f, now).report?.run_verification?.status).toBe("incomplete");

  for (const [index, area] of f.report.areas.entries()) {
    const req = area.requirements[0];
    const verifier =
      index === 0 ? "resource-client-completion-budget-v1" : "control-verifier";
    area.fully_verified = true;
    Object.assign(f.catalog[index].requirements[0], { verifier });
    Object.assign(req, {
      result: "pass",
      evidence_id: "record-" + index,
      proof: {
        artifact_digest: "b".repeat(64),
        verifier,
        observed_at: new Date(now - 1000).toISOString(),
        valid_until: new Date(now + 9000).toISOString(),
        ...(index === 0
          ? {
              client_completion: {
                requests: 120,
                maximum_completion_ms: 200,
                completion_budget_ms: 300,
                write_admission_pause_ms: 20,
                write_pause_budget_ms: 30,
              },
            }
          : {}),
      },
    });
  }
  Object.assign(f.report, {
    all_areas_verified: true,
    gate_accepted: true,
    run_verification: run,
  });
  expect(() => readiness(f, now)).toThrow();
  f.catalog[0].requirements[0].due_gate =
    f.report.areas[0].requirements[0].due_gate = 8;
  expect(readiness(f, now).report?.run_verification).toEqual(run);
  const fixtureBoundary = { ...f, evidence_boundary: "preview" };
  expect(() => readiness(fixtureBoundary, now)).toThrow();
  run.phase_receipts.postcheck = "not-a-receipt";
  expect(() => readiness(f, now)).toThrow();
});
