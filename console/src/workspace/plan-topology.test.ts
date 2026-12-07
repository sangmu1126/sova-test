import { expect, it } from "vitest";
import { checkedPlanTopology, drawPlanTopology } from "./PlanTopology";

const at = Date.parse("2026-12-08T00:00:00Z");
const date = (ms: number) => new Date(at + ms).toISOString();
const id = "plan-a";
const digest = "c".repeat(64);
const plan = {
  plan_id: id,
  plan_digest: digest,
  authorizes_execution: false,
  state: "current",
  snapshot_origin: "kubernetes_api",
  snapshot_sha256: "a".repeat(64),
  source_environment_id: "aws",
  target_environment_id: "onprem",
  observed_at: date(0),
  valid_until: date(10000),
  nodes: [
    {
      id: "service",
      name: "Service",
      kind: "service",
      backend: "http",
      environment_id: "aws",
      resource_id: "service",
      selected: true,
      security_hold: false,
      health: null,
    },
    {
      id: "storage",
      name: "Storage",
      kind: "storage",
      backend: "s3",
      environment_id: "aws",
      resource_id: "storage",
      selected: false,
      security_hold: true,
      health: null,
    },
  ],
  relations: [
    { source: "service", target: "storage", kind: "uses", required: true },
  ],
};

it("displays a scoped hold and potential dependency impact without asserting traffic or isolation", () => {
  const view = drawPlanTopology(checkedPlanTopology(plan, id, digest)!, at);
  expect(view.nodes[0]).toMatchObject({ health: "unknown", potential: true });
  expect(view.nodes[1]).toMatchObject({
    health: "impacted",
    statusLabel: "보안 보류",
  });
  expect(view.edges[0]).toMatchObject({ state: "idle", label: "사용 · 필수" });
  const expired = drawPlanTopology(
    checkedPlanTopology(plan, id, digest)!,
    at + 10000,
  );
  expect(expired.nodes.map((node) => node.health)).toEqual([
    "unknown",
    "unknown",
  ]);
  expect(
    expired.nodes.every((node) => !node.potential && !node.statusLabel),
  ).toBe(true);
});

it("rejects authority claims, plan mismatch and unregistered endpoints", () => {
  expect(() =>
    checkedPlanTopology({ ...plan, authorizes_execution: true }, id, digest),
  ).toThrow();
  expect(() => checkedPlanTopology(plan, "other-plan", digest)).toThrow();
  expect(() =>
    checkedPlanTopology(
      { ...plan, relations: [{ ...plan.relations[0], target: "unknown" }] },
      id,
      digest,
    ),
  ).toThrow();
});
