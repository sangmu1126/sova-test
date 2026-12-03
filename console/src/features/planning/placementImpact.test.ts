import { describe, expect, it } from "vitest";
import type { Candidate } from "./workspace";
import { placementImpact } from "./placementImpact";

function candidate(): Candidate {
  return {
    id: "hybrid",
    status: "NEEDS_EVIDENCE",
    cost: { total_minor: null },
    incompatible: [],
    unknown: [],
    areas: {},
    resources: ["edge", "api", "database", "ai", "worker", "auditor"].map(
      (id) => ({
        id,
        kind: id,
        offer_id: id,
        source_offer_id: id,
        environment: ["database", "ai"].includes(id) ? "local" : "cloud",
        source_environment: "cloud",
        backend: id,
      }),
    ),
    dependencies: [
      { from: "edge", to: "api", required: true },
      { from: "api", to: "database", required: true },
      { from: "worker", to: "ai", required: false },
      { from: "auditor", to: "worker", required: true },
      { from: "api", to: "edge", required: true },
    ].map((edge) => ({
      ...edge,
      id: `${edge.from}-${edge.to}`,
      support: "unknown",
      cross_environment: true,
      path_binding: "matched",
    })),
  };
}

describe("declarative impact without operational actions", () => {
  it("propagates required impact through cycles and stops the optional degradation at its caller", () => {
    const result = placementImpact(candidate(), {
      type: "environment",
      id: "local",
    });
    expect(Object.fromEntries(result!)).toEqual({
      edge: "REQUIRED_DEPENDENCY",
      api: "REQUIRED_DEPENDENCY",
      database: "DIRECT",
      ai: "DIRECT",
      worker: "OPTIONAL_DEPENDENCY",
      auditor: "NO_DECLARED_IMPACT",
    });
  });

  it("does not spread an isolated component's outage to unrelated paths", () => {
    const result = placementImpact(candidate(), {
      type: "resource",
      id: "worker",
    });
    expect(result?.get("auditor")).toBe("REQUIRED_DEPENDENCY");
    expect(result?.get("api")).toBe("NO_DECLARED_IMPACT");
  });

  it("does not infer required dependencies from older exports", () => {
    const legacy = candidate();
    delete legacy.dependencies[0].required;
    expect(
      placementImpact(legacy, { type: "environment", id: "local" }),
    ).toBeNull();
    expect(
      placementImpact(candidate(), { type: "resource", id: "unknown" }),
    ).toBeNull();
  });
});
