import { describe, expect, it } from "vitest";
import { checkIndependence } from "./PlanIndependence";

const digest = "a".repeat(64);
const observation = {
  plan_id: "plan",
  plan_digest: digest,
  authorizes_execution: false,
  state: "observed",
  observed_at: "2026-12-12T01:00:00Z",
  valid_until: "2026-12-12T01:00:15Z",
  levels: {
    COMPUTE_INDEPENDENT: "PASS",
    DATA_IDENTITY_INDEPENDENT: "PASS",
    RESTART_VERIFIED: "PASS",
    OPERATIONS_VERIFIED: "PASS",
    PROVIDER_EXIT_VERIFIED: "PASS",
    PLATFORM_EXIT_VERIFIED: "FAIL",
  },
  identity: {
    status: "SOURCE_IDENTITY_INDEPENDENT",
    old_issuer_rejected_after_end: "pass",
    bridge_and_dual_issuer_retired: "NOT_REQUIRED",
  },
  residual_dependencies: ["customer-identity"],
  source_retirement_reviewable: true,
};

describe("plan independence observations", () => {
  it("shows provider and platform decisions independently", () => {
    expect(checkIndependence(observation, "plan", digest)).toEqual(observation);
  });

  it.each([
    { plan_digest: "b".repeat(64) },
    { authorizes_execution: true },
    { valid_until: "2026-12-12T01:01:00Z" },
    { levels: { COMPUTE_INDEPENDENT: "PASS" } },
    { state: "held" },
    {
      identity: {
        ...observation.identity,
        old_issuer_rejected_after_end: "unknown",
      },
    },
  ])(
    "rejects evidence or a retirement result outside its current scope: %j",
    (change) => {
      expect(() =>
        checkIndependence({ ...observation, ...change }, "plan", digest),
      ).toThrow();
    },
  );
});
