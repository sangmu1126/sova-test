import { describe, expect, it } from "vitest";
import { checkProtection } from "./PlanProtection";

const frame = () => ({
  plan_id: "plan",
  plan_digest: "a".repeat(64),
  policy_digest: "b".repeat(64),
  authorizes_execution: false,
  state: "blocked",
  evaluated_at: "2026-12-05T00:00:00Z",
  valid_until: "2026-12-05T00:05:00Z",
  checks: Array.from({ length: 7 }, (_, index) => ({
    requirement_id: `check-${index}`,
    required: true,
    source: "satisfied",
    target: index === 0 ? "unknown" : "satisfied",
    comparison: index === 0 ? "unverified" : "maintained",
  })),
});

describe("protected cutover read model", () => {
  it("shows a missing destination fact without authorizing execution", () => {
    expect(checkProtection(frame(), "plan", "a".repeat(64)).state).toBe(
      "blocked",
    );
  });

  it("renders an expired plan without carrying forward its evidence snapshot", () => {
    const data = { ...frame(), state: "expired", checks: undefined };
    expect(checkProtection(data, "plan", "a".repeat(64)).state).toBe("expired");
  });

  it.each([
    { state: "satisfied" },
    { authorizes_execution: true },
    { plan_digest: "c".repeat(64) },
    { valid_until: "2026-12-04T00:00:00Z" },
  ])("rejects mismatched response %j", (override) => {
    expect(() =>
      checkProtection({ ...frame(), ...override }, "plan", "a".repeat(64)),
    ).toThrow();
  });
});
