import { describe, expect, it } from "vitest";
import { checkedObservations } from "./OperationalPanel";
const make = () => ({
  version: 1,
  tenant_id: "t",
  application_id: "a",
  observational_only: true,
  authorizes_execution: false,
  health: {
    state: "fresh",
    observed_at: "2026-11-20T00:00:00Z",
    valid_until: "2026-11-20T00:05:00Z",
    record_sha256: "a".repeat(64),
    samples: [
      {
        side: "source",
        status: 200,
        duration_ms: 20,
        verified_application_https: true,
      },
    ],
  },
  cost: { state: "unavailable", available: false, amount: null },
});
describe("operational measurements never authorize execution", () => {
  it("keeps unknown billing distinct from zero", () =>
    expect(checkedObservations(make(), "t", "a").cost.amount).toBeNull());
  it.each([
    "tenant_id",
    "application_id",
    "authorizes_execution",
    "observational_only",
  ])("rejects mismatched %s", (key) => {
    const row = make();
    Object.assign(row, { [key]: "other" });
    expect(() => checkedObservations(row, "t", "a")).toThrow();
  });
  it("refuses an estimated zero", () => {
    const row = make();
    Object.assign(row.cost, {
      available: true,
      amount: "0",
      currency: "USD",
      estimated: true,
    });
    expect(() => checkedObservations(row, "t", "a")).toThrow();
  });
  it("rejects invalid finite latency", () => {
    const row = make();
    row.health.samples[0].duration_ms = Infinity;
    expect(() => checkedObservations(row, "t", "a")).toThrow();
  });
});

describe("direct cloud observations", () => {
  it("rejects a cost source outside its known provider and preserves an unknown price", () => {
    const entry = {
      ...make(),
      cross_cloud: {
        monitoring: { state: "unavailable" },
        public_compute: { state: "unavailable" },
      },
    };
    expect(
      checkedObservations(entry, "t", "a").cross_cloud?.public_compute.state,
    ).toBe("unavailable");
    const foreign = {
      ...entry,
      cross_cloud: {
        ...entry.cross_cloud,
        public_compute: {
          state: "fresh",
          observed_at: "2026-12-04T01:00:00Z",
          valid_until: "2026-12-05T01:00:00Z",
          hours: 730,
          rates: [
            {
              provider: "aws",
              source_url: "https://wrong.invalid",
              hourly_usd: "0.026",
              compute_730h_usd: "18.980",
            },
          ],
        },
      },
    };
    expect(() => checkedObservations(foreign, "t", "a")).toThrow();
  });
});

it("validates recurring health and keeps absent cloud billing distinct from zero", () => {
  const observation = {
    ...make(),
    cross_cloud: {
      monitoring: { state: "unavailable" },
      public_compute: { state: "unavailable" },
      periodic: {
        state: "historical",
        observed_at: "2026-12-04T01:00:00Z",
        valid_until: "2026-12-04T01:00:15Z",
        providers: {
          aws: { status: "unknown", outcome: "http_error", latency_ms: 10 },
          gcp: { status: "unknown", outcome: "ok", latency_ms: 11 },
        },
        events: [],
      },
      billing: {
        state: "fresh",
        observed_at: "2026-12-04T01:00:00Z",
        valid_until: "2026-12-05T01:00:00Z",
        start: "2026-12-04",
        end_exclusive: "2026-12-05",
        providers: {
          aws: {
            source: "aws_cost_explorer",
            status: "unavailable",
            amount: null,
            currency: null,
            reason: "allocation_tag_not_active",
          },
          gcp: {
            source: "gcp_bigquery_export",
            status: "unavailable",
            amount: null,
            currency: null,
            reason: "no_visible_export_dataset",
          },
        },
      },
    },
  };
  expect(
    checkedObservations(observation, "t", "a").cross_cloud?.periodic?.state,
  ).toBe("historical");
  expect(
    checkedObservations(observation, "t", "a").cross_cloud?.billing?.providers
      ?.gcp.amount,
  ).toBeNull();
  const unverified = structuredClone(observation);
  Object.assign(unverified.cross_cloud.billing.providers.aws, {
    status: "provisional",
    amount: "0",
    currency: "USD",
    reason: null,
  });
  expect(() => checkedObservations(unverified, "t", "a")).toThrow();
});
