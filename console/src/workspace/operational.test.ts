import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { DestinationCapabilities } from "./DestinationCapabilities";
import { checkedObservations } from "./OperationalPanel";
import { FocusBilling, type FocusBillingFrame } from "./FocusBilling";
import { OnPremCost } from "./OnPremCost";
import { CostComparison, checkCostComparison } from "./CostComparison";
import { checkWorkloadHealth, WorkloadHealth } from "./WorkloadHealth";
import { checkPrometheusSamples, PrometheusSamples } from "./PrometheusSamples";

it("projects registered Prometheus counters and hides them after expiry", () => {
  const at = Date.parse("2026-12-07T00:00:00Z");
  const valid = {
    source: "prometheus_sampled_http",
    authorizes_execution: false,
    observed_at: new Date(at).toISOString(),
    valid_until: new Date(at + 20000).toISOString(),
    workloads: [
      {
        environment_id: "aws",
        resource_id: "gateway",
        deployment_digest: "a".repeat(64),
        status: "observed",
        counts: [{ http_status: 200, sampled_count: 1 }],
        alerts: {
          evaluation: "observed",
          active: [
            { name: "SovaSampledHealthErrors", state: "firing" },
            { name: "SovaSampledAttachmentErrors", state: "pending" },
          ],
        },
      },
    ],
  };
  const data = checkPrometheusSamples(valid);
  expect(
    renderToStaticMarkup(createElement(PrometheusSamples, { data, tick: at })),
  ).toContain("200 · 1건");
  const afterExpiry = renderToStaticMarkup(
    createElement(PrometheusSamples, { data, tick: at + 20000 }),
  );
  expect(afterExpiry).toContain("유효 기간 만료");
  expect(afterExpiry).not.toContain("200 · 1건");
  expect(afterExpiry).not.toContain("HTTP 5xx 증가");
  expect(
    renderToStaticMarkup(createElement(PrometheusSamples, { data, tick: at })),
  ).toContain("상태 확인 HTTP 5xx 증가 · 발생");
  expect(
    renderToStaticMarkup(createElement(PrometheusSamples, { data, tick: at })),
  ).toContain("첨부 요청 HTTP 5xx 증가 · 확인 중");
  expect(() =>
    checkPrometheusSamples({
      ...valid,
      workloads: [...valid.workloads, ...valid.workloads],
    }),
  ).toThrow();
  expect(() =>
    checkPrometheusSamples({
      ...valid,
      workloads: [
        {
          ...valid.workloads[0],
          alerts: { ...valid.workloads[0].alerts, evaluation: "unverified" },
        },
      ],
    }),
  ).toThrow();
});

it("distinguishes observed workload events from unavailable HTTP traces and expired bindings", () => {
  const observedAt = Date.parse("2026-12-07T00:00:00Z");
  const timestamp = (BigInt(observedAt) * 1_000_000n).toString();
  const expiredAt = observedAt + 600_000;
  const row = {
    environment_id: "vm",
    resource_id: "deployment/consultation",
    deployment_digest: "a".repeat(64),
    valid_until: new Date(expiredAt).toISOString(),
    status: "observed",
    window_seconds: 300,
    truncated: false,
    events: [
      {
        timestamp_ns: timestamp,
        event: "sova.workload.degraded",
        trace_id: "1".repeat(32),
        span_id: "2".repeat(16),
        correlation: "trace_unavailable",
      },
    ],
  };
  const data = checkWorkloadHealth({
    authorizes_execution: false,
    workloads: [row],
  });
  const fresh = renderToStaticMarkup(
    createElement(WorkloadHealth, { data, tick: observedAt }),
  );
  expect(fresh).toContain("상태 저하");
  expect(fresh).toContain("HTTP 추적 미수신");
  expect(fresh).not.toContain("HTTP 추적 확인");
  const aged = renderToStaticMarkup(
    createElement(WorkloadHealth, { data, tick: observedAt + 301_000 }),
  );
  expect(aged).toContain("최근 이벤트 없음");
  expect(aged).not.toContain("상태 저하");
  const stale = renderToStaticMarkup(
    createElement(WorkloadHealth, { data, tick: expiredAt }),
  );
  expect(stale).toContain("등록 만료");
  expect(stale).not.toContain("상태 저하");
  for (const workloads of [
    [row, row],
    [{ ...row, status: "empty" }],
    [{ ...row, events: [{ ...row.events[0], trace_id: "0".repeat(32) }] }],
  ])
    expect(() =>
      checkWorkloadHealth({ authorizes_execution: false, workloads }),
    ).toThrow();
  expect(() =>
    checkWorkloadHealth({ authorizes_execution: true, workloads: [row] }),
  ).toThrow();
});

it("keeps estimates out of the cost comparison after expiry", () => {
  const data = {
    state: "fresh",
    kind: "estimated",
    authorizes_execution: false,
    source_environment_id: "aws",
    target_environment_id: "vm",
    valid_until: "2026-12-07T00:00:00Z",
    record_sha256: "a".repeat(64),
    currency: "USD",
    period_hours: "10",
    horizon_hours: "20",
    source_period_total: "30",
    target_period_total: "18",
    one_time_cost: "6",
    net_saving: "18.0",
    economically_beneficial: true,
  } as const;
  expect(() => checkCostComparison(data)).not.toThrow();
  expect(() =>
    checkCostComparison({ ...data, authorizes_execution: true }),
  ).toThrow();
  expect(() => checkCostComparison({ ...data, net_saving: "-18.0" })).toThrow();
  const expires = Date.parse(data.valid_until);
  const fresh = renderToStaticMarkup(
    createElement(CostComparison, { data, tick: expires - 1 }),
  );
  const stale = renderToStaticMarkup(
    createElement(CostComparison, { data, tick: expires }),
  );
  expect(fresh).toContain("18.0");
  expect(stale).toContain("유효기간이 지났습니다.");
  expect(stale).not.toContain("18.0");
  const candidate = {
    ...data,
    placement_review: {
      status: "candidate",
      reason: null,
      valid_until: new Date(expires - 1000).toISOString(),
      target_environment_id: "vm",
      run_id: "verified-run",
      authorizes_execution: false,
    },
  } as const;
  expect(() => checkCostComparison(candidate)).not.toThrow();
  expect(() =>
    checkCostComparison({
      ...candidate,
      placement_review: {
        ...candidate.placement_review,
        target_environment_id: "other-vm",
      },
    }),
  ).toThrow();
  expect(
    renderToStaticMarkup(
      createElement(CostComparison, { data: candidate, tick: expires - 2000 }),
    ),
  ).toContain("배치를 검토할 수 있습니다.");
  expect(
    renderToStaticMarkup(
      createElement(CostComparison, { data: candidate, tick: expires - 500 }),
    ),
  ).toContain("검토 후보의 근거가 만료됐습니다.");
});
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
  it("keeps on-prem costs separate from billed amounts and marks expiry", () => {
    const entry = {
      ...make(),
      onprem_tco: {
        state: "fresh",
        environment_id: "vm",
        kind: "estimated",
        currency: "USD",
        period_hours: "720",
        total: "21.23",
        depreciation: "12.0",
        electricity: "8.0",
        excluding_depreciation: "9.23",
        items: [
          "compute",
          "storage",
          "network",
          "backup",
          "operations",
          "shared",
        ].map((category, index) => ({
          category,
          amount: ["20", "0.25", "0.25", "0.25", "0.25", "0.23"][index],
        })),
        observed_at: "2026-11-20T00:00:00Z",
        valid_until: "2026-11-20T00:05:00Z",
        record_sha256: "b".repeat(64),
        comparison_authorized: false,
      },
    };
    const value = checkedObservations(entry, "t", "a");
    expect(value.cost.amount).toBeNull();
    const html = renderToStaticMarkup(
      createElement(OnPremCost, {
        data: value.onprem_tco!,
        tick: Date.parse("2026-11-20T00:05:01Z"),
      }),
    );
    expect(html).toContain("과거 기록");
    expect(html).toContain("감가상각 제외 운영비");
    expect(() =>
      checkedObservations(
        {
          ...entry,
          onprem_tco: { ...entry.onprem_tco, total: "0" },
        },
        "t",
        "a",
      ),
    ).toThrow();
    entry.onprem_tco.items[0].category = "storage";
    expect(() => checkedObservations(entry, "t", "a")).toThrow();
  });
});

it("shows only current scoped cloud bill amounts and keeps provider currencies separate", () => {
  const until = "2026-12-07T02:00:00Z";
  const billing: FocusBillingFrame = {
    source: "operator_pinned_focus_export",
    complete_invoice: false,
    comparison_authorized: false,
    authorizes_execution: false,
    sources: [
      {
        provider: "azure",
        environment_id: "azure-east",
        state: "observed",
        currency: "JPY",
        matched_rows: 6_002,
        billed_cost: "12.3456",
        effective_cost: "-2.00",
        file_sha256: "d".repeat(64),
        period_start: "2026-11-01",
        period_end_exclusive: "2026-12-01",
        charge_window: {
          start: "2026-11-19T13:00:00+00:00",
          end: "2026-11-19T14:00:00+00:00",
        },
        valid_until: until,
      },
      {
        provider: "gcp",
        environment_id: "gcp-asia",
        state: "unavailable",
        reason: "no_matching_charge_rows",
        period_start: "2026-11-01",
        period_end_exclusive: "2026-12-01",
        valid_until: until,
      },
    ],
  };
  const data = checkedObservations(
    { ...make(), focus_billing: billing },
    "t",
    "a",
  ).focus_billing!;
  const current = renderToStaticMarkup(
    createElement(FocusBilling, { data, tick: Date.parse(until) - 1 }),
  );
  expect(current).toContain("JPY 12.3456");
  expect(current).toContain("JPY -2.00");
  expect(current).toContain("6002개 항목");
  expect(current).toContain("2026-11-19 13:00:00–2026-11-19 14:00:00");
  expect(current).toContain("미확인");
  expect(current).toContain("등록 범위에 해당하는 청구 항목 없음");
  const expired = renderToStaticMarkup(
    createElement(FocusBilling, { data, tick: Date.parse(until) }),
  );
  expect(expired).not.toContain("12.3456");
  expect(expired).toContain("유효기간 만료");
  expect(() =>
    checkedObservations(
      { ...make(), focus_billing: { ...billing, complete_invoice: true } },
      "t",
      "a",
    ),
  ).toThrow();
  const invalidWindow = {
    ...billing,
    sources: [
      {
        ...billing.sources[0],
        charge_window: {
          start: "2026-11-19T13:00:00+00:00",
          end: "2026-12-02T00:00:00+00:00",
        },
      },
    ],
  };
  expect(() =>
    checkedObservations({ ...make(), focus_billing: invalidWindow }, "t", "a"),
  ).toThrow("실제 과금 기간");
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

it("renders a historical capability comparison without granting execution", () => {
  const observed = {
    current_value: "verified",
    sibling_denied: "verified",
    rotation_readback: "verified",
    old_version_denied: "unverified",
  };
  const record = {
    state: "fresh",
    scope: "synthetic_managed_secret",
    observed_at: "2026-12-04T09:00:00Z",
    valid_until: "2026-12-04T10:00:00Z",
    record_sha256: "f".repeat(64),
    authorizes_execution: false,
    cleanup_verified: false,
    providers: { aws: observed, gcp: observed },
  };
  const entry = { ...make(), destination_capabilities: record };
  const frame = checkedObservations(entry, "t", "a").destination_capabilities!;
  const page = renderToStaticMarkup(
    createElement(DestinationCapabilities, {
      data: frame,
      tick: Date.parse(record.valid_until),
    }),
  );
  expect(page).toContain("과거 시험 기록");
  expect(page).toContain("미검증");
  expect(page).toContain("임시 자원 정리 미확인");
  for (const invalid of [
    { ...record, authorizes_execution: true },
    { ...record, providers: { aws: observed } },
    {
      ...record,
      providers: {
        aws: observed,
        gcp: { ...observed, old_version_denied: "PASS" },
      },
    },
  ]) {
    expect(() =>
      checkedObservations(
        { ...entry, destination_capabilities: invalid },
        "t",
        "a",
      ),
    ).toThrow();
  }
});
