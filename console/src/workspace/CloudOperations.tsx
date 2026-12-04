import type { Frame, Provider } from "./DirectCloudPanel";

type Status = "normal" | "watch" | "incident" | "unknown";
type Outcome = "ok" | "http_error" | "unreachable" | "identity_mismatch";
type Event = {
  provider: Provider;
  kind: "opened" | "recovered";
  at: string;
  outcome: Outcome;
};
type BillingRow = {
  source: "aws_cost_explorer" | "gcp_bigquery_export";
  status: "provisional" | "reported" | "unavailable";
  amount: string | null;
  currency: "USD" | null;
  reason: string | null;
};
export type PeriodicFrame = Frame & {
  providers?: Record<
    Provider,
    { status: Status; outcome: Outcome; latency_ms: number }
  >;
  events?: Event[];
};
export type BillingFrame = Frame & {
  start?: string;
  end_exclusive?: string;
  providers?: Record<Provider, BillingRow>;
};

const providers: Provider[] = ["aws", "gcp"];
const statusLabels: Record<Status, string> = {
  normal: "정상",
  watch: "이상 관찰 중",
  incident: "장애 경보",
  unknown: "수집 중단 · 상태 미확인",
};
const outcomes: Record<Outcome, string> = {
  ok: "응답 확인",
  http_error: "HTTP 오류",
  unreachable: "연결 실패",
  identity_mismatch: "응답 신원 불일치",
};
const billingReasons: Record<string, string> = {
  allocation_tag_not_active: "AWS 비용 귀속 태그 비활성",
  billing_data_unavailable: "비용 데이터 미수신",
  billing_interval_incomplete: "청구 기간 일부 누락",
  estimated_zero_not_verified: "귀속되지 않은 잠정 0원",
  billing_query_unavailable: "AWS 청구 조회 미확인",
  no_visible_export_dataset:
    "이 프로젝트에 조회 가능한 BigQuery 데이터세트 없음",
  export_binding_required: "GCP 청구 내보내기 테이블 연결 필요",
  export_visibility_unavailable: "GCP 내보내기 조회 미확인",
  export_no_matching_rows: "해당 실행의 비용 데이터 미수신",
  export_currency_or_scope_unverified: "청구 통화 또는 자료 범위 미확인",
};
const date = (value?: string) =>
  value ? new Date(value).toLocaleString("ko-KR") : "미확인";
const known = (table: object, value: unknown) =>
  typeof value === "string" && Object.hasOwn(table, value);

export function checkPeriodic(frame: PeriodicFrame): boolean {
  if (frame.state === "unavailable") return true;
  const rows = frame.providers;
  return (
    !!rows &&
    providers.every((provider) => {
      const row = rows[provider];
      return (
        !!row &&
        known(statusLabels, row.status) &&
        known(outcomes, row.outcome) &&
        Number.isFinite(row.latency_ms) &&
        row.latency_ms >= 0
      );
    }) &&
    Array.isArray(frame.events) &&
    frame.events.length <= 32 &&
    frame.events.every(
      (e) =>
        providers.includes(e.provider) &&
        ["opened", "recovered"].includes(e.kind) &&
        Number.isFinite(Date.parse(e.at)) &&
        known(outcomes, e.outcome),
    )
  );
}

export function checkBilling(frame: BillingFrame): boolean {
  if (frame.state === "unavailable") return true;
  const rows = frame.providers;
  return (
    !!rows &&
    typeof frame.start === "string" &&
    typeof frame.end_exclusive === "string" &&
    /^\d{4}-\d{2}-\d{2}$/.test(frame.start) &&
    /^\d{4}-\d{2}-\d{2}$/.test(frame.end_exclusive) &&
    frame.start < frame.end_exclusive &&
    providers.every((provider) => {
      const row = rows[provider];
      return (
        !!row &&
        row.source ===
          (provider === "aws" ? "aws_cost_explorer" : "gcp_bigquery_export") &&
        (row.status === "unavailable"
          ? row.amount === null &&
            row.currency === null &&
            known(billingReasons, row.reason)
          : (row.status === "provisional" ||
              (provider === "aws" && row.status === "reported")) &&
            row.reason === null &&
            row.currency === "USD" &&
            typeof row.amount === "string" &&
            /^-?\d{1,19}(\.\d{1,18})?$/.test(row.amount) &&
            (row.status !== "provisional" || Number(row.amount) !== 0))
      );
    })
  );
}

export function CloudOperations({
  periodic,
  billing,
  labels,
  tick,
}: {
  periodic?: PeriodicFrame;
  billing?: BillingFrame;
  labels: Record<Provider, string>;
  tick: number;
}) {
  const periodicFresh =
    periodic?.state === "fresh" &&
    tick < Date.parse(periodic.valid_until || "");
  const billingFresh =
    billing?.state === "fresh" && tick < Date.parse(billing.valid_until || "");
  return (
    <>
      {periodic && (
        <section aria-label="주기 관측과 경보">
          <h3>주기 관측과 경보</h3>
          {periodic.observed_at && (
            <p>마지막 수집 {date(periodic.observed_at)}</p>
          )}
          <table className="workspace-observations-table">
            <thead>
              <tr>
                <th>환경</th>
                <th>현재 상태</th>
                <th>최근 확인</th>
                <th>응답 시간</th>
              </tr>
            </thead>
            <tbody>
              {providers.map((provider) => {
                const sample = periodic.providers?.[provider];
                const label =
                  periodicFresh && sample
                    ? statusLabels[sample.status]
                    : periodic.state === "unavailable"
                      ? "관측 미확인"
                      : statusLabels.unknown;
                return (
                  <tr key={provider}>
                    <td>{labels[provider]}</td>
                    <td>{label}</td>
                    <td>
                      {sample && periodicFresh
                        ? outcomes[sample.outcome]
                        : "미확인"}
                    </td>
                    <td>
                      {periodicFresh &&
                      sample &&
                      (sample.outcome === "ok" ||
                        sample.outcome === "http_error")
                        ? `${sample.latency_ms.toFixed(1)} ms`
                        : "미확인"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!!periodic.events?.length && (
            <ol aria-label="장애·복구 이력">
              {periodic.events
                .slice(-6)
                .reverse()
                .map((event) => (
                  <li key={event.provider + event.kind + event.at}>
                    {date(event.at)} · {labels[event.provider]} ·{" "}
                    {event.kind === "opened" ? "장애 경보" : "복구 확인"}
                  </li>
                ))}
            </ol>
          )}
        </section>
      )}
      {billing && (
        <section aria-label="시험 비용 귀속">
          <h3>시험 비용 귀속</h3>
          {billing.start && (
            <p>
              사용 기간 {billing.start} ~ {billing.end_exclusive} (종료일 제외,
              UTC)
              {!billingFresh && " · 과거 조회"}
            </p>
          )}
          <table className="workspace-observations-table">
            <thead>
              <tr>
                <th>환경</th>
                <th>귀속 금액</th>
                <th>확인 상태</th>
              </tr>
            </thead>
            <tbody>
              {providers.map((provider) => {
                const row = billing.providers?.[provider];
                return (
                  <tr key={provider}>
                    <td>{labels[provider]}</td>
                    <td>
                      {row?.amount == null
                        ? "미확인"
                        : `${row.currency} ${row.amount}`}
                    </td>
                    <td>
                      {row?.reason
                        ? billingReasons[row.reason]
                        : row?.status === "provisional"
                          ? "공급자 잠정 비용"
                          : row?.status === "reported"
                            ? "공급자 보고 비용"
                            : "미확인"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      )}
    </>
  );
}
