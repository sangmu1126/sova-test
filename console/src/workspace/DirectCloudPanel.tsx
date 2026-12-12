import {
  checkBilling,
  checkPeriodic,
  CloudOperations,
} from "./CloudOperations";
import type { BillingFrame, PeriodicFrame } from "./CloudOperations";

export type Provider = "aws" | "gcp";
type RateProvider = Provider | "azure";
type Phase = "before" | "after_cutover" | "after_failback";
export type Frame = {
  state: "fresh" | "historical" | "unavailable";
  observed_at?: string;
  valid_until?: string;
};
type Window = {
  provider: Provider;
  kind: "health" | "orders";
  phase: "baseline" | Phase;
  attempts: number;
  responses: number;
  http_5xx: number;
  transport_failures: number;
  response_p95_ms: number | null;
};
type Rate = {
  provider: RateProvider;
  region: string;
  machine: string;
  hourly_usd: string;
  compute_730h_usd: string;
  source_url: string;
  freshness?: Frame;
};
export type DirectCloud = {
  monitoring: Frame & {
    windows?: Window[];
    write_windows_ms?: { forward?: number; failback?: number };
  };
  public_compute: Frame & { hours?: number; rates?: Rate[] };
  periodic?: PeriodicFrame;
  billing?: BillingFrame;
};

const providers: Record<Provider, string> = {
  aws: "AWS EC2",
  gcp: "GCP Compute Engine",
};
const rateProviders: Record<RateProvider, string> = {
  ...providers,
  azure: "Azure VM",
};
const phases: Record<Phase, string> = {
  before: "이전 전",
  after_cutover: "이전 후",
  after_failback: "복귀 후",
};
const sources: Record<RateProvider, string> = {
  aws: "https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/price-changes.html",
  gcp: "https://cloud.google.com/products/compute/pricing/general-purpose#e2-shared-core-machine-types",
  azure:
    "https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices",
};
const rows = Object.keys(providers) as Provider[];
const validState = (frame?: Frame) =>
  frame &&
  ["fresh", "historical", "unavailable"].includes(frame.state) &&
  (frame.state === "unavailable" ||
    (Number.isFinite(Date.parse(frame.observed_at || "")) &&
      Date.parse(frame.valid_until || "") >
        Date.parse(frame.observed_at || "")));

export function checkDirectCloud(input: unknown): DirectCloud {
  const value = input as DirectCloud;
  if (!validState(value?.monitoring) || !validState(value?.public_compute))
    throw new Error("횡단 관측 상태를 확인하지 못했습니다.");
  const windows = value.monitoring.windows;
  if (
    value.monitoring.state !== "unavailable" &&
    (!Array.isArray(windows) ||
      windows.length > 8 ||
      windows.some(
        (w) =>
          !rows.includes(w.provider) ||
          !(w.kind === "health"
            ? w.phase === "baseline"
            : w.kind === "orders" && Object.hasOwn(phases, w.phase)) ||
          ![w.attempts, w.responses, w.http_5xx, w.transport_failures].every(
            (n) => Number.isInteger(n) && n >= 0 && n <= 64,
          ) ||
          w.attempts < 1 ||
          w.attempts !== w.responses + w.transport_failures ||
          w.http_5xx > w.responses ||
          (w.responses
            ? !Number.isFinite(w.response_p95_ms) || w.response_p95_ms! < 0
            : w.response_p95_ms !== null),
      ) ||
      Object.values(value.monitoring.write_windows_ms || {}).some(
        (n) => !Number.isFinite(n) || n < 0,
      ))
  )
    throw new Error("횡단 HTTP 표본을 확인하지 못했습니다.");
  const rates = value.public_compute.rates;
  if (
    value.public_compute.state !== "unavailable" &&
    (value.public_compute.hours !== 730 ||
      !Array.isArray(rates) ||
      rates.length < 1 ||
      rates.length > 3 ||
      new Set(rates.map((r) => r.provider)).size !== rates.length ||
      rates.some(
        (r) =>
          !Object.hasOwn(rateProviders, r.provider) ||
          r.source_url !== sources[r.provider] ||
          !/^\d+\.\d{1,12}$/.test(r.hourly_usd) ||
          Number(r.hourly_usd) <= 0 ||
          !/^\d+\.\d{1,12}$/.test(r.compute_730h_usd) ||
          (r.freshness !== undefined &&
            (!validState(r.freshness) ||
              r.freshness.state === "unavailable" ||
              Date.parse(r.freshness.valid_until!) -
                Date.parse(r.freshness.observed_at!) !==
                86_400_000)),
      ))
  )
    throw new Error("공개 VM 단가를 확인하지 못했습니다.");
  if (
    (value.periodic &&
      (!validState(value.periodic) || !checkPeriodic(value.periodic))) ||
    (value.billing &&
      (!validState(value.billing) || !checkBilling(value.billing)))
  )
    throw new Error("주기 관측·청구 귀속 기록을 확인하지 못했습니다.");
  return value;
}

const timestamp = (value?: string) =>
  value ? new Date(value).toLocaleString("ko-KR") : "미확인";
const state = (frame: Frame, tick: number) =>
  frame.state === "unavailable"
    ? "미확인"
    : frame.state === "historical" ||
        tick >= Date.parse(frame.valid_until || "")
      ? "과거 기록"
      : "최신 수집 기록";

export function DirectCloudPanel({
  data,
  tick,
}: {
  data: DirectCloud;
  tick: number;
}) {
  const { monitoring, public_compute: pricing } = data;
  const windows =
    monitoring.state === "unavailable" ? [] : monitoring.windows || [];
  const rates = pricing.state === "unavailable" ? [] : pricing.rates || [];
  const rateRows: RateProvider[] = rates.some(
    (rate) => rate.provider === "azure",
  )
    ? [...rows, "azure"]
    : rows;
  const observedRoutes = (Object.keys(phases) as Phase[]).map((phase) => ({
    phase,
    observed: windows.filter((w) => w.kind === "orders" && w.phase === phase),
  }));
  const pauses = monitoring.write_windows_ms || {};

  return (
    <section aria-label="클라우드 횡단 관측">
      <CloudOperations
        periodic={data.periodic}
        billing={data.billing}
        labels={providers}
        tick={tick}
      />
      <h3>AWS·GCP HTTP 관측 · {state(monitoring, tick)}</h3>
      <p>
        두 환경의 동일 앱 상태 URL을 호출한 OpenTelemetry 표본입니다. 지연에는
        Mac 시험 진입점에서 각 앱까지의 터널 왕복이 포함됩니다.
      </p>
      {monitoring.observed_at && (
        <p>수집 시각 {timestamp(monitoring.observed_at)}</p>
      )}
      <table className="workspace-observations-table">
        <thead>
          <tr>
            <th>환경</th>
            <th>요청 표본</th>
            <th>5xx·연결 실패율</th>
            <th>HTTP 응답 p95</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((provider) => {
            const sample = windows.find(
              (w) => w.kind === "health" && w.provider === provider,
            );
            return (
              <tr key={provider}>
                <td>{providers[provider]}</td>
                <td>{sample?.attempts ?? "미확인"}</td>
                <td>
                  {sample
                    ? `${(((sample.http_5xx + sample.transport_failures) / sample.attempts) * 100).toFixed(1)}%`
                    : "미확인"}
                </td>
                <td>
                  {sample?.response_p95_ms == null
                    ? "미확인"
                    : `${sample.response_p95_ms.toFixed(1)} ms`}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <h4>이전 전후 주문 요청 경로</h4>
      <ol aria-label="이전 전후 관측된 환경">
        {observedRoutes.map(({ phase, observed }) => (
          <li key={phase}>
            <strong>{phases[phase]}</strong>{" "}
            {observed.length
              ? observed
                  .map((w) => `${providers[w.provider]} (${w.attempts}회)`)
                  .join(", ")
              : "미확인"}
          </li>
        ))}
      </ol>
      {(pauses.forward != null || pauses.failback != null) && (
        <p>
          쓰기 중지 시작부터 경로 확인까지 · 이전{" "}
          {pauses.forward == null
            ? "미확인"
            : `${(pauses.forward / 1000).toFixed(2)}초`}{" "}
          · 복귀{" "}
          {pauses.failback == null
            ? "미확인"
            : `${(pauses.failback / 1000).toFixed(2)}초`}
        </p>
      )}
      <h3>서울 VM 공개 단가</h3>
      <p>
        VM 한 대를 730시간 가동하는 가정입니다. 디스크·네트워크·이중 운영 비용과
        실제 청구액은 별도입니다.
      </p>
      <table className="workspace-observations-table">
        <thead>
          <tr>
            <th>환경</th>
            <th>VM 유형</th>
            <th>시간당 USD</th>
            <th>730시간 USD</th>
            <th>출처·수집 시각</th>
          </tr>
        </thead>
        <tbody>
          {rateRows.map((provider) => {
            const rate = rates.find((r) => r.provider === provider);
            const observation = rate?.freshness ?? pricing;
            return (
              <tr key={provider}>
                <td>{rateProviders[provider]}</td>
                <td>{rate?.machine ?? "미확인"}</td>
                <td>{rate?.hourly_usd ?? "미확인"}</td>
                <td>
                  {rate ? Number(rate.compute_730h_usd).toFixed(2) : "미확인"}
                </td>
                <td>
                  {rate ? (
                    <>
                      <a
                        href={rate.source_url}
                        target="_blank"
                        rel="noreferrer"
                      >
                        공식 단가
                      </a>
                      <br />
                      <small>
                        {state(observation, tick)} ·{" "}
                        <time dateTime={observation.observed_at}>
                          {timestamp(observation.observed_at)}
                        </time>
                      </small>
                    </>
                  ) : (
                    "미확인"
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}
