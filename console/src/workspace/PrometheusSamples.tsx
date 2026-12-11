const alertNames = {
  SovaSampledHealthErrors: "상태 확인 HTTP 5xx 증가",
  SovaSampledAttachmentErrors: "첨부 요청 HTTP 5xx 증가",
  SovaHealthTelemetryAbsent: "상태 확인 지표 미수신",
} as const;

type Workload = {
  environment_id: string;
  resource_id: string;
  deployment_digest: string;
  status: "observed" | "empty" | "expired" | "unavailable";
  counts: { http_status: number; sampled_count: number }[];
  alerts?: {
    evaluation: "observed" | "unverified";
    active: { name: keyof typeof alertNames; state: "pending" | "firing" }[];
  };
};

export type PrometheusSamplesFrame = {
  source: "prometheus_sampled_http";
  authorizes_execution: false;
  observed_at: string;
  valid_until: string;
  workloads: Workload[];
};

export function checkPrometheusSamples(raw: unknown): PrometheusSamplesFrame {
  const frame = raw as PrometheusSamplesFrame;
  const observed = Date.parse(frame?.observed_at);
  const expiry = Date.parse(frame?.valid_until);
  if (
    frame?.source !== "prometheus_sampled_http" ||
    frame.authorizes_execution !== false ||
    !Number.isFinite(observed) ||
    !Number.isFinite(expiry) ||
    expiry <= observed ||
    expiry - observed > 20000 ||
    !Array.isArray(frame.workloads) ||
    frame.workloads.length < 1 ||
    frame.workloads.length > 16 ||
    new Set(
      frame.workloads.map((row) =>
        JSON.stringify([row?.environment_id, row?.resource_id]),
      ),
    ).size !== frame.workloads.length ||
    frame.workloads.some((row) => {
      return (
        !row ||
        typeof row.environment_id !== "string" ||
        !row.environment_id ||
        typeof row.resource_id !== "string" ||
        !row.resource_id ||
        !/^[a-f0-9]{64}$/.test(row.deployment_digest) ||
        !["observed", "empty", "expired", "unavailable"].includes(row.status) ||
        !Array.isArray(row.counts) ||
        row.counts.length > 16 ||
        (row.alerts !== undefined && !validAlerts(row.alerts)) ||
        (row.status === "observed") !== row.counts.length > 0 ||
        new Set(row.counts.map((count) => count?.http_status)).size !==
          row.counts.length ||
        row.counts.some(
          (count) =>
            !count ||
            !Number.isInteger(count.http_status) ||
            count.http_status < 100 ||
            count.http_status > 599 ||
            !Number.isSafeInteger(count.sampled_count) ||
            count.sampled_count < 0 ||
            count.sampled_count >= 1e12,
        )
      );
    })
  )
    throw new Error("등록된 워크로드 지표를 확인하지 못했습니다.");
  return frame;
}

function validAlerts(alerts: NonNullable<Workload["alerts"]>): boolean {
  return (
    !!alerts &&
    ["observed", "unverified"].includes(alerts.evaluation) &&
    Array.isArray(alerts.active) &&
    alerts.active.length <= Object.keys(alertNames).length &&
    (alerts.evaluation === "observed" || alerts.active.length === 0) &&
    new Set(alerts.active.map((item) => item?.name)).size ===
      alerts.active.length &&
    alerts.active.every(
      (item) =>
        item &&
        typeof item.name === "string" &&
        Object.hasOwn(alertNames, item.name) &&
        ["pending", "firing"].includes(item.state),
    )
  );
}

export function PrometheusSamples({
  data,
  tick,
}: {
  data: PrometheusSamplesFrame;
  tick: number;
}) {
  const current = tick < Date.parse(data.valid_until);
  return (
    <section aria-label="워크로드 HTTP 표본 지표">
      <h3>워크로드 HTTP 표본 지표</h3>
      <table className="workspace-observations-table">
        <thead>
          <tr>
            <th>환경</th>
            <th>워크로드</th>
            <th>상태 코드별 누적 표본</th>
            <th>경보 상태</th>
          </tr>
        </thead>
        <tbody>
          {data.workloads.map((row) => (
            <tr key={JSON.stringify([row.environment_id, row.resource_id])}>
              <td>{row.environment_id}</td>
              <td>{row.resource_id}</td>
              <td>
                {current && row.status === "observed"
                  ? row.counts
                      .map(
                        ({ http_status, sampled_count }) =>
                          `${http_status} · ${sampled_count}건`,
                      )
                      .join(", ")
                  : !current || row.status === "expired"
                    ? "유효 기간 만료"
                    : row.status === "empty"
                      ? "유효한 표본 없음"
                      : "조회 미확인"}
              </td>
              <td>
                {!current || row.status === "expired"
                  ? "유효 기간 만료"
                  : row.alerts?.evaluation !== "observed"
                    ? "경보 평가 미확인"
                    : row.alerts.active.length === 0
                      ? "현재 경보 없음"
                      : row.alerts.active
                          .map(
                            ({ name, state }) =>
                              `${alertNames[name]} · ${state === "firing" ? "발생" : "확인 중"}`,
                          )
                          .join(", ")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p>
        상태 코드는 상태 확인 경로의 표본입니다. 경보는 등록된 경로에서
        평가합니다.
      </p>
    </section>
  );
}
