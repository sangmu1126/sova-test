const events = {
  "sova.workload.ready": "준비됨",
  "sova.workload.degraded": "상태 저하",
  "sova.workload.recovered": "복구됨",
} as const;

const correlations = {
  matched: "HTTP 추적 확인",
  trace_unavailable: "HTTP 추적 미수신",
  trace_mismatch: "HTTP 추적 불일치",
} as const;

const statuses = {
  observed: "관측됨",
  empty: "최근 이벤트 없음",
  expired: "등록 만료",
  unavailable: "수집 상태 미확인",
} as const;

type HealthEvent = {
  timestamp_ns: string;
  event: keyof typeof events;
  trace_id: string;
  span_id: string;
  correlation: keyof typeof correlations;
};

type Workload = {
  environment_id: string;
  resource_id: string;
  deployment_digest: string;
  valid_until: string;
  status: keyof typeof statuses;
  window_seconds: number;
  truncated: boolean;
  events: HealthEvent[];
};

export type WorkloadHealthFrame = {
  authorizes_execution: false;
  workloads: Workload[];
};

const hasOwn = (obj: object, key: unknown) =>
  typeof key === "string" && Object.hasOwn(obj, key);

const isId = (value: unknown, limit: number) =>
  typeof value === "string" &&
  value.length > 0 &&
  value.length <= limit &&
  value.trim() === value &&
  !Array.from(value).some(
    (char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127,
  );

const isHex = (value: unknown, length: number, nonzero = false) =>
  typeof value === "string" &&
  value.length === length &&
  /^[a-f0-9]+$/.test(value) &&
  (!nonzero || /[^0]/.test(value));

export function checkWorkloadHealth(raw: unknown) {
  const frame = raw as WorkloadHealthFrame;
  const invalid = () =>
    new Error("워크로드 관측 결과의 범위를 확인하지 못했습니다.");
  if (
    frame?.authorizes_execution !== false ||
    !Array.isArray(frame.workloads) ||
    frame.workloads.length < 1 ||
    frame.workloads.length > 16
  )
    throw invalid();
  const scopes = new Set<string>();
  for (const binding of frame.workloads) {
    if (
      !binding ||
      !isId(binding.environment_id, 256) ||
      !isId(binding.resource_id, 2048) ||
      !isHex(binding.deployment_digest, 64) ||
      typeof binding.valid_until !== "string" ||
      !Number.isFinite(Date.parse(binding.valid_until)) ||
      !hasOwn(statuses, binding.status) ||
      !Number.isInteger(binding.window_seconds) ||
      binding.window_seconds < 1 ||
      binding.window_seconds > 900 ||
      typeof binding.truncated !== "boolean" ||
      !Array.isArray(binding.events) ||
      binding.events.length > 64 ||
      (binding.status === "observed") !== binding.events.length > 0 ||
      (binding.truncated && binding.events.length !== 64)
    )
      throw invalid();
    const scope = JSON.stringify([binding.environment_id, binding.resource_id]);
    if (scopes.has(scope)) throw invalid();
    scopes.add(scope);
    const seen = new Set<string>();
    let previous = 2n ** 63n;
    for (const sample of binding.events) {
      if (
        !sample ||
        !hasOwn(events, sample.event) ||
        !hasOwn(correlations, sample.correlation) ||
        !isHex(sample.trace_id, 32, true) ||
        !isHex(sample.span_id, 16, true) ||
        typeof sample.timestamp_ns !== "string" ||
        !/^[1-9][0-9]{0,18}$/.test(sample.timestamp_ns)
      )
        throw invalid();
      const key = `${sample.trace_id}/${sample.span_id}`;
      const time = BigInt(sample.timestamp_ns);
      if (seen.has(key) || time > previous || time >= 2n ** 63n)
        throw invalid();
      seen.add(key);
      previous = time;
    }
  }
  return frame;
}

const millis = (sample: HealthEvent) =>
  Number(BigInt(sample.timestamp_ns) / 1_000_000n);

export function WorkloadHealth({
  data,
  tick,
}: {
  data: WorkloadHealthFrame;
  tick: number;
}) {
  return (
    <section>
      <h3>워크로드 준비 상태</h3>
      {data.workloads.map((binding) => {
        const expired = tick >= Date.parse(binding.valid_until);
        const visible = expired
          ? []
          : binding.events.filter(
              (item) => millis(item) >= tick - binding.window_seconds * 1000,
            );
        const state = expired
          ? "expired"
          : binding.status === "observed" && !visible.length
            ? "empty"
            : binding.status;
        return (
          <div
            key={JSON.stringify([binding.environment_id, binding.resource_id])}
          >
            <h4>
              {binding.environment_id} / {binding.resource_id} ·{" "}
              {statuses[state]}
            </h4>
            {visible.length > 0 && (
              <table className="workspace-observations-table">
                <thead>
                  <tr>
                    <th>시각</th>
                    <th>이벤트</th>
                    <th>근거</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((item) => (
                    <tr key={`${item.trace_id}/${item.span_id}`}>
                      <td>{new Date(millis(item)).toLocaleString()}</td>
                      <td>{events[item.event]}</td>
                      <td
                        title={`trace ${item.trace_id}, span ${item.span_id}`}
                      >
                        {correlations[item.correlation]}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {!expired && binding.truncated && (
              <p>표시 한도 64건에 도달했습니다.</p>
            )}
          </div>
        );
      })}
    </section>
  );
}
