export type CostComparisonFrame =
  | { state: "unavailable"; authorizes_execution: false }
  | {
      state: "fresh" | "historical";
      kind: "estimated";
      authorizes_execution: false;
      source_environment_id: string;
      target_environment_id: string;
      valid_until: string;
      record_sha256: string;
      currency?: string;
      period_hours?: string;
      horizon_hours?: string;
      source_period_total?: string;
      target_period_total?: string;
      one_time_cost?: string;
      net_saving?: string;
      economically_beneficial?: boolean;
    };

export function checkCostComparison(raw: unknown) {
  const value = raw as CostComparisonFrame;
  if (
    !value ||
    value.authorizes_execution !== false ||
    !["fresh", "historical", "unavailable"].includes(value.state)
  )
    throw new Error("등록된 비용 비교의 범위를 확인할 수 없습니다.");
  if (value.state === "unavailable") return;
  if (
    value.kind !== "estimated" ||
    typeof value.source_environment_id !== "string" ||
    !value.source_environment_id ||
    typeof value.target_environment_id !== "string" ||
    !value.target_environment_id ||
    value.source_environment_id === value.target_environment_id ||
    !Number.isFinite(Date.parse(value.valid_until)) ||
    !/^[a-f0-9]{64}$/.test(value.record_sha256)
  )
    throw new Error("비용 비교의 환경 또는 기한이 올바르지 않습니다.");
  if (value.state === "historical") return;
  const numbers = [
    value.period_hours,
    value.horizon_hours,
    value.source_period_total,
    value.target_period_total,
    value.one_time_cost,
    value.net_saving,
  ];
  if (
    !/^[A-Z]{3}$/.test(value.currency || "") ||
    numbers.some(
      (v) =>
        typeof v !== "string" || v.length > 85 || !/^-?\d+(\.\d+)?$/.test(v),
    ) ||
    numbers.slice(0, -1).some((v) => v!.startsWith("-")) ||
    Number(value.period_hours) <= 0 ||
    Number(value.horizon_hours) <= 0 ||
    value.economically_beneficial !== Number(value.net_saving) > 0
  )
    throw new Error("정상적인 추정 비용 비교를 읽을 수 없습니다.");
}

export function CostComparison({
  data,
  tick,
}: {
  data: CostComparisonFrame;
  tick: number;
}) {
  const fresh = data.state === "fresh" && tick < Date.parse(data.valid_until);
  return (
    <section aria-label="환경 간 비용 비교">
      <h3>환경 간 추정비 비교</h3>
      {fresh ? (
        <>
          <p>
            같은 부하와 서비스 목표를 기준으로 {data.horizon_hours}시간을
            비교했습니다.
          </p>
          <dl>
            <dt>
              {data.source_environment_id} · {data.period_hours}시간 운영
            </dt>
            <dd>
              {data.currency} {data.source_period_total}
            </dd>
            <dt>
              {data.target_environment_id} · {data.period_hours}시간 운영
            </dt>
            <dd>
              {data.currency} {data.target_period_total}
            </dd>
            <dt>일회성 이전 비용</dt>
            <dd>
              {data.currency} {data.one_time_cost}
            </dd>
            <dt>이전 비용을 뺀 순절감 추정</dt>
            <dd>
              {data.currency} {data.net_saving}
            </dd>
          </dl>
        </>
      ) : (
        <p>
          {data.state === "unavailable"
            ? "비교 근거를 확인할 수 없습니다."
            : "비교 근거의 유효기간이 지났습니다."}
        </p>
      )}
    </section>
  );
}
