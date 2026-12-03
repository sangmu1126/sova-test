import type { ImageReview, ReplicationReview } from "./technicalReviews";

const replicationLabels = {
  CDC_CANNOT_KEEP_UP: "복제가 쓰기 속도를 따라잡지 못함",
  ABOVE_BUDGET: "예상 소요량이 예산을 초과함",
  OUTSIDE_MODEL_RANGE: "계산 범위 초과",
  NEEDS_ESTIMATE: "입력 부족",
  WITHIN_ESTIMATES: "입력한 예산 충족",
};
const imageLabels = {
  DESCRIPTOR_PRESENT: "매니페스트 확인",
  AMBIGUOUS_PLATFORM: "같은 플랫폼에 매니페스트가 여러 개 있음",
  DESCRIPTORS_UNRESOLVED: "미해석 인덱스 확인 필요",
  PLATFORM_MISSING: "필요한 플랫폼 없음",
  PLATFORM_REQUIREMENTS_UNRESOLVED: "추가 운영체제 요구 검토 필요",
};
const metricLabels = {
  prepare_ms: "초기 복사·동기화",
  write_pause_ms: "쓰기 정지",
  retained_change_bytes: "보존할 변경 로그",
};

function metricValue(metric: keyof typeof metricLabels, value: number) {
  return metric === "retained_change_bytes"
    ? `${(value / 2 ** 30).toLocaleString("ko-KR", { maximumFractionDigits: 3 })} GiB`
    : `${(value / 1000).toLocaleString("ko-KR", { maximumFractionDigits: 3 })}초`;
}

export function PlacementReplication({
  review,
}: {
  review: ReplicationReview;
}) {
  return (
    <section
      className="card planning-capacity"
      aria-labelledby="placement-replication-title"
    >
      <h2 id="placement-replication-title">복제·쓰기 정지 예산</h2>
      <p>
        {review.database_id} · {review.basis}
      </p>
      {review.service_contract && (
        <p>
          서비스 계약의 쓰기 정지 상한{" "}
          {metricValue(
            "write_pause_ms",
            review.service_contract.max_write_admission_pause_ms,
          )}
        </p>
      )}
      <div className="planning-capacity-stages">
        {(["forward", "recovery"] as const).map((direction) => {
          const { status, checks, missing } = review.directions[direction];
          return (
            <details key={direction} open={status !== "WITHIN_ESTIMATES"}>
              <summary>
                {direction === "forward" ? "정방향" : "복귀"} ·{" "}
                {replicationLabels[status]}
              </summary>
              {checks.length > 0 && (
                <ul>
                  {checks.map(
                    ({ metric, estimate, budget, status: verdict }) => (
                      <li
                        key={metric}
                        data-assumption={
                          verdict === "ABOVE_BUDGET"
                            ? "unsupported"
                            : "supported"
                        }
                      >
                        <strong>{metricLabels[metric]}</strong>
                        <span>
                          예상 {metricValue(metric, estimate)} · 예산{" "}
                          {metricValue(metric, budget)}
                        </span>
                      </li>
                    ),
                  )}
                </ul>
              )}
              {missing.length > 0 && (
                <ul>
                  {missing.map((field) => (
                    <li key={field}>{field}</li>
                  ))}
                </ul>
              )}
            </details>
          );
        })}
      </div>
      <small>
        변경분 복제 방식의 추정입니다. 실제 중단 시간과 데이터 보존은 인수에서
        확인합니다.
      </small>
    </section>
  );
}

export function PlacementImage({ review }: { review: ImageReview }) {
  return (
    <section
      className="card planning-capacity"
      aria-labelledby="placement-image-title"
    >
      <h2 id="placement-image-title">목적지 이미지 호환성</h2>
      <p>
        {review.component} · {review.target_environment}
      </p>
      <ul className="planning-facts">
        {review.platforms.map((row) => (
          <li key={row.platform}>
            <strong>{row.platform}</strong>
            <span>{imageLabels[row.status]}</span>
            {row.manifest_digest && (
              <small>
                <code>{row.manifest_digest}</code>
              </small>
            )}
          </li>
        ))}
      </ul>
      <details>
        <summary>이미지 인덱스 해시</summary>
        <code>{review.index_digest}</code>
        {review.unresolved_descriptors > 0 && (
          <p>미해석 설명자 {review.unresolved_descriptors}개</p>
        )}
      </details>
      <small>실행과 서명 검증은 인수에서 확인합니다.</small>
    </section>
  );
}
