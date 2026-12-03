import type { ObservationComparison } from "./workspace";

const labels: Record<string, string> = {
  NO_OBSERVED_REGRESSION: "입력 표본 기준 이내",
  OBSERVED_REGRESSION: "입력 표본에서 기준 초과",
  OBSERVATION_INCOMPLETE: "표본·수집 손실 정보 미확인",
};

function sampleText(sample: ObservationComparison["routes"][number]["source"]) {
  const p95 = sample.observed_p95_ms?.toLocaleString("ko-KR", {
    maximumFractionDigits: 3,
  });
  return p95 === undefined
    ? "표본 없음"
    : `p95 ${p95}ms · 5xx ${sample.observed_failures}/${sample.observed_requests}건`;
}

export function PlacementObservation({
  comparison,
}: {
  comparison: ObservationComparison;
}) {
  const first = comparison.routes[0];
  return (
    <section
      className="card planning-observation"
      aria-labelledby="placement-observed-title"
    >
      <h2 id="placement-observed-title">출발지·목적지 관측 비교</h2>
      <p>
        {comparison.resource} · {labels[comparison.status]} · 로컬 파일 표본
      </p>
      <div
        className="planning-observation-table"
        tabIndex={0}
        aria-label="경로별 p95와 5xx 표본"
      >
        <table>
          <thead>
            <tr>
              <th scope="col">HTTP 경로</th>
              <th scope="col">출발지 · {first.source.scope.environment_id}</th>
              <th scope="col">목적지 · {first.target.scope.environment_id}</th>
              <th scope="col">비교 결과</th>
            </tr>
          </thead>
          <tbody>
            {comparison.routes.map((row) => (
              <tr key={row.route}>
                <th scope="row">
                  <code>{row.route}</code>
                </th>
                <td>{sampleText(row.source)}</td>
                <td>{sampleText(row.target)}</td>
                <td>{labels[row.status]}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
