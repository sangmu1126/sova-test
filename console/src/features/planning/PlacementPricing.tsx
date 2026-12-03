import type {
  CostRange,
  PricedCandidate,
  PricingComparison,
} from "./workspace";

const categories: Record<string, string> = {
  compute: "컴퓨트",
  data: "데이터·저장",
  network: "네트워크",
  security: "보안",
  ai: "AI",
  observability: "관측",
  operations: "운영",
  transition: "이전·병행·송신",
  migration: "이전",
  overlap: "병행 운영",
  egress: "송신",
};
const decisions: Record<string, string> = {
  LOWEST_ACROSS_RANGES: "단독 최저 범위",
  RANGES_OVERLAP: "비용 범위 겹침",
  COST_INPUT_MISSING: "필수 견적이 빠져 순위를 보류했습니다.",
  ONLY_ONE_ASSUMPTION_MATCH: "비교 가능한 후보 한 개",
  NO_ASSUMPTION_MATCH: "비교 가능한 후보 없음",
};
const label = (items: Record<string, string>, key: string) =>
  Object.hasOwn(items, key) ? items[key] : key;

export function costText(range: CostRange | undefined) {
  if (range === undefined) return "첨부 견적 없음";
  return (
    range?.map((amount) => amount.toLocaleString("ko-KR")).join("–") ??
    "비용 미확정"
  );
}

export function PriceSummary({
  comparison,
}: {
  comparison: PricingComparison;
}) {
  const ranking = comparison.cost_comparison;
  return (
    <p>
      첨부 견적 범위 · {label(decisions, ranking.status)}
      {ranking.lowest ? ` · ${ranking.lowest}` : ""}
      {comparison.unquoted_candidates.length > 0 &&
        ` · 견적 없음 ${comparison.unquoted_candidates.length}개`}
      {comparison.withheld_candidates.length > 0 &&
        ` · 첨부 검토로 비교 보류 ${comparison.withheld_candidates.length}개`}
    </p>
  );
}

export function PlacementPricing({
  candidate,
  withheld,
}: {
  candidate: PricedCandidate;
  withheld: boolean;
}) {
  return (
    <section
      className="card planning-pricing"
      aria-labelledby="placement-price-title"
    >
      <h2 id="placement-price-title">선택 후보의 비용 근거</h2>
      <p>
        {candidate.id} · {costText(candidate.cost.total_minor)}
      </p>
      {withheld && (
        <p>
          첨부한 관측·대조·용량 추정의 조건을 충족하지 않아 비용 순위에서
          제외했습니다.
        </p>
      )}
      <dl className="planning-areas">
        {Object.entries(candidate.cost.components_minor).map(
          ([name, range]) => (
            <div key={name}>
              <dt>{label(categories, name)}</dt>
              <dd>{costText(range)}</dd>
            </div>
          ),
        )}
      </dl>
      {candidate.missing.length > 0 && (
        <div className="planning-notice">
          <h3>미입력 비용</h3>
          <ul>
            {candidate.missing.map(({ environment, category }) => (
              <li key={`${environment ?? "transition"}:${category}`}>
                {environment ?? "이전 일회성 비용"} ·{" "}
                {label(categories, category)}
              </li>
            ))}
          </ul>
        </div>
      )}
      {candidate.sources.length > 0 && (
        <details>
          <summary>출처와 유효기간</summary>
          <ul>
            {candidate.sources.map((source) => (
              <li key={source.line}>
                {label(categories, source.category)} · {source.reference} ·{" "}
                {source.valid_until}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
