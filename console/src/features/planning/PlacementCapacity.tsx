import type { TransitionCapacity } from "./capacity";

const stageNames = {
  SOURCE_BASELINE: "출발지 단독",
  FORWARD_OVERLAP: "이전 중 동시 운영",
  RECOVERY_OVERLAP: "복귀 중 동시 운영",
  TARGET_STEADY: "목적지 단독",
};
const statusNames = {
  CAPACITY_SHORTFALL: "용량 부족",
  NEEDS_ESTIMATE: "추정치 누락",
  WITHIN_ESTIMATED_BUDGET: "용량 가정 충족",
};
const dimensionNames = {
  cpu_millicores: ["CPU", "mCPU"],
  memory_mib: ["메모리", "MiB"],
  storage_gib: ["저장소", "GiB"],
};

export function PlacementCapacity({
  capacity,
}: {
  capacity: TransitionCapacity;
}) {
  return (
    <section
      className="card planning-capacity"
      aria-labelledby="placement-capacity-title"
    >
      <h2 id="placement-capacity-title">이전·복귀 중 예상 용량</h2>
      <p>{capacity.basis}</p>
      <div className="planning-capacity-stages">
        {capacity.stages.map(({ stage, status, pools }) => (
          <details
            key={stage}
            data-status={status}
            open={status !== "WITHIN_ESTIMATED_BUDGET"}
          >
            <summary>
              {stageNames[stage]} · {statusNames[status]}
            </summary>
            <ul>
              {pools.map((pool) => {
                const [dimension, unit] = dimensionNames[pool.dimension];
                return (
                  <li
                    key={JSON.stringify([pool.environment, pool.dimension])}
                    data-assumption={pool.assumption}
                  >
                    <div>
                      <strong>{dimension}</strong>
                      <small>{pool.environment}</small>
                    </div>
                    <span>
                      예상 {pool.known_demand.toLocaleString()} {unit} · 예산{" "}
                      {pool.available === null
                        ? "미입력"
                        : `${pool.available.toLocaleString()} ${unit}`}
                    </span>
                    {pool.assumption === "unsupported" &&
                      pool.available !== null && (
                        <small className="planning-capacity-warning">
                          {(
                            pool.known_demand - pool.available
                          ).toLocaleString()}{" "}
                          {unit} 초과
                        </small>
                      )}
                    {pool.missing_demand.length > 0 && (
                      <small className="planning-capacity-warning">
                        수요 누락 {pool.missing_demand.length}개
                      </small>
                    )}
                  </li>
                );
              })}
            </ul>
          </details>
        ))}
      </div>
      <details>
        <summary>용량 가정 해시</summary>
        <code>{capacity.assumptions_digest}</code>
      </details>
    </section>
  );
}
