import type { Intake } from "./intake";

const gates = [
  "등록",
  "요구 조건",
  "변경 검토",
  "기동",
  "업무 동작",
  "데이터 대조",
  "보호 검증",
  "전환 직전",
  "전환 이후",
];

export function PlacementIntake({ intake }: { intake: Intake }) {
  return (
    <section
      className="card planning-intake"
      aria-labelledby="placement-intake-title"
    >
      <h2 id="placement-intake-title">실환경 인수에 필요한 근거</h2>
      <p>
        등록 범위와 검증 항목을 고정한 초안입니다. 인증된 근거가 필요합니다.
      </p>
      {intake.units.map((unit) => (
        <section key={unit.id} className="intake-unit">
          <h3>{unit.id}</h3>
          <p>
            {unit.source_scope.environment_id} →{" "}
            {unit.target_scope.environment_id}
          </p>
          <p>{unit.members.join(", ")}</p>
          {unit.requirements.map((area) => (
            <details key={area.id}>
              <summary>
                {area.title} · {area.requirements.length}개 확인 필요
              </summary>
              <ul>
                {area.requirements.map((check) => (
                  <li key={check.id}>
                    {gates[check.due_gate]} · {check.objective}{" "}
                    <code>{check.verifier}</code>
                  </li>
                ))}
              </ul>
            </details>
          ))}
          <details>
            <summary>등록 범위와 검증 계약 해시</summary>
            <p>
              <code>{unit.source_scope.resource_id}</code> →{" "}
              <code>{unit.target_scope.resource_id}</code>
            </p>
            <code>{unit.program_digest}</code>
          </details>
        </section>
      ))}
      {intake.unsettled_write_boundaries.length > 0 && (
        <div className="planning-notice">
          <h3>단위 사이의 쓰기 조정 필요</h3>
          <ul>
            {intake.unsettled_write_boundaries.map((row) => (
              <li key={row.dependency}>
                {row.dependency} · {row.writer_unit ?? "현재 환경"} →{" "}
                {row.storage_unit ?? "현재 환경"}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
