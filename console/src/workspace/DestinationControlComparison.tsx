const controls = {
  "cross-app-access-denial": "앱 간 접근 거부",
  "secret-rotation-and-revocation": "시크릿 회전·폐기",
  "egress-and-management-boundary": "송신·관리망 격리",
  "tls-peer-verification": "TLS 상대 검증",
  "storage-key-access-denial": "저장 암호화 키 접근 통제",
  "audit-delivery-and-integrity": "감사 로그 수집·무결성",
  "backup-restore-and-integrity": "백업 복원·데이터 무결성",
  "observability-delivery": "관측 데이터 수집·전달",
  "availability-recovery": "장애 복구·가용성",
} as const;
export function controlTitle(id: string) {
  return Object.hasOwn(controls, id)
    ? controls[id as keyof typeof controls]
    : id;
}
const options = {
  managed_database: "관리형 데이터베이스",
  managed_object_storage: "관리형 객체 저장소",
  local_inference: "목적지 내부 AI 추론",
} as const;
const criteria = {
  functionality: "업무 기능",
  residency: "데이터 위치",
  protection: "보안 통제",
  recovery: "장애 복구",
  cost: "비용 근거",
} as const;
const sides = ["source", "target"] as const;
const providers = {
  aws: "AWS",
  gcp: "Google Cloud",
  azure: "Azure",
  ncp: "NAVER Cloud",
  on_prem: "온프레미스",
  local: "로컬",
} as const;
type Observation = {
  status: "verified" | "failed" | "partial" | "unverified";
  state: "fresh" | "historical" | "unverified";
  evidence_sha256: string | null;
  observed_at: string | null;
  valid_until?: string;
};
type Endpoint = {
  environment_id: string;
  provider: keyof typeof providers;
  backend: string;
  profile_sha256: string;
};
type ControlId = keyof typeof controls;
type OptionId = keyof typeof options;
type Criterion = keyof typeof criteria;
export const comparisonScope = "destination_control_comparison" as const;
export type DestinationComparison =
  | {
      state: "unavailable";
      scope: typeof comparisonScope;
      reason: "collector_record_invalid_or_unreadable";
    }
  | {
      state: "fresh" | "historical";
      scope: typeof comparisonScope;
      observed_at: string;
      valid_until: string;
      record_sha256: string;
      assessment_scope: "fixture_runtime" | "registered_runtime";
      cleanup_verified: boolean;
      authorizes_execution: false;
      direction: Record<(typeof sides)[number], Endpoint>;
      controls: Record<
        ControlId,
        Record<(typeof sides)[number], Observation> & {
          comparison: "maintained" | "improved" | "failed" | "unverified";
        }
      >;
      options: Record<
        OptionId,
        {
          state: "needs_evidence" | "blocked" | "reviewable";
          profile_sha256: string | null;
          checks: Record<Criterion, Observation>;
        }
      >;
    };

const controlIds = Object.keys(controls) as ControlId[];
const optionIds = Object.keys(options) as OptionId[];
const criterionIds = Object.keys(criteria) as Criterion[];
const sha = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const date = (value: unknown): value is string =>
  typeof value === "string" && Number.isFinite(Date.parse(value));
function exact(value: unknown, keys: readonly string[]) {
  return (
    value !== null &&
    typeof value === "object" &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  );
}
function validObservation(value: Observation) {
  if (!value) return false;
  if (value.status === "unverified")
    return (
      value.state === "unverified" &&
      value.observed_at === null &&
      value.evidence_sha256 === null
    );
  return (
    ["verified", "failed", "partial"].includes(value.status) &&
    ["fresh", "historical"].includes(value.state) &&
    sha(value.evidence_sha256) &&
    date(value.observed_at) &&
    date(value.valid_until) &&
    Date.parse(value.valid_until) > Date.parse(value.observed_at)
  );
}

export function validateComparison(frame: DestinationComparison) {
  const error = "목적지 통제 비교 기록을 읽을 수 없습니다.";
  if (frame.state === "unavailable") {
    if (frame.reason !== "collector_record_invalid_or_unreadable")
      throw new Error(error);
    return;
  }
  if (
    !["fresh", "historical"].includes(frame.state) ||
    !date(frame.observed_at) ||
    !date(frame.valid_until) ||
    Date.parse(frame.valid_until) <= Date.parse(frame.observed_at) ||
    !sha(frame.record_sha256) ||
    !["fixture_runtime", "registered_runtime"].includes(
      frame.assessment_scope,
    ) ||
    frame.authorizes_execution !== false ||
    typeof frame.cleanup_verified !== "boolean" ||
    !exact(frame.direction, sides) ||
    !exact(frame.controls, controlIds) ||
    !exact(frame.options, optionIds)
  )
    throw new Error(error);
  for (const side of sides) {
    const endpoint = frame.direction[side];
    if (
      !endpoint ||
      !Object.hasOwn(providers, endpoint.provider) ||
      !sha(endpoint.profile_sha256) ||
      typeof endpoint.environment_id !== "string" ||
      typeof endpoint.backend !== "string"
    )
      throw new Error(error);
  }
  for (const id of controlIds) {
    const row = frame.controls[id];
    if (
      !row ||
      !["maintained", "improved", "failed", "unverified"].includes(
        row.comparison,
      ) ||
      !sides.every((side) => validObservation(row[side]))
    )
      throw new Error(error);
  }
  for (const id of optionIds) {
    const option = frame.options[id];
    if (
      !option ||
      !["needs_evidence", "blocked", "reviewable"].includes(option.state) ||
      !exact(option.checks, criterionIds) ||
      !criterionIds.every((key) => validObservation(option.checks[key])) ||
      (!sha(option.profile_sha256) &&
        (option.profile_sha256 !== null ||
          criterionIds.some(
            (key) => option.checks[key].state !== "unverified",
          )))
    )
      throw new Error(error);
  }
}

function current(value: Observation | undefined, tick: number) {
  if (!value || value.state === "unverified") return "unverified";
  if (value.state === "historical" || tick >= Date.parse(value.valid_until!))
    return "historical";
  return value.status;
}
const status = {
  verified: "실측 확인",
  failed: "기준 미충족",
  partial: "일부 확인",
  unverified: "미검증",
  historical: "과거 기록",
} as const;

export function DestinationControlComparison({
  data,
  tick,
}: {
  data?: DestinationComparison;
  tick: number;
}) {
  const frame = data?.state === "unavailable" ? undefined : data;
  return (
    <section aria-label="목적지 기능 재현">
      <h3>목적지 기능 재현</h3>
      {!frame && (
        <p>
          {data
            ? "등록된 비교 기록을 확인하지 못했습니다."
            : "이 앱에 등록된 비교 기록이 없습니다."}
        </p>
      )}
      {frame?.assessment_scope === "fixture_runtime" && (
        <p>격리된 시험 환경의 실측 기록</p>
      )}
      <table className="workspace-observations-table">
        <thead>
          <tr>
            <th>공통 검사</th>
            {sides.map((side) => {
              const endpoint = frame?.direction[side];
              return (
                <th key={side}>
                  {side === "source" ? "출발지" : "목적지"}
                  {endpoint &&
                    ` · ${providers[endpoint.provider]} · ${endpoint.backend}`}
                </th>
              );
            })}
            <th>비교 결과</th>
          </tr>
        </thead>
        <tbody>
          {controlIds.map((id) => {
            const source = current(frame?.controls[id].source, tick);
            const target = current(frame?.controls[id].target, tick);
            const result =
              target === "failed"
                ? "기준 미충족"
                : target !== "verified" ||
                    !["verified", "failed"].includes(source)
                  ? "추가 근거 필요"
                  : source === "failed"
                    ? "개선 확인"
                    : "유지 확인";
            return (
              <tr key={id}>
                <th scope="row">{controls[id]}</th>
                <td
                  title={
                    frame?.controls[id].source.evidence_sha256 ?? undefined
                  }
                >
                  {status[source]}
                </td>
                <td
                  title={
                    frame?.controls[id].target.evidence_sha256 ?? undefined
                  }
                >
                  {status[target]}
                </td>
                <td>{result}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <h4>목적지 기능 활용 후보</h4>
      <ul>
        {optionIds.map((id) => {
          const values = frame?.options[id].checks;
          const failed = criterionIds.filter(
            (key) => current(values?.[key], tick) === "failed",
          );
          const pending = criterionIds.filter(
            (key) => current(values?.[key], tick) !== "verified",
          );
          return (
            <li key={id}>
              <strong>{options[id]}</strong>
              {" · "}
              {failed.length
                ? `기준 미충족 · ${failed.map((key) => criteria[key]).join(", ")}`
                : pending.length
                  ? `추가 근거 필요 · ${pending.map((key) => criteria[key]).join(", ")}`
                  : "검토 근거 확인"}
            </li>
          );
        })}
      </ul>
      {frame && (
        <p>시험 자원 정리 {frame.cleanup_verified ? "확인" : "미확인"}</p>
      )}
      <p>전환 허가는 별도 보안 게이트에서 판정합니다.</p>
    </section>
  );
}
