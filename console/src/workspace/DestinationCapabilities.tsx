import {
  comparisonScope,
  DestinationControlComparison,
  validateComparison,
} from "./DestinationControlComparison";
import type { DestinationComparison } from "./DestinationControlComparison";

const checks = {
  current_value: "앱 신원으로 현재 시험값 읽기",
  sibling_denied: "같은 환경의 별도 시크릿 접근 거부",
  rotation_readback: "회전 후 현재 값 읽기",
  old_version_denied: "이전 버전 접근 거부",
} as const;
const labels = {
  verified: "실측 확인",
  failed: "기준 미충족",
  unverified: "미검증",
} as const;
type Check = keyof typeof checks;
type Status = keyof typeof labels;
type Available = {
  state: "fresh" | "historical";
  scope: "synthetic_managed_secret";
  observed_at: string;
  valid_until: string;
  record_sha256: string;
  authorizes_execution: false;
  cleanup_verified: boolean;
  providers: Record<"aws" | "gcp", Record<Check, Status>>;
};
export type CapabilityFrame =
  | Available
  | DestinationComparison
  | { state: "unavailable"; reason: "collector_record_invalid_or_unreadable" };
const checkIds = Object.keys(checks) as Check[];

export function checkCapabilities(input: unknown) {
  const frame = input as CapabilityFrame;
  if (frame && "scope" in frame && frame.scope === comparisonScope) {
    validateComparison(frame);
    return;
  }
  if (frame?.state === "unavailable") {
    if (frame.reason === "collector_record_invalid_or_unreadable") return;
    throw new Error("목적지 기능의 확인 범위를 읽을 수 없습니다.");
  }
  if (
    !frame ||
    !["fresh", "historical"].includes(frame.state) ||
    frame.scope !== "synthetic_managed_secret" ||
    frame.authorizes_execution !== false ||
    !/^[a-f0-9]{64}$/.test(frame.record_sha256) ||
    typeof frame.cleanup_verified !== "boolean" ||
    !Number.isFinite(Date.parse(frame.observed_at)) ||
    !(Date.parse(frame.valid_until) > Date.parse(frame.observed_at)) ||
    !["aws", "gcp"].every((provider) => {
      const results = frame.providers?.[provider as "aws" | "gcp"];
      return (
        results &&
        Object.keys(results).length === checkIds.length &&
        checkIds.every((id) => Object.hasOwn(labels, results[id]))
      );
    })
  )
    throw new Error("목적지 기능의 확인 범위를 읽을 수 없습니다.");
}

export function DestinationCapabilities({
  data,
  tick,
}: {
  data?: CapabilityFrame;
  tick: number;
}) {
  if (!data) return <DestinationControlComparison tick={tick} />;
  if ("scope" in data && data.scope === comparisonScope)
    return <DestinationControlComparison data={data} tick={tick} />;
  const available = data.state === "unavailable" ? null : data;
  const historical =
    available &&
    (available.state === "historical" ||
      tick >= Date.parse(available.valid_until));
  return (
    <section aria-label="목적지 기능 재현">
      <h3>
        목적지 기능 재현 ·{" "}
        {available
          ? historical
            ? "과거 시험 기록"
            : "최근 시험 기록"
          : "미확인"}
      </h3>
      <p>
        AWS에서 읽은 시험값을 GCP로 옮겨 각 환경의 앱용 단기 시험 신원으로
        읽기·거부 동작을 비교합니다.
      </p>
      <table className="workspace-observations-table">
        <thead>
          <tr>
            <th>검사</th>
            <th>AWS Secrets Manager</th>
            <th>GCP Secret Manager</th>
          </tr>
        </thead>
        <tbody>
          {checkIds.map((id) => (
            <tr key={id}>
              <th scope="row">{checks[id]}</th>
              <td>
                {available ? labels[available.providers.aws[id]] : "미확인"}
              </td>
              <td>
                {available ? labels[available.providers.gcp[id]] : "미확인"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {available && (
        <p>
          GCP는 이전 버전을 비활성화하고 앱 신원으로 접근 거부를 검사합니다.
          시험 종료 {new Date(available.observed_at).toLocaleString("ko-KR")} ·
          임시 자원 정리 {available.cleanup_verified ? "확인" : "미확인"}
        </p>
      )}
      <p>
        온프레미스, 감사 로그, 백업, 동일 앱의 운영 관측은 이 시험 범위
        밖입니다. 전환 허가는 별도 보안 검증에서 판정합니다.
      </p>
    </section>
  );
}
