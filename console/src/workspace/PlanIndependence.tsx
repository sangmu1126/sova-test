import { useEffect, useState } from "react";
import { api } from "./auth";

const levels = {
  COMPUTE_INDEPENDENT: "실행 환경 독립성",
  DATA_IDENTITY_INDEPENDENT: "데이터·신원 독립성",
  RESTART_VERIFIED: "재기동과 새 자격",
  OPERATIONS_VERIFIED: "백업·복원·배포",
  PROVIDER_EXIT_VERIFIED: "출발 공급자 독립성",
  PLATFORM_EXIT_VERIFIED: "플랫폼 권한 회수 후 운영",
};
const levelLabels = {
  PASS: "통과",
  FAIL: "실패",
  UNKNOWN: "미확인",
  NOT_STARTED: "인계 진행 중",
  NOT_REQUIRED: "계약 범위 밖",
};
const identityLabels = {
  NOT_APPLICABLE: "별도 신원 이전 계약 없음",
  SOURCE_IDP_RETAINED: "출발지 인증 서비스 유지",
  IDENTITY_CUTOVER_IN_PROGRESS: "신원 이전 중",
  IDENTITY_VALIDATED: "신원 이전 검증",
  SOURCE_IDENTITY_INDEPENDENT: "출발지 인증 서비스 없이 검증",
  IDENTITY_BLOCKED: "신원 독립성 실패",
  IDENTITY_UNKNOWN: "신원 독립성 미확인",
};
const retirementLabels = {
  pass: "통과",
  fail: "실패",
  unknown: "미확인",
  NOT_REQUIRED: "계약 범위 밖",
};
const viewLabels = {
  loading: "조회 중",
  expired: "조회 유효기간 만료",
  error: "현재 근거 미확인",
  loaded: "현재 근거 미확인",
};

type Frame = {
  plan_id: string;
  plan_digest: string;
  authorizes_execution: false;
};
type Observation = Frame & {
  state: "observed" | "held";
  observed_at: string;
  valid_until: string;
  levels: Record<keyof typeof levels, keyof typeof levelLabels>;
  identity: {
    status: keyof typeof identityLabels;
    old_issuer_rejected_after_end?: keyof typeof retirementLabels;
    bridge_and_dual_issuer_retired?: keyof typeof retirementLabels;
  };
  residual_dependencies: string[];
  source_retirement_reviewable: boolean;
};
type Snapshot = (Frame & { state: "unavailable" }) | Observation;
type Load =
  | { status: "loading" | "error" | "expired" }
  | { status: "loaded"; data: Snapshot };

export function checkIndependence(raw: unknown, plan: string, digest: string) {
  const data = raw as Snapshot;
  const error = () =>
    new Error("이 계획의 독립 운영 근거를 확인할 수 없습니다.");
  if (
    !data ||
    data.plan_id !== plan ||
    data.plan_digest !== digest ||
    data.authorizes_execution !== false
  )
    throw error();
  if (data.state === "unavailable") return data;
  if (data.state !== "observed" && data.state !== "held") throw error();
  if (
    typeof data.observed_at !== "string" ||
    typeof data.valid_until !== "string"
  )
    throw error();

  const at = Date.parse(data.observed_at);
  const until = Date.parse(data.valid_until);
  if (!Number.isFinite(at) || !(until > at && until <= at + 15_000))
    throw error();
  if (
    !data.levels ||
    Object.keys(data.levels).length !== Object.keys(levels).length ||
    Object.keys(levels).some(
      (level) =>
        !Object.hasOwn(levelLabels, data.levels[level as keyof typeof levels]),
    ) ||
    !data.identity ||
    !Object.hasOwn(identityLabels, data.identity.status) ||
    !Array.isArray(data.residual_dependencies) ||
    data.residual_dependencies.length > 256 ||
    data.residual_dependencies.some(
      (value) =>
        typeof value !== "string" || !value.length || value.length > 256,
    )
  )
    throw error();
  const retirementChecks = [
    data.identity.old_issuer_rejected_after_end,
    data.identity.bridge_and_dual_issuer_retired,
  ].filter((value) => value !== undefined);
  if (
    retirementChecks.some((value) => !Object.hasOwn(retirementLabels, value)) ||
    typeof data.source_retirement_reviewable !== "boolean" ||
    (data.source_retirement_reviewable &&
      (data.state !== "observed" ||
        data.levels.PROVIDER_EXIT_VERIFIED !== "PASS" ||
        retirementChecks.some(
          (value) => value !== "pass" && value !== "NOT_REQUIRED",
        )))
  )
    throw error();
  return data;
}

export function PlanIndependence({
  path,
  plan,
  digest,
}: {
  path: string;
  plan: string;
  digest: string;
}) {
  const [view, setView] = useState<Load>({ status: "loading" });
  const [sequence, setSequence] = useState(0);
  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    api<unknown>(path + "/independence")
      .then((raw) => {
        const data = checkIndependence(raw, plan, digest);
        if (!active) return;
        if (data.state !== "unavailable") {
          const remaining = Date.parse(data.valid_until) - Date.now();
          if (remaining <= 0) {
            setView({ status: "expired" });
            return;
          }
          timer = setTimeout(() => setView({ status: "expired" }), remaining);
        }
        setView({ status: "loaded", data });
      })
      .catch(() => {
        if (active) setView({ status: "error" });
      });
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [path, plan, digest, sequence]);

  const observed =
    view.status === "loaded" && view.data.state !== "unavailable"
      ? view.data
      : undefined;
  const summary =
    observed?.state === "held"
      ? "보안 보류"
      : observed
        ? "등록된 검증 근거 조회 완료"
        : viewLabels[view.status];
  return (
    <section aria-label="이전 후 독립 운영">
      <h3>이전 후 독립 운영</h3>
      <button
        type="button"
        onClick={() => {
          setView({ status: "loading" });
          setSequence((value) => value + 1);
        }}
      >
        독립 운영 근거 새로고침
      </button>
      <p aria-live="polite">{summary}</p>
      {observed && (
        <dl>
          {Object.entries(levels).map(([level, label]) => (
            <div key={level}>
              <dt>{label}</dt>
              <dd>
                {levelLabels[observed.levels[level as keyof typeof levels]]}
              </dd>
            </div>
          ))}
          <div>
            <dt>신원 상태</dt>
            <dd>{identityLabels[observed.identity.status]}</dd>
          </div>
          {observed.identity.old_issuer_rejected_after_end && (
            <div>
              <dt>이전 발급자 거부</dt>
              <dd>
                {
                  retirementLabels[
                    observed.identity.old_issuer_rejected_after_end
                  ]
                }
              </dd>
            </div>
          )}
          {observed.identity.bridge_and_dual_issuer_retired && (
            <div>
              <dt>신원 전환 경로 종료</dt>
              <dd>
                {
                  retirementLabels[
                    observed.identity.bridge_and_dual_issuer_retired
                  ]
                }
              </dd>
            </div>
          )}
          <div>
            <dt>잔존 의존성</dt>
            <dd>
              {observed.residual_dependencies.join(", ") ||
                "등록된 잔존 의존성 없음"}
            </dd>
          </div>
          <div>
            <dt>원본 폐기</dt>
            <dd>
              {observed.source_retirement_reviewable
                ? "별도 승인 검토 가능"
                : "검토 보류"}
            </dd>
          </div>
        </dl>
      )}
    </section>
  );
}
