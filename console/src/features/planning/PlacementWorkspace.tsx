import { useRef, useState } from "react";
import type { ChangeEvent } from "react";
import { ArrowRight, FileUp } from "lucide-react";
import { PlacementCapacity } from "./PlacementCapacity";
import { PlacementMap } from "./PlacementMap";
import { PlacementIntake } from "./PlacementIntake";
import {
  PlacementImage,
  PlacementReplication,
} from "./PlacementTechnicalReviews";
import { PlacementObservation } from "./PlacementObservation";
import { costText, PlacementPricing, PriceSummary } from "./PlacementPricing";
import {
  MAX_WORKSPACE_BYTES,
  parseWorkspace,
  returnScenarios,
  scenarios,
} from "./workspace";
import type {
  ReturnDraft,
  ReturnScenario,
  Scenario,
  Workspace,
} from "./workspace";
import "./planning.css";

const labels: Record<string, string> = {
  ASSUMPTIONS_MET: "가정 충족",
  INCOMPATIBLE: "필수 조건 위반",
  NEEDS_EVIDENCE: "추가 근거 필요",
  NOT_MODELED: "평가 범위 외",
  POLICY_BLOCKED: "정책 위반",
  DRIFT: "배치와 관측 불일치",
  INCOMPLETE: "관측 누락",
  REVIEW_REQUIRED: "재검토 필요",
  MATCH_WITHIN_INPUT: "입력 범위 일치",
  DIFFERS: "불일치",
  MISSING: "누락",
  NEW_INFORMATION: "새 관측",
  REQUIREMENT_VIOLATED: "필수 조건 위반",
  supported: "경로 가정 충족",
  unsupported: "경로 조건 위반",
  unknown: "연결 미확인",
  PLACEMENT_REQUIREMENTS_UNRESOLVED:
    "리허설 전에 필수 배치 조건을 확인해야 합니다.",
  READBACK_REVIEW_UNRESOLVED: "이 후보의 관측 대조가 통과하지 않았습니다.",
  BASELINE_HAS_NO_HANDOFF: "현재 배치를 유지하는 기준선입니다.",
  SINGLE_DIRECTION_PROFILE_REQUIRED:
    "현재 리허설은 단일 출발 환경에서 단일 목적지로의 인계를 지원합니다.",
  ONE_MOVING_DATABASE_REQUIRED:
    "현재 리허설에는 이전 대상 DB 한 개가 필요합니다.",
  OBSERVED_REGRESSION: "목적지 업무 표본이 지연 또는 오류 기준을 초과했습니다.",
  OBSERVATION_INCOMPLETE: "같은 업무의 출발지·목적지 표본을 확인해야 합니다.",
  TRANSITION_CAPACITY_CAPACITY_SHORTFALL:
    "이전 또는 복귀 중 필요한 용량이 예산을 초과합니다.",
  TRANSITION_CAPACITY_NEEDS_ESTIMATE:
    "이전 또는 복귀 중 필요한 용량을 추정할 자료가 부족합니다.",
  stage_target: "목적지 준비",
  verify_return_target: "원래 환경 신원과 쓰기 봉쇄 확인",
  start_sync: "전환 후 신규 쓰기 역방향 동기화",
  check_cutover_ready: "동기화와 복귀 준비 확인",
  apply_final_changes: "복귀 직전 마지막 변경 반영",
  pause_admission: "새 쓰기 접수 보류",
  fence_source_writes: "출발지 쓰기 차단",
  copy_content: "업무 데이터 복사",
  verify_final_state: "데이터·업무 결과 대조",
  record_activation_intent: "목적지 활성화 의도 기록",
  activate_target: "목적지 쓰기 활성화",
  commit_route: "사용자 경로 전환",
  stabilize: "전환 후 검증",
  TARGET_PREPARED: "목적지 준비됨",
  SYNCING: "변경 동기화 중",
  CUTOVER_READY: "전환 준비됨",
  QUIESCING: "새 쓰기 접수 보류 중",
  SOURCE_FENCED: "출발지 쓰기 차단됨",
  FINAL_STATE_VERIFIED: "대조 통과",
  TARGET_ACTIVATION_INTENT: "목적지 활성화 의도 기록됨",
  TARGET_ACTIVE_OBSERVED: "목적지 쓰기 활성화 확인",
  ROUTE_CONFIRMED: "사용자 경로 전환 확인",
  HANDOFF_COMPLETE: "전환 리허설 완료",
  SAFE_HOLD: "안전 보류",
  FAILBACK_REQUIRED: "별도 복귀 계획 필요",
  COMPILE_FAILBACK_PLAN:
    "목적지에서 생긴 새 쓰기를 포함해 별도의 복귀 계획을 작성합니다.",
  RECONCILE: "양쪽 실제 쓰기 상태를 확인해 활성화 결과를 대조합니다.",
  REQUIRE_FAILBACK: "양쪽 상태를 대조한 뒤 별도 복귀 계획을 검토합니다.",
  ACKNOWLEDGED_RESULT_MISSING:
    "확인 응답을 받은 주문이 복귀 데이터에 없습니다.",
};
const label = (value: string) =>
  Object.hasOwn(labels, value) ? labels[value] : value;

type AvailableDraft = Extract<
  Workspace["rehearsals"][number],
  { status: "AVAILABLE" }
>;

function Timeline({
  id,
  steps,
  trace,
  position,
}: {
  id: string;
  steps: AvailableDraft["steps"];
  trace: AvailableDraft["scenarios"][Scenario]["trace"];
  position: number;
}) {
  const done = position === trace.length;
  return (
    <ol id={id} className="planning-timeline">
      {steps.map((step, index) => (
        <li
          key={step.id}
          data-observed={index < position}
          aria-current={index === position - 1 ? "step" : undefined}
        >
          <strong>{label(step.kind)}</strong>
          <span>
            {index < position
              ? label(trace[index].after)
              : done
                ? "실행되지 않음"
                : "대기"}
          </span>
        </li>
      ))}
    </ol>
  );
}

function ReturnRehearsal({ draft }: { draft: ReturnDraft }) {
  const [scenario, setScenario] = useState<ReturnScenario>("orders-preserved");
  const [reviewed, setReviewed] = useState(false);
  const [position, setPosition] = useState(0);
  const run = draft.scenarios[scenario];
  const done = position === run.trace.length;
  const checkVisible = run.trace
    .slice(0, position)
    .some((step) => step.kind === "verify_final_state");
  const orders = run.order_comparison;
  return (
    <section className="planning-return" aria-labelledby="return-title">
      <h3 id="return-title">복귀 리허설</h3>
      <p>
        {draft.scope.environments.source} → {draft.scope.environments.target}
      </p>
      <details>
        <summary>별도 복귀 초안 해시</summary>
        <code>{draft.draft_digest}</code>
      </details>
      <div className="planning-controls">
        <label>
          복귀 데이터 시나리오
          <select
            value={scenario}
            onChange={(event) => {
              setScenario(event.target.value as ReturnScenario);
              setReviewed(false);
              setPosition(0);
            }}
          >
            {Object.entries(returnScenarios).map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
        </label>
        <label className="planning-review">
          <input
            type="checkbox"
            checked={reviewed}
            disabled={position > 0}
            onChange={(event) => setReviewed(event.target.checked)}
          />
          역방향 리허설 범위를 별도로 확인했습니다.
        </label>
        <button
          className="button primary"
          disabled={!reviewed || done}
          onClick={() =>
            setPosition((current) => Math.min(current + 1, run.trace.length))
          }
        >
          <ArrowRight size={16} />
          {position ? "다음 복귀 단계" : "복귀 리허설 시작"}
        </button>
      </div>
      <Timeline
        id="placement-return-timeline"
        steps={draft.steps}
        trace={run.trace}
        position={position}
      />
      {checkVisible && (
        <div className="planning-outcome" role="status">
          <p>
            전환 뒤 신규 주문 · {orders.counts.confirmed_requests}/
            {orders.counts.logical_requests}건 대조
          </p>
          {orders.requests
            .flatMap((order) => order.violations)
            .map((violation) => (
              <p key={violation}>{label(violation)}</p>
            ))}
          {done && (
            <strong>
              {run.simulated_state === "HANDOFF_COMPLETE"
                ? "복귀 리허설 완료"
                : "복귀 보류 · 원래 환경의 쓰기 봉쇄 유지"}
            </strong>
          )}
        </div>
      )}
    </section>
  );
}

function Rehearsal({ draft }: { draft: AvailableDraft }) {
  const [scenario, setScenario] = useState<Scenario>("success");
  const [reviewed, setReviewed] = useState(false);
  const [position, setPosition] = useState(0);
  const run = draft.scenarios[scenario];
  const last = run.trace.at(position - 1);
  const done = position === run.trace.length;

  function restart(next: Scenario) {
    setReviewed(false);
    setPosition(0);
    setScenario(next);
  }

  return (
    <section
      className="card planning-rehearsal"
      aria-labelledby="rehearsal-title"
    >
      <h2 id="rehearsal-title">이전 리허설</h2>
      <p>
        {draft.scope.environments.source} → {draft.scope.environments.target}
      </p>
      <details>
        <summary>초안 해시와 단계별 확인 항목</summary>
        <code>{draft.draft_digest}</code>
        <ol>
          {draft.steps.map((step) => (
            <li key={step.id}>
              {label(step.kind)} · {step.requires.join(", ")}
            </li>
          ))}
        </ol>
      </details>
      <div className="planning-controls">
        <label>
          리허설 시나리오
          <select
            value={scenario}
            onChange={(event) => restart(event.target.value as Scenario)}
          >
            {Object.entries(scenarios).map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
        </label>
        <label className="planning-review">
          <input
            type="checkbox"
            checked={reviewed}
            disabled={position > 0}
            onChange={(event) => setReviewed(event.target.checked)}
          />
          이 배치의 로컬 리허설 범위를 확인했습니다.
        </label>
        <button
          className="button primary"
          disabled={!reviewed || done}
          onClick={() =>
            setPosition((current) => Math.min(current + 1, run.trace.length))
          }
        >
          <ArrowRight size={16} />
          {position ? "다음 단계" : "리허설 시작"}
        </button>
        {position > 0 && (
          <button
            className="button secondary"
            onClick={() => restart(scenario)}
          >
            처음부터
          </button>
        )}
      </div>
      <Timeline
        id="placement-timeline"
        steps={draft.steps}
        trace={run.trace}
        position={position}
      />
      <div className="planning-outcome" aria-live="polite">
        {position > 0 && last && (
          <p>
            단계 {position} · 전환 세대 {last.epoch} · {label(last.after)}
          </p>
        )}
        {done && (
          <>
            <h3>{label(run.simulated_state)}</h3>
            {run.simulated_state === "SAFE_HOLD" && (
              <p>
                활성화 결과를 확인할 때까지 출발지 쓰기를 다시 열지 않습니다.
              </p>
            )}
            {!!run.recovery_candidates.length && (
              <ul>
                {run.recovery_candidates.map((action) => (
                  <li key={action}>{label(action)}</li>
                ))}
              </ul>
            )}
          </>
        )}
      </div>
      {done &&
        run.simulated_state === "FAILBACK_REQUIRED" &&
        draft.return_rehearsal && (
          <ReturnRehearsal draft={draft.return_rehearsal} />
        )}
    </section>
  );
}

function embeddedWorkspace() {
  const input = document.getElementById("offline-placement-input");
  if (document.documentElement.dataset.sovaPreview !== "offline")
    return { data: null, error: "" };
  try {
    return {
      data: parseWorkspace(JSON.parse(input?.textContent ?? "")),
      error: "",
    };
  } catch {
    return {
      data: null,
      error: "내장된 로컬 검토 파일의 범위 또는 형식이 맞지 않습니다.",
    };
  }
}

function initialCandidate(data: Workspace | null) {
  return (
    data?.review?.candidate_id ??
    data?.intake?.candidate_id ??
    data?.capacity?.candidate_id ??
    data?.replication?.candidate_id ??
    data?.image?.candidate_id ??
    data?.forecast.candidates[0].id ??
    ""
  );
}

export function PlacementWorkspace() {
  const [initial] = useState(embeddedWorkspace);
  const [data, setData] = useState<Workspace | null>(initial.data);
  const [candidateId, setCandidateId] = useState(
    initialCandidate(initial.data),
  );
  const [readError, setReadError] = useState(initial.error);
  const [generation, setGeneration] = useState(0);
  const upload = useRef(0);

  async function importFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    const attempt = ++upload.current;
    setData(null);
    setCandidateId("");
    setReadError("");
    if (!file) return;
    try {
      if (file.size > MAX_WORKSPACE_BYTES)
        throw new Error("파일의 최대 크기는 4 MiB입니다.");
      const raw = await file.text();
      if (attempt !== upload.current) return;
      let json: unknown;
      try {
        json = JSON.parse(raw);
      } catch {
        throw new Error("JSON 파일을 읽을 수 없습니다.");
      }
      const next = parseWorkspace(json);
      setGeneration(attempt);
      setData(next);
      setCandidateId(initialCandidate(next));
    } catch (error) {
      if (attempt === upload.current)
        setReadError(
          error instanceof Error ? error.message : "검토 파일 읽기 실패",
        );
    }
  }

  const candidate = data?.forecast.candidates.find(
    (row) => row.id === candidateId,
  );
  const draft = data?.rehearsals.find(
    (row) => row.candidate_id === candidateId,
  );
  const review =
    data?.review?.candidate_id === candidateId ? data.review : null;
  const capture =
    data?.capture?.candidate_id === candidateId ? data.capture : null;
  const observability =
    data?.observability?.candidate_id === candidateId
      ? data.observability
      : null;
  const pricing = data?.pricing;
  const quoted = pricing?.candidates.find((row) => row.id === candidateId);
  const intake =
    data?.intake?.candidate_id === candidateId ? data.intake : null;
  const capacity =
    data?.capacity?.candidate_id === candidateId ? data.capacity : null;
  const replication =
    data?.replication?.candidate_id === candidateId ? data.replication : null;
  const image = data?.image?.candidate_id === candidateId ? data.image : null;
  return (
    <section className="placement-workspace">
      <div className="page-heading">
        <div>
          <h1>배치 계획</h1>
          <p>후보 환경을 비교하고 선택한 경로의 이전을 리허설합니다.</p>
        </div>
      </div>
      <section
        className="card planning-input"
        aria-labelledby="planning-input-title"
      >
        <div>
          <h2 id="planning-input-title">로컬 배치 검토</h2>
          <p>
            파일의 가정과 관측을 검토합니다. 클라우드 조회와 운영 변경 권한은
            연결하지 않습니다.
          </p>
        </div>
        <label>
          <FileUp size={17} /> 배치 검토 JSON
          <input
            type="file"
            accept=".json,application/json"
            onChange={(event) => void importFile(event)}
          />
        </label>
        {readError && (
          <p className="warning-text" role="alert">
            {readError}
          </p>
        )}
      </section>
      {data && candidate && (
        <>
          <section
            className="card planning-candidates"
            aria-label="배치 후보 비교"
          >
            <div>
              <h2>{data.forecast.application} 배치 비교</h2>
              <p>
                {data.forecast.horizon_months}개월 · {data.forecast.currency}{" "}
                최소 단위
              </p>
              {pricing ? (
                <PriceSummary comparison={pricing} />
              ) : (
                <p>{data.forecast.cost_basis}</p>
              )}
            </div>
            <div className="planning-candidate-grid">
              {data.forecast.candidates.map((row) => (
                <button
                  type="button"
                  key={row.id}
                  aria-pressed={row.id === candidateId}
                  onClick={() => setCandidateId(row.id)}
                >
                  <strong>{row.id}</strong>
                  <span>{label(row.status)}</span>
                  <small>
                    {costText(
                      pricing
                        ? pricing.candidates.find(
                            (quote) => quote.id === row.id,
                          )?.cost.total_minor
                        : row.cost.total_minor,
                    )}
                  </small>
                </button>
              ))}
            </div>
          </section>
          <section className="card planning-detail" aria-label="선택 배치 구성">
            <h2>{candidate.id}</h2>
            <dl className="planning-areas">
              {data.forecast.verification_requirements.map((area) => (
                <div key={area.id}>
                  <dt>{area.title}</dt>
                  <dd>{label(candidate.areas[area.id] ?? "NOT_MODELED")}</dd>
                </div>
              ))}
            </dl>
            {!!(candidate.incompatible.length + candidate.unknown.length) && (
              <div className="planning-notice">
                <h3>전환 전에 확인할 조건</h3>
                <ul>
                  {[...candidate.incompatible, ...candidate.unknown].map(
                    (row) => (
                      <li key={`${row.subject}:${row.code}`}>
                        {row.subject} · {row.code}
                      </li>
                    ),
                  )}
                </ul>
              </div>
            )}
            <PlacementMap
              key={`${generation}:${candidate.id}`}
              identity={`${generation}:${candidate.id}`}
              candidate={candidate}
            />
            <div className="planning-detail-grid">
              <div>
                <h3>구성 요소와 목적지</h3>
                <ul className="planning-facts">
                  {candidate.resources.map((row) => (
                    <li key={row.id}>
                      <strong>{row.id}</strong>
                      <span>{row.backend}</span>
                      <small>{row.environment}</small>
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <h3>의존 경로</h3>
                <ul className="planning-facts">
                  {candidate.dependencies.map((row) => (
                    <li key={row.id}>
                      <strong>
                        {row.from} → {row.to}
                      </strong>
                      <span>{label(row.support)}</span>
                      <small>
                        {row.cross_environment ? "환경 간 연결" : "환경 내부"}
                      </small>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
            {review && (
              <div className="planning-notice">
                <h3>파일 대조 · {label(review.status)}</h3>
                <ul>
                  {review.issues
                    .filter((row) => row.required)
                    .map((row) => (
                      <li key={`${row.subject}:${row.field}:${row.status}`}>
                        {row.subject} · {row.field} · {label(row.status)}
                      </li>
                    ))}
                </ul>
              </div>
            )}
            {capture && (
              <details className="planning-capture">
                <summary>환경별 수집 파일과 누락</summary>
                <p>
                  검토 시각 {capture.reviewed_at} · 관측 유효 범위{" "}
                  {capture.max_age_seconds}초
                </p>
                <ul>
                  {capture.captures.map((row) => (
                    <li key={row.environment}>
                      <strong>{row.environment}</strong> · {row.observed_at} ·
                      자원 {row.resource_count}개 · 경로 {row.path_count}개
                      <br />
                      <code>{row.digest}</code>
                    </li>
                  ))}
                  {capture.missing_environments.map((environment) => (
                    <li key={environment}>{environment} · 파일 미수집</li>
                  ))}
                </ul>
              </details>
            )}
            <details>
              <summary>검토 시나리오 해시</summary>
              <code>{data.forecast.scenario_digest}</code>
            </details>
          </section>
          {observability && <PlacementObservation comparison={observability} />}
          {capacity && <PlacementCapacity capacity={capacity} />}
          {replication && <PlacementReplication review={replication} />}
          {image && <PlacementImage review={image} />}
          {quoted && pricing && (
            <PlacementPricing
              candidate={quoted}
              withheld={pricing.withheld_candidates.includes(quoted.id)}
            />
          )}
          {intake && <PlacementIntake intake={intake} />}
          {draft?.status === "AVAILABLE" && (
            <Rehearsal key={`${generation}:${candidateId}`} draft={draft} />
          )}
          {draft?.status === "BLOCKED" && (
            <section className="card planning-notice">
              <h2>이전 리허설 보류</h2>
              <ul>
                {draft.reasons.map((reason) => (
                  <li key={reason}>{label(reason)}</li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}
    </section>
  );
}
